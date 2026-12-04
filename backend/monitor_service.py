"""Real-traffic live network monitoring service (backend/monitor_service.py).

Pipeline per captured flow window:
  Scapy packet headers -> 5-tuple flow grouping -> features.FlowFeatureExtractor (41 features)
  -> detector.Detector.predict() (only if real model artifact exists in backend/models/)
  -> priority.create_alerts() -> SQLite alerts table.

Zero mock data, zero simulated traffic, zero fabricated predictions.
"""

import ipaddress
import queue
import socket
import threading
import time
from collections import deque
from typing import Any, Deque, Dict, List, Optional, Tuple

import db
import priority
from detector import Detector
from features import FlowFeatureExtractor

try:
    import psutil  # type: ignore
except Exception:
    psutil = None

try:
    from scapy.all import IP, ICMP, TCP, UDP, conf, sniff  # type: ignore
    SCAPY_AVAILABLE = True
except Exception:
    SCAPY_AVAILABLE = False
    conf = None


def _is_broadcast_or_multicast(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return ip_obj.is_multicast or ip_obj.is_unspecified or ip_str == "255.255.255.255" or ip_str.endswith(".255")
    except ValueError:
        return True


class MonitorService:
    """Manages real Scapy capture, live interface detection, scope measurement, and SSE."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._detector = Detector()
        self._extractor = FlowFeatureExtractor()

        self._state = "stopped"  # stopped | starting | running | stopping | error | no_detector_loaded
        self._interface = ""
        self._capture_device = ""
        self._started_at: Optional[str] = None
        self._started_mono: Optional[float] = None
        self._last_heartbeat: Optional[str] = None
        self._last_error: Optional[str] = None
        self._scope = "local_host_only"

        self._packets = 0
        self._flows = 0
        self._alerts_created = 0
        self._allowed_flows = 0
        self._dropped = 0
        self._row_seq = 0

        self._recent_flows: Deque[Dict[str, Any]] = deque(maxlen=100)
        self._subscribers: List[queue.Queue] = []
        self._stop_event = threading.Event()
        self._worker_thread: Optional[threading.Thread] = None

    def list_interfaces(self) -> List[Dict[str, Any]]:
        """Re-detect all network interfaces and live IPv4/MAC addresses from OS on every call."""
        interfaces: List[Dict[str, Any]] = []
        ps_stats: Dict[str, Any] = {}
        ps_ipv4: Dict[str, str] = {}
        ps_mac: Dict[str, str] = {}

        if psutil is not None:
            try:
                ps_stats = psutil.net_if_stats()
                af_link = getattr(psutil, "AF_LINK", None)
                for name, addr_list in psutil.net_if_addrs().items():
                    for addr in addr_list:
                        if addr.family == socket.AF_INET and addr.address:
                            if name not in ps_ipv4 or ps_ipv4[name].startswith("127."):
                                ps_ipv4[name] = addr.address
                        elif af_link is not None and addr.family == af_link and addr.address:
                            ps_mac[name] = addr.address
            except Exception:
                pass

        scapy_by_name: Dict[str, Dict[str, str]] = {}
        if SCAPY_AVAILABLE and conf is not None:
            try:
                # Reload Scapy's Windows interface cache so IP changes appear without restarting server.
                conf.ifaces.reload()
                for dev_key, iface_obj in getattr(conf.ifaces, "items", lambda: [])():
                    name = getattr(iface_obj, "name", "") or str(dev_key)
                    desc = getattr(iface_obj, "description", "") or name
                    dev_name = getattr(iface_obj, "network_name", "") or str(dev_key)
                    mac = getattr(iface_obj, "mac", "") or ""
                    ip = getattr(iface_obj, "ip", "") or ""
                    scapy_by_name[name] = {
                        "description": desc,
                        "device_name": dev_name,
                        "mac": mac,
                        "ip": ip,
                    }
            except Exception:
                pass

        all_names = set(ps_ipv4.keys()) | set(scapy_by_name.keys())
        for name in all_names:
            sc = scapy_by_name.get(name, {})
            # Prefer psutil live OS IPv4 over any cached Scapy field
            ipv4 = ps_ipv4.get(name) or sc.get("ip") or ""
            if not ipv4 or ipv4 == "0.0.0.0":
                continue
            st = ps_stats.get(name)
            is_up = bool(st.isup) if st is not None else True
            desc = sc.get("description") or name
            mac = ps_mac.get(name) or sc.get("mac") or ""
            is_wifi = ("wi-fi" in name.lower()) or ("wifi" in name.lower()) or ("wireless" in desc.lower())
            interfaces.append(
                {
                    "name": name,
                    "description": desc,
                    "friendly_name": f"{name} — {desc}" if desc and desc != name else name,
                    "IPv4": ipv4,
                    "ip": ipv4,
                    "MAC": mac,
                    "is_up": is_up,
                    "state": "Up" if is_up else "Down",
                    "is_wifi": is_wifi,
                    "device_name": sc.get("device_name") or name,
                }
            )

        def _rank(item: Dict[str, Any]) -> Tuple[int, int, int, int, str]:
            lbl = item["name"].lower()
            is_virtual = 1 if any(k in (lbl + " " + item["description"].lower()) for k in ("vmware", "virtualbox", "host-only", "vpn", "bluetooth", "loopback")) else 0
            return (
                0 if item["is_up"] else 1,
                1 if item["IPv4"].startswith("127.") else 0,
                is_virtual,
                0 if (item["is_wifi"] or lbl.startswith("ethernet")) else 1,
                lbl,
            )

        interfaces.sort(key=_rank)
        return interfaces

    def _resolve_interface(self, requested: Optional[str] = None) -> Optional[Dict[str, Any]]:
        ifaces = self.list_interfaces()
        if not ifaces:
            return None
        if requested:
            for item in ifaces:
                if item["name"] == requested or item["device_name"] == requested:
                    return item
            return None
        conn = db.get_connection()
        try:
            saved = db.get_setting(conn, "monitor_interface", "")
        finally:
            conn.close()
        if saved:
            for item in ifaces:
                if item["name"] == saved:
                    return item
        return ifaces[0]

    def set_interface(self, iface_name: str) -> Tuple[bool, Any]:
        if not iface_name:
            return False, "Interface name is required."
        matched = self._resolve_interface(iface_name)
        if not matched:
            return False, f"Interface '{iface_name}' not found in live OS interfaces."
        with self._lock:
            self._interface = matched["name"]
            self._capture_device = matched["device_name"]
        conn = db.get_connection()
        try:
            db.set_setting(conn, "monitor_interface", matched["name"])
            conn.execute("UPDATE monitor_state SET interface = ? WHERE id = 1", (matched["name"],))
            conn.commit()
        finally:
            conn.close()
        return True, matched

    def get_status(self) -> Dict[str, Any]:
        self._detector.reload()
        detector_status = self._detector.status()
        with self._lock:
            matched = self._resolve_interface(self._interface or None)
            iface_name = matched["name"] if matched else (self._interface or "")
            iface_ip = matched["IPv4"] if matched else ""
            uptime_s = int(time.monotonic() - self._started_mono) if (self._state in ("running", "no_detector_loaded") and self._started_mono) else 0
            effective_state = self._state
            if effective_state == "running" and not self._detector.is_loaded():
                effective_state = "no_detector_loaded"
            return {
                "state": effective_state,
                "monitoring": effective_state,
                "detector_status": detector_status,
                "detector_artifact": self._detector.artifact_name(),
                "interface": iface_name,
                "interface_ip": iface_ip,
                "scope": self._scope,
                "started_at": self._started_at,
                "uptime_s": uptime_s,
                "packets": self._packets,
                "flows": self._flows,
                "alerts": self._alerts_created,
                "allowed_flows": self._allowed_flows,
                "dropped": self._dropped,
                "last_heartbeat": self._last_heartbeat,
                "last_error": self._last_error,
            }

    def get_flows(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock:
            lim = max(1, min(100, int(limit or 100)))
            return list(self._recent_flows)[:lim]

    def subscribe(self) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=100)
        with self._lock:
            self._subscribers.append(q)
        return q

    def unsubscribe(self, q: queue.Queue) -> None:
        with self._lock:
            if q in self._subscribers:
                self._subscribers.remove(q)

    def _broadcast(self, event_name: str, data: Any) -> None:
        with self._lock:
            dead: List[queue.Queue] = []
            for q in self._subscribers:
                try:
                    q.put_nowait((event_name, data))
                except queue.Full:
                    dead.append(q)
            for q in dead:
                if q in self._subscribers:
                    self._subscribers.remove(q)

    def start(self, interface: Optional[str] = None) -> Tuple[bool, Any]:
        if not SCAPY_AVAILABLE:
            return False, "Scapy/Npcap is not available in this Python environment."

        matched = self._resolve_interface(interface)
        if not matched:
            return False, f"Capture interface '{interface}' was not found."

        with self._lock:
            if self._state in ("running", "starting", "no_detector_loaded"):
                return False, "Monitoring is already running."

            self._detector.reload()
            self._extractor.reset()
            self._interface = matched["name"]
            self._capture_device = matched["device_name"]
            self._started_at = db.utc_now_iso()
            self._started_mono = time.monotonic()
            self._last_heartbeat = self._started_at
            self._last_error = None
            self._scope = "local_host_only"
            self._packets = 0
            self._flows = 0
            self._alerts_created = 0
            self._allowed_flows = 0
            self._dropped = 0
            self._row_seq = 0
            self._recent_flows.clear()
            self._stop_event.clear()

            self._state = "running" if self._detector.is_loaded() else "no_detector_loaded"

            conn = db.get_connection()
            try:
                db.set_setting(conn, "monitor_interface", self._interface)
                conn.execute(
                    "UPDATE monitor_state SET interface = ?, status = ?, scope = ?, started_at = ? WHERE id = 1",
                    (self._interface, self._state, self._scope, self._started_at),
                )
                conn.commit()
            finally:
                conn.close()

            self._worker_thread = threading.Thread(
                target=self._run_live_capture_loop,
                args=(matched["IPv4"],),
                name="nids-live-capture",
                daemon=True,
            )
            self._worker_thread.start()
            status = self.get_status()
            self._broadcast("status", status)
            return True, status

    def stop(self) -> Tuple[bool, Any]:
        with self._lock:
            if self._state == "stopped":
                return True, self.get_status()
            self._state = "stopping"
            self._stop_event.set()
            worker = self._worker_thread

        if worker and worker.is_alive():
            worker.join(timeout=3.0)

        with self._lock:
            self._state = "stopped"
            conn = db.get_connection()
            try:
                conn.execute("UPDATE monitor_state SET status = 'stopped' WHERE id = 1")
                conn.commit()
            finally:
                conn.close()
            status = self.get_status()
            self._broadcast("status", status)
            return True, status

    def process_flow_batch(self, raw_flows: List[Dict[str, Any]], local_ip: str = "") -> Dict[str, Any]:
        """Run features -> detector -> priority.create_alerts() -> SQLite on a batch of real flows."""
        if not raw_flows:
            return {"alerts": [], "allowed_count": 0}

        detector_loaded = self._detector.is_loaded()
        predictions: List[Dict[str, Any]] = []
        emitted_flows: List[Dict[str, Any]] = []
        saw_non_local = False

        for rf in raw_flows:
            src_ip = str(rf.get("src_ip", ""))
            dst_ip = str(rf.get("dst_ip", ""))
            if local_ip and src_ip != local_ip and dst_ip != local_ip:
                if not _is_broadcast_or_multicast(src_ip) and not _is_broadcast_or_multicast(dst_ip):
                    saw_non_local = True

            feats = self._extractor.extract(rf)
            self._row_seq += 1
            flow_entry = {
                "id": f"F-{self._row_seq}",
                "time": rf.get("flow_start") or db.utc_now_iso(),
                "src_ip": src_ip,
                "src_port": int(rf.get("src_port", 0)),
                "dst_ip": dst_ip,
                "dst_port": int(rf.get("dst_port", 0)),
                "protocol": str(rf.get("protocol", "TCP")).upper(),
                "packets": int(rf.get("packets", 1)),
                "bytes": int(rf.get("bytes", 0)),
                "duration_s": float(rf.get("duration_s", 0.0)),
                "service": feats["service"],
                "flag": feats["flag"],
                "prediction": None,
                "detector_status": self._detector.status(),
            }

            if detector_loaded:
                pred = self._detector.predict(feats)
                flow_entry["prediction"] = pred["label"]
                predictions.append(
                    {
                        "row_number": self._row_seq,
                        "label": pred["label"],
                        "confidence": pred["confidence"],
                        "top_features": pred.get("top_features", []),
                        "source_ip": src_ip,
                        "dest_ip": dst_ip,
                        "src_port": flow_entry["src_port"],
                        "dst_port": flow_entry["dst_port"],
                        "protocol": flow_entry["protocol"],
                        "flow_start": flow_entry["time"],
                    }
                )

            emitted_flows.append(flow_entry)

        created_alerts: List[Dict[str, Any]] = []
        allowed_count = 0

        if detector_loaded and predictions:
            conn = db.get_connection()
            try:
                med, high = db.get_thresholds(conn)
                res = priority.create_alerts(predictions, med, high)
                allowed_count = res["allowed_count"]
                if allowed_count:
                    db.increment_allowed_count(conn, allowed_count)
                if res["alerts"]:
                    ids = db.insert_alerts(conn, res["alerts"])
                    for aid in ids:
                        row = conn.execute("SELECT * FROM alerts WHERE id = ?", (aid,)).fetchone()
                        if row:
                            created_alerts.append(db.row_to_alert_dict(row))
                conn.commit()
            finally:
                conn.close()

        with self._lock:
            if saw_non_local:
                self._scope = "network_visible"
            for fl in emitted_flows:
                self._packets += fl["packets"]
                self._flows += 1
                self._recent_flows.appendleft(fl)
            self._alerts_created += len(created_alerts)
            self._allowed_flows += allowed_count
            self._last_heartbeat = db.utc_now_iso()
            if saw_non_local:
                conn = db.get_connection()
                try:
                    conn.execute("UPDATE monitor_state SET scope = 'network_visible' WHERE id = 1")
                    conn.commit()
                finally:
                    conn.close()
            status_snap = self.get_status()

        self._broadcast("flows", emitted_flows)
        for al in created_alerts:
            self._broadcast("alert", al)
        self._broadcast("status", status_snap)
        self._broadcast("heartbeat", {"timestamp": status_snap["last_heartbeat"], "state": status_snap["state"]})
        return {"alerts": created_alerts, "allowed_count": allowed_count}

    def _run_live_capture_loop(self, local_ip: str) -> None:
        flow_buckets: Dict[Tuple[str, int, str, int, str], Dict[str, Any]] = {}
        bucket_lock = threading.Lock()
        sniff_iface = self._capture_device or self._interface

        def handle_packet(pkt) -> None:
            if not pkt.haslayer(IP):
                return
            ip_layer = pkt[IP]
            src_ip = ip_layer.src
            dst_ip = ip_layer.dst
            proto = "OTHER"
            sport = 0
            dport = 0
            syn_inc = 0
            ack_inc = 0
            rst_inc = 0
            fin_inc = 0

            if pkt.haslayer(TCP):
                proto = "TCP"
                tcp = pkt[TCP]
                sport = int(tcp.sport)
                dport = int(tcp.dport)
                fs = str(tcp.flags)
                if "S" in fs and "A" not in fs:
                    syn_inc = 1
                if "A" in fs:
                    ack_inc = 1
                if "R" in fs:
                    rst_inc = 1
                if "F" in fs:
                    fin_inc = 1
            elif pkt.haslayer(UDP):
                proto = "UDP"
                udp = pkt[UDP]
                sport = int(udp.sport)
                dport = int(udp.dport)
            elif pkt.haslayer(ICMP):
                proto = "ICMP"

            if src_ip == "127.0.0.1" and dst_ip == "127.0.0.1" and ({sport, dport} & {5000, 8000}):
                return

            now_t = time.time()
            key = (src_ip, sport, dst_ip, dport, proto)
            with bucket_lock:
                entry = flow_buckets.get(key)
                if entry is None:
                    flow_buckets[key] = {
                        "src_ip": src_ip,
                        "src_port": sport,
                        "dst_ip": dst_ip,
                        "dst_port": dport,
                        "protocol": proto,
                        "packets": 1,
                        "bytes": len(pkt),
                        "first_t": now_t,
                        "last_t": now_t,
                        "flow_start": db.utc_now_iso(),
                        "tcp_flags": {"SYN": syn_inc, "ACK": ack_inc, "RST": rst_inc, "FIN": fin_inc},
                    }
                else:
                    entry["packets"] += 1
                    entry["bytes"] += len(pkt)
                    entry["last_t"] = now_t
                    entry["tcp_flags"]["SYN"] += syn_inc
                    entry["tcp_flags"]["ACK"] += ack_inc
                    entry["tcp_flags"]["RST"] += rst_inc
                    entry["tcp_flags"]["FIN"] += fin_inc

        try:
            while not self._stop_event.is_set():
                sniff(
                    iface=sniff_iface,
                    prn=handle_packet,
                    store=False,
                    timeout=1.5,
                    stop_filter=lambda _: self._stop_event.is_set(),
                )
                with bucket_lock:
                    raw_entries = list(flow_buckets.values())
                    flow_buckets.clear()

                batch = [
                    {
                        "src_ip": e["src_ip"],
                        "src_port": e["src_port"],
                        "dst_ip": e["dst_ip"],
                        "dst_port": e["dst_port"],
                        "protocol": e["protocol"],
                        "packets": e["packets"],
                        "bytes": e["bytes"],
                        "duration_s": round(max(0.0, e["last_t"] - e["first_t"]), 2),
                        "flow_start": e["flow_start"],
                        "tcp_flags": e["tcp_flags"],
                    }
                    for e in raw_entries
                ]
                if batch:
                    self.process_flow_batch(batch, local_ip=local_ip)
                else:
                    with self._lock:
                        self._last_heartbeat = db.utc_now_iso()
                        snap = self.get_status()
                    self._broadcast("heartbeat", {"timestamp": snap["last_heartbeat"], "state": snap["state"]})
        except PermissionError as exc:
            with self._lock:
                self._state = "error"
                self._last_error = f"Packet capture permission denied on {self._interface}: {exc}. Run backend as Administrator."
                self._broadcast("status", self.get_status())
        except Exception as exc:
            with self._lock:
                self._state = "error"
                self._last_error = f"Live capture failed on {self._interface}: {exc}. Ensure Npcap is installed and run as Administrator."
                self._broadcast("status", self.get_status())


monitor_service = MonitorService()
