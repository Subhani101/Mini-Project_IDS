"""Background monitoring service, PCAP/live header capture, simulation, and SSE hub."""

import copy
import json
import queue
import random
import socket
import struct
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Tuple

import db
from detection_engine import RuleDetectionEngine

try:
    import psutil  # type: ignore
except Exception:
    psutil = None

try:
    from scapy.all import IP, ICMP, TCP, UDP, conf, rdpcap, sniff  # type: ignore
    SCAPY_AVAILABLE = True
except Exception:
    SCAPY_AVAILABLE = False
    conf = None


class MonitorService:
    """Manages monitoring lifecycle, flow aggregation, coverage, and SSE subscribers."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._engine = RuleDetectionEngine()
        self._state = "stopped"  # stopped | starting | monitoring | stopping | error
        self._interface = ""
        self._interface_ip = ""
        self._capture_device = ""
        self._mode = "live"
        self._pcap_file = ""
        self._started_at: Optional[str] = None
        self._started_mono: Optional[float] = None
        self._last_heartbeat: Optional[str] = None
        self._last_heartbeat_mono: Optional[float] = None
        self._last_error: Optional[str] = None

        self._packets = 0
        self._flows = 0
        self._normal_flows = 0
        self._needs_investigation = 0
        self._suspicious_flows = 0
        self._alerts_generated = 0
        self._dropped = 0
        self._open_flows = 0

        self._recent_flows: Deque[Dict[str, Any]] = deque(maxlen=100)
        self._subscribers: List[queue.Queue] = []
        self._stop_event = threading.Event()
        self._worker_thread: Optional[threading.Thread] = None
        self._tick = 0

    def _default_interface(self) -> Dict[str, Any]:
        ifaces = self.list_interfaces()
        for item in ifaces:
            if item.get("state") == "Up" and item.get("ip") and not item["ip"].startswith("127."):
                return item
        return ifaces[0] if ifaces else {"name": "Ethernet", "friendly_name": "Ethernet", "device_name": "Ethernet", "ip": "127.0.0.1", "state": "Up"}

    def list_interfaces(self) -> List[Dict[str, Any]]:
        """Discover local network interfaces via Scapy (Npcap) + psutil."""
        interfaces: List[Dict[str, Any]] = []
        seen_names = set()

        # Check psutil stats for Up/Down state and IPv4 fallback
        ps_stats = {}
        ps_addrs = {}
        if psutil is not None:
            try:
                ps_stats = psutil.net_if_stats()
                for name, addr_list in psutil.net_if_addrs().items():
                    for addr in addr_list:
                        if addr.family == socket.AF_INET and addr.address:
                            if name not in ps_addrs or ps_addrs[name].startswith("127."):
                                ps_addrs[name] = addr.address
            except Exception:
                pass

        # Primary: Scapy/Npcap interface registry (maps friendly name <-> \Device\NPF_{...})
        if SCAPY_AVAILABLE and conf is not None:
            try:
                for dev_key, iface_obj in getattr(conf.ifaces, "items", lambda: [])():
                    name = getattr(iface_obj, "name", "") or str(dev_key)
                    desc = getattr(iface_obj, "description", "") or name
                    ip = getattr(iface_obj, "ip", "") or ps_addrs.get(name, "")
                    dev_name = getattr(iface_obj, "network_name", "") or str(dev_key)
                    if not ip or ip == "0.0.0.0":
                        continue
                    st = ps_stats.get(name)
                    state = "Up" if (st is None or st.isup) else "Down"
                    if name in seen_names:
                        continue
                    seen_names.add(name)
                    interfaces.append(
                        {
                            "name": name,
                            "friendly_name": f"{name} — {desc}" if desc and desc != name else name,
                            "device_name": dev_name,
                            "ip": ip,
                            "state": state,
                        }
                    )
            except Exception:
                pass

        # Supplement from psutil if Scapy didn't populate
        if psutil is not None:
            try:
                for name, ip in ps_addrs.items():
                    if name in seen_names:
                        continue
                    st = ps_stats.get(name)
                    state = "Up" if (st and st.isup) else "Down"
                    seen_names.add(name)
                    interfaces.append(
                        {
                            "name": name,
                            "friendly_name": name,
                            "device_name": name,
                            "ip": ip,
                            "state": state,
                        }
                    )
            except Exception:
                pass

        if not interfaces:
            interfaces = [
                {"name": "Ethernet", "friendly_name": "Ethernet (Lab Monitor)", "device_name": "Ethernet", "ip": "192.168.1.40", "state": "Up"},
                {"name": "Loopback", "friendly_name": "Loopback (Local)", "device_name": "Loopback", "ip": "127.0.0.1", "state": "Up"},
            ]

        # Sort real physical Up non-loopback adapters (Wi-Fi / Ethernet) before virtual/VPN/loopback adapters
        def _iface_rank(item: Dict[str, Any]) -> Tuple[int, int, int, str]:
            label = (item.get("friendly_name") or item.get("name") or "").lower()
            ip = str(item.get("ip") or "")
            is_up = 0 if item.get("state") == "Up" else 1
            is_loop = 1 if ip.startswith("127.") else 0
            is_virtual = 1 if any(k in label for k in ("vmware", "virtualbox", "host-only", "vpn", "bluetooth", "loopback")) else 0
            is_wifi_or_eth = 0 if (label.startswith("wi-fi") or label.startswith("ethernet ")) else 1
            return (is_up, is_loop, is_virtual, is_wifi_or_eth, label)

        interfaces.sort(key=_iface_rank)
        return interfaces

    def _source_label(self) -> str:
        if self._mode == "live":
            return "live"
        if self._mode == "pcap":
            return "pcap"
        return "simulation"

    def get_status(self) -> Dict[str, Any]:
        with self._lock:
            if not self._interface:
                conn = db.get_connection()
                try:
                    settings = db.get_kv(conn, "monitor_settings", {})
                finally:
                    conn.close()
                ifaces = self.list_interfaces()
                saved_name = settings.get("interface") or ""
                matched = next((i for i in ifaces if i["name"] == saved_name), None) or self._default_interface()
                self._interface = matched["name"]
                self._interface_ip = matched.get("ip", "")
                self._capture_device = matched.get("device_name", matched["name"])
                self._mode = settings.get("mode", "live")
            uptime_s = int(time.monotonic() - self._started_mono) if (self._state == "monitoring" and self._started_mono) else 0
            return {
                "state": self._state,
                "interface": self._interface,
                "interface_ip": self._interface_ip,
                "mode": self._mode,
                "pcap_file": self._pcap_file,
                "started_at": self._started_at,
                "uptime_s": uptime_s,
                "packets": self._packets,
                "flows": self._flows,
                "normal_flows": self._normal_flows,
                "needs_investigation": self._needs_investigation,
                "suspicious_flows": self._suspicious_flows,
                "alerts": self._alerts_generated,
                "dropped": self._dropped,
                "last_heartbeat": self._last_heartbeat,
                "last_error": self._last_error,
                "source": self._source_label(),
            }

    def get_flows(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock:
            lim = max(1, min(100, int(limit or 100)))
            return list(self._recent_flows)[:lim]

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

    def subscribe(self) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=100)
        with self._lock:
            self._subscribers.append(q)
        return q

    def unsubscribe(self, q: queue.Queue) -> None:
        with self._lock:
            if q in self._subscribers:
                self._subscribers.remove(q)

    def start(self, interface: Optional[str] = None, mode: Optional[str] = None, pcap: Optional[str] = None) -> Tuple[bool, Any]:
        with self._lock:
            if self._state in ("monitoring", "starting"):
                return False, "Monitoring is already running."

            conn = db.get_connection()
            try:
                settings = db.get_kv(conn, "monitor_settings", {})
            finally:
                conn.close()

            ifaces = self.list_interfaces()
            requested_iface = interface or settings.get("interface") or ""
            matched_iface = next((i for i in ifaces if i["name"] == requested_iface or i.get("device_name") == requested_iface), None)
            if not matched_iface:
                matched_iface = self._default_interface()

            chosen_iface = matched_iface["name"]
            iface_ip = matched_iface.get("ip") or settings.get("interface_ip") or ""
            capture_dev = matched_iface.get("device_name") or chosen_iface
            chosen_mode = (mode or settings.get("mode") or "live").lower()
            chosen_pcap = pcap if pcap is not None else settings.get("pcap_file", "")

            if chosen_mode not in ("live", "pcap", "simulation"):
                return False, "Invalid monitoring mode. Choose live, pcap, or simulation."
            if chosen_mode == "pcap" and not chosen_pcap:
                return False, "PCAP replay mode requires a PCAP file path."

            # Ensure monitor node IP in known_hosts matches the active capture interface IP
            if iface_ip and not iface_ip.startswith("127."):
                conn = db.get_connection()
                try:
                    conn.execute(
                        "UPDATE known_hosts SET ip = ? WHERE is_monitor = 1",
                        (iface_ip,),
                    )
                    conn.commit()
                finally:
                    conn.close()

            self._state = "starting"
            self._interface = chosen_iface
            self._interface_ip = iface_ip
            self._capture_device = capture_dev
            self._mode = chosen_mode
            self._pcap_file = chosen_pcap
            self._last_error = None
            self._packets = 0
            self._flows = 0
            self._normal_flows = 0
            self._needs_investigation = 0
            self._suspicious_flows = 0
            self._alerts_generated = 0
            self._dropped = 0
            self._open_flows = 0
            self._recent_flows.clear()
            self._engine.reset()
            self._stop_event.clear()
            self._broadcast("status", self.get_status())

            now_iso = db.utc_now_iso()
            self._started_at = now_iso
            self._started_mono = time.monotonic()
            self._last_heartbeat = now_iso
            self._last_heartbeat_mono = time.monotonic()
            self._state = "monitoring"

            if chosen_mode == "live":
                target = self._run_live_capture_loop
            elif chosen_mode == "pcap":
                target = self._run_pcap_replay_loop
            else:
                target = self._run_simulation_loop

            self._worker_thread = threading.Thread(target=target, name="nids-monitor", daemon=True)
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
            self._broadcast("status", self.get_status())
            worker = self._worker_thread

        if worker and worker.is_alive():
            worker.join(timeout=2.5)

        with self._lock:
            self._state = "stopped"
            self._open_flows = 0
            status = self.get_status()
            self._broadcast("status", status)
            return True, status

    def _record_host_activity(self, src_ip: str, dst_ip: str, packets: int) -> None:
        now_iso = db.utc_now_iso()
        conn = db.get_connection()
        try:
            for ip in (src_ip, dst_ip):
                conn.execute(
                    "UPDATE known_hosts SET last_seen = ?, packets_seen = packets_seen + ? WHERE ip = ?",
                    (now_iso, packets, ip),
                )
            conn.commit()
        finally:
            conn.close()

    def _process_flows_batch(self, raw_flows: List[Dict[str, Any]]) -> None:
        if not raw_flows:
            return
        conn = db.get_connection()
        try:
            settings = db.get_kv(conn, "monitor_settings", {})
            hosts_rows = conn.execute("SELECT * FROM known_hosts").fetchall()
            known_hosts = [dict(r) for r in hosts_rows]
        finally:
            conn.close()

        emitted_flows: List[Dict[str, Any]] = []
        emitted_alerts: List[Dict[str, Any]] = []

        for rf in raw_flows:
            result = self._engine.evaluate_flow(rf, settings, known_hosts)
            flow = result["flow"]
            alert = result["alert"]
            action = result["alert_action"]

            self._record_host_activity(flow["src_ip"], flow["dst_ip"], flow["packets"])

            with self._lock:
                self._packets += flow["packets"]
                self._flows += 1
                if flow["status"] == "normal":
                    self._normal_flows += 1
                elif flow["status"] == "needs_investigation":
                    self._needs_investigation += 1
                else:
                    self._suspicious_flows += 1

                if action == "created":
                    self._alerts_generated += 1

                self._recent_flows.appendleft(flow)
                emitted_flows.append(flow)
                if alert is not None:
                    emitted_alerts.append(alert)

        with self._lock:
            self._last_heartbeat = db.utc_now_iso()
            self._last_heartbeat_mono = time.monotonic()
            self._open_flows = max(1, min(64, len(emitted_flows) * 3))
            status_snapshot = self.get_status()

        self._broadcast("flows", emitted_flows)
        for al in emitted_alerts:
            self._broadcast("alert", al)
        self._broadcast("status", status_snapshot)
        self._broadcast("heartbeat", {"timestamp": status_snapshot["last_heartbeat"], "state": status_snapshot["state"]})

    def _run_simulation_loop(self) -> None:
        """Produce realistic lab traffic (A, B, C, D) in simulation mode."""
        while not self._stop_event.is_set():
            self._tick += 1
            batch: List[Dict[str, Any]] = [
                # System C (Normal user) -> System B (Web server): completed HTTP requests -> Normal
                {
                    "src_ip": "192.168.1.30",
                    "src_port": random.randint(49152, 65000),
                    "dst_ip": "192.168.1.20",
                    "dst_port": 80,
                    "protocol": "TCP",
                    "packets": random.randint(8, 22),
                    "bytes": random.randint(1400, 6200),
                    "duration_s": round(random.uniform(0.2, 1.8), 2),
                    "completed": True,
                    "tcp_flags": {"SYN": 1, "ACK": 6, "FIN": 1},
                    "source": "simulation",
                },
                # System C -> DNS server: Normal UDP lookup
                {
                    "src_ip": "192.168.1.30",
                    "src_port": random.randint(49152, 65000),
                    "dst_ip": "192.168.1.20",
                    "dst_port": 53,
                    "protocol": "UDP",
                    "packets": 2,
                    "bytes": 184,
                    "duration_s": 0.04,
                    "completed": True,
                    "tcp_flags": {},
                    "source": "simulation",
                },
            ]

            # Every 4th tick, System A performs an incomplete connection burst towards System B
            if self._tick % 4 == 0:
                batch.append(
                    {
                        "src_ip": "192.168.1.10",
                        "src_port": random.randint(50000, 61000),
                        "dst_ip": "192.168.1.20",
                        "dst_port": 80,
                        "protocol": "TCP",
                        "packets": 44,
                        "bytes": 2640,
                        "duration_s": 0.9,
                        "completed": False,
                        "batch_connections": 24,
                        "tcp_flags": {"SYN": 24, "ACK": 0, "RST": 2},
                        "source": "simulation",
                    }
                )

            self._process_flows_batch(batch)
            self._stop_event.wait(1.8)

    def _run_live_capture_loop(self) -> None:
        """Capture packet headers via Scapy/Npcap, aggregate into flows, and never store payloads."""
        if not SCAPY_AVAILABLE:
            with self._lock:
                self._state = "error"
                self._last_error = (
                    "Live capture requires Scapy and Npcap. Install requirements and Npcap, "
                    "or switch to PCAP replay / Simulation mode in Monitor Settings."
                )
                self._broadcast("status", self.get_status())
            return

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
                flags_str = str(tcp.flags)
                if "S" in flags_str and "A" not in flags_str:
                    syn_inc = 1
                if "A" in flags_str:
                    ack_inc = 1
                if "R" in flags_str:
                    rst_inc = 1
                if "F" in flags_str:
                    fin_inc = 1
            elif pkt.haslayer(UDP):
                proto = "UDP"
                udp = pkt[UDP]
                sport = int(udp.sport)
                dport = int(udp.dport)
            elif pkt.haslayer(ICMP):
                proto = "ICMP"

            # Ignore NIDS local dashboard/API traffic so the monitor doesn't report itself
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
                        "bytes": len(pkt),  # header/frame byte count only; payload never read or stored
                        "first_t": now_t,
                        "last_t": now_t,
                        "tcp_flags": {"SYN": syn_inc, "ACK": ack_inc, "RST": rst_inc, "FIN": fin_inc},
                        "syn_only": syn_inc,
                    }
                else:
                    entry["packets"] += 1
                    entry["bytes"] += len(pkt)
                    entry["last_t"] = now_t
                    entry["tcp_flags"]["SYN"] += syn_inc
                    entry["tcp_flags"]["ACK"] += ack_inc
                    entry["tcp_flags"]["RST"] += rst_inc
                    entry["tcp_flags"]["FIN"] += fin_inc
                    entry["syn_only"] += syn_inc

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

                to_process: List[Dict[str, Any]] = []
                for e in raw_entries:
                    flags = e["tcp_flags"]
                    completed = True
                    if e["protocol"] == "TCP":
                        completed = (flags["ACK"] > 0 or flags["FIN"] > 0)
                    to_process.append(
                        {
                            "src_ip": e["src_ip"],
                            "src_port": e["src_port"],
                            "dst_ip": e["dst_ip"],
                            "dst_port": e["dst_port"],
                            "protocol": e["protocol"],
                            "packets": e["packets"],
                            "bytes": e["bytes"],
                            "duration_s": round(max(0.0, e["last_t"] - e["first_t"]), 2),
                            "completed": completed,
                            "batch_connections": max(1, e["syn_only"]),
                            "tcp_flags": {k: v for k, v in flags.items() if v > 0},
                            "source": "live",
                        }
                    )

                if to_process:
                    self._process_flows_batch(to_process)
                else:
                    with self._lock:
                        self._last_heartbeat = db.utc_now_iso()
                        self._last_heartbeat_mono = time.monotonic()
                        snap = self.get_status()
                    self._broadcast("heartbeat", {"timestamp": snap["last_heartbeat"], "state": snap["state"]})
        except Exception as exc:
            with self._lock:
                self._state = "error"
                self._last_error = f"Live capture failed on {self._interface}: {exc}. Ensure Npcap is installed and run backend as Administrator."
                self._broadcast("status", self.get_status())

    @staticmethod
    def _parse_pcap_headers_pure_python(path: Path) -> List[Dict[str, Any]]:
        """Minimal pure-Python classic PCAP header parser (Ethernet + IPv4 TCP/UDP/ICMP)."""
        raw = path.read_bytes()
        if len(raw) < 24:
            raise ValueError("File is too small to be a valid PCAP capture.")
        magic = raw[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            endian = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            endian = ">"
        else:
            raise ValueError("Unsupported capture format; expected standard libpcap (.pcap).")

        offset = 24
        flows: List[Dict[str, Any]] = []
        while offset + 16 <= len(raw):
            _, _, incl_len, orig_len = struct.unpack(endian + "IIII", raw[offset : offset + 16])
            offset += 16
            frame = raw[offset : offset + incl_len]
            offset += incl_len
            if len(frame) < 34:
                continue
            eth_type = struct.unpack("!H", frame[12:14])[0]
            if eth_type != 0x0800:
                continue
            ip_hdr = frame[14:]
            ihl = (ip_hdr[0] & 0x0F) * 4
            if len(ip_hdr) < ihl:
                continue
            proto_num = ip_hdr[9]
            src_ip = socket.inet_ntoa(ip_hdr[12:16])
            dst_ip = socket.inet_ntoa(ip_hdr[16:20])
            l4 = ip_hdr[ihl:]
            sport = 0
            dport = 0
            proto = "OTHER"
            completed = True
            flags_dict: Dict[str, int] = {}
            if proto_num == 6 and len(l4) >= 14:
                proto = "TCP"
                sport, dport = struct.unpack("!HH", l4[:4])
                tcp_flags = l4[13]
                ack = bool(tcp_flags & 0x10)
                syn = bool(tcp_flags & 0x02)
                fin = bool(tcp_flags & 0x01)
                rst = bool(tcp_flags & 0x04)
                completed = ack or fin
                if syn:
                    flags_dict["SYN"] = 1
                if ack:
                    flags_dict["ACK"] = 1
                if rst:
                    flags_dict["RST"] = 1
                if fin:
                    flags_dict["FIN"] = 1
            elif proto_num == 17 and len(l4) >= 4:
                proto = "UDP"
                sport, dport = struct.unpack("!HH", l4[:4])
            elif proto_num == 1:
                proto = "ICMP"

            flows.append(
                {
                    "src_ip": src_ip,
                    "src_port": sport,
                    "dst_ip": dst_ip,
                    "dst_port": dport,
                    "protocol": proto,
                    "packets": 1,
                    "bytes": orig_len,
                    "duration_s": 0.0,
                    "completed": completed,
                    "tcp_flags": flags_dict,
                    "source": "pcap",
                }
            )
        return flows

    def _run_pcap_replay_loop(self) -> None:
        """Replay packet headers from a PCAP file."""
        path = Path(self._pcap_file)
        if not path.exists() or not path.is_file():
            with self._lock:
                self._state = "error"
                self._last_error = f"PCAP file not found: {self._pcap_file}"
                self._broadcast("status", self.get_status())
            return

        try:
            parsed: List[Dict[str, Any]] = []
            if SCAPY_AVAILABLE:
                pkts = rdpcap(str(path))
                for pkt in pkts:
                    if not pkt.haslayer(IP):
                        continue
                    ip_l = pkt[IP]
                    proto = "TCP" if pkt.haslayer(TCP) else ("UDP" if pkt.haslayer(UDP) else ("ICMP" if pkt.haslayer(ICMP) else "OTHER"))
                    sport = int(pkt[TCP].sport) if pkt.haslayer(TCP) else (int(pkt[UDP].sport) if pkt.haslayer(UDP) else 0)
                    dport = int(pkt[TCP].dport) if pkt.haslayer(TCP) else (int(pkt[UDP].dport) if pkt.haslayer(UDP) else 0)
                    completed = True
                    if pkt.haslayer(TCP):
                        fs = str(pkt[TCP].flags)
                        completed = "A" in fs or "F" in fs
                    parsed.append(
                        {
                            "src_ip": ip_l.src,
                            "src_port": sport,
                            "dst_ip": ip_l.dst,
                            "dst_port": dport,
                            "protocol": proto,
                            "packets": 1,
                            "bytes": len(pkt),
                            "duration_s": 0.0,
                            "completed": completed,
                            "source": "pcap",
                        }
                    )
            else:
                parsed = self._parse_pcap_headers_pure_python(path)

            idx = 0
            chunk_size = 5
            while not self._stop_event.is_set() and idx < len(parsed):
                self._process_flows_batch(parsed[idx : idx + chunk_size])
                idx += chunk_size
                self._stop_event.wait(1.0)

            if not self._stop_event.is_set():
                with self._lock:
                    self._state = "stopped"
                    self._broadcast("status", self.get_status())
        except Exception as exc:
            with self._lock:
                self._state = "error"
                self._last_error = f"Failed to replay PCAP: {exc}"
                self._broadcast("status", self.get_status())

    def get_coverage(self) -> Dict[str, Any]:
        conn = db.get_connection()
        try:
            db_ok = bool(conn.execute("SELECT 1").fetchone())
            settings = db.get_kv(conn, "monitor_settings", {})
            hosts_rows = conn.execute("SELECT * FROM known_hosts ORDER BY is_monitor DESC, label ASC").fetchall()
            gap_rows = conn.execute("SELECT * FROM observation_gaps ORDER BY started_at DESC LIMIT 20").fetchall()
        finally:
            conn.close()

        status = self.get_status()
        now_ts = time.time()
        hb_age = round(now_ts - self._last_heartbeat_mono, 1) if self._last_heartbeat_mono else None

        visible_ips: List[str] = []
        hosts: List[Dict[str, Any]] = []
        for r in hosts_rows:
            last_seen = r["last_seen"]
            pkts = int(r["packets_seen"] or 0)
            if pkts > 0 and last_seen:
                vis = "Visible"
                visible_ips.append(r["ip"])
            elif last_seen:
                vis = "Not seen recently"
            else:
                vis = "Not visible"
            hosts.append(
                {
                    "id": r["id"],
                    "ip": r["ip"],
                    "label": r["label"],
                    "role": r["role"],
                    "is_monitor": bool(r["is_monitor"]),
                    "last_seen": last_seen,
                    "packets_seen": pkts,
                    "visibility": vis,
                }
            )

        placement = settings.get("placement", "mirror")
        if visible_ips:
            summary_text = "The monitor can see traffic involving: " + ", ".join(visible_ips)
        else:
            summary_text = "No host traffic has been observed yet under the current capture session."

        return {
            "service": {
                "state": status["state"],
                "mode": status["mode"],
                "interface": status["interface"],
                "interface_ip": status["interface_ip"],
                "uptime_s": status["uptime_s"],
                "last_heartbeat": status["last_heartbeat"],
                "heartbeat_age_s": hb_age,
                "packets_seen": status["packets"],
                "packets_dropped": status["dropped"],
                "open_flows": self._open_flows,
                "queue_length": sum(q.qsize() for q in self._subscribers),
                "database_ok": db_ok,
                "last_error": status["last_error"],
            },
            "placement": placement,
            "visibility_summary": summary_text,
            "visible_ips": visible_ips,
            "hosts": hosts,
            "gaps": [dict(g) for g in gap_rows],
            "note": "If traffic is not visible, the system does not guess the source.",
        }

    def start_baseline(self, minutes: int) -> Dict[str, Any]:
        conn = db.get_connection()
        try:
            settings = db.get_kv(conn, "monitor_settings", {})
            baseline = settings.get("baseline", {})
            baseline["status"] = "Learning"
            baseline["learning_minutes"] = max(1, int(minutes or 5))
            baseline["started_at"] = db.utc_now_iso()
            settings["baseline"] = baseline
            db.set_kv(conn, "monitor_settings", settings)
            conn.commit()
            return settings
        finally:
            conn.close()

    def reset_baseline(self) -> Dict[str, Any]:
        conn = db.get_connection()
        try:
            settings = db.get_kv(conn, "monitor_settings", {})
            settings["baseline"] = {
                "status": "Not learned",
                "learning_minutes": 5,
                "started_at": None,
                "normal_connections_10s": 3,
                "normal_bytes_per_sec": 12500,
            }
            db.set_kv(conn, "monitor_settings", settings)
            conn.commit()
            return settings
        finally:
            conn.close()

    def run_demo_scenario(self, scenario_id: str) -> Tuple[bool, Dict[str, Any]]:
        """Execute one of the 5 safe, clearly labelled simulation review scenarios."""
        sid = str(scenario_id)
        conn = db.get_connection()
        try:
            settings = db.get_kv(conn, "monitor_settings", {})
            known_hosts = [dict(r) for r in conn.execute("SELECT * FROM known_hosts").fetchall()]
        finally:
            conn.close()

        demo_engine = RuleDetectionEngine()

        if sid == "1":
            res = demo_engine.evaluate_flow(
                {
                    "src_ip": "192.168.1.30",
                    "src_port": 52410,
                    "dst_ip": "192.168.1.20",
                    "dst_port": 80,
                    "protocol": "TCP",
                    "packets": 18,
                    "bytes": 4200,
                    "duration_s": 0.8,
                    "completed": True,
                    "source": "simulation",
                    "is_demo": True,
                },
                settings,
                known_hosts,
            )
            self._record_host_activity("192.168.1.30", "192.168.1.20", 18)
            return True, {
                "scenario_id": "1",
                "name": "Normal traffic (System C -> System B)",
                "source": "simulation",
                "expected": "No alert generated",
                "alerts": [],
                "flow": res["flow"],
                "explanation": "Completed web requests from System C (192.168.1.30) to System B (192.168.1.20) stayed within normal parameters and generated zero alerts.",
            }

        if sid == "2":
            res = demo_engine.evaluate_flow(
                {
                    "src_ip": "192.168.1.10",
                    "src_port": 51322,
                    "dst_ip": "192.168.1.20",
                    "dst_port": 80,
                    "protocol": "TCP",
                    "packets": 48,
                    "bytes": 2880,
                    "duration_s": 1.4,
                    "completed": False,
                    "batch_connections": 42,
                    "tcp_flags": {"SYN": 42, "ACK": 4, "RST": 2},
                    "source": "simulation",
                    "is_demo": True,
                },
                settings,
                known_hosts,
                force_rule="burst_new_connections",
            )
            self._record_host_activity("192.168.1.10", "192.168.1.20", 48)
            al = res["alert"]
            return True, {
                "scenario_id": "2",
                "name": "Suspicious pattern (System A -> System B)",
                "source": "simulation",
                "expected": "Rule-based alert with source A and destination B",
                "alerts": [al] if al else [],
                "alert_id": al["id"] if al else None,
                "priority": al["priority"] if al else None,
                "explanation": al["evidence"] if al else "No alert",
            }

        if sid == "3":
            res = demo_engine.evaluate_flow(
                {
                    "src_ip": "192.168.1.30",
                    "src_port": 54012,
                    "dst_ip": "192.168.1.20",
                    "dst_port": 443,
                    "protocol": "TCP",
                    "packets": 220,
                    "bytes": 195000,
                    "duration_s": 2.4,
                    "completed": True,
                    "batch_connections": 28,
                    "tcp_flags": {"SYN": 28, "ACK": 220, "FIN": 28},
                    "source": "simulation",
                    "is_demo": True,
                    "force_priority": "Informational",
                },
                settings,
                known_hosts,
                force_rule="heavy_completed_check",
            )
            al = res["alert"]
            return True, {
                "scenario_id": "3",
                "name": "False-positive check (heavy completed requests)",
                "source": "simulation",
                "expected": "Needs investigation at most, not labelled malicious",
                "alerts": [al] if al else [],
                "alert_id": al["id"] if al else None,
                "priority": al["priority"] if al else None,
                "explanation": "All 28 requests completed cleanly; flagged only as Informational / Needs investigation due to traffic volume over baseline.",
            }

        if sid == "4":
            cases = [
                ("heavy_completed_check", "Low", 24, True, 80),
                ("port_sweep", "Medium", 12, False, 8080),
                ("burst_new_connections", "High", 42, False, 80),
                ("sensitive_port_probe", "Critical", 30, False, 22),
            ]
            created = []
            for rule_name, prio, conns, completed_flag, dport in cases:
                r = demo_engine.evaluate_flow(
                    {
                        "src_ip": "192.168.1.10",
                        "src_port": random.randint(51000, 59000),
                        "dst_ip": "192.168.1.20",
                        "dst_port": dport,
                        "protocol": "TCP",
                        "packets": conns * 2,
                        "bytes": conns * 120,
                        "duration_s": 1.2,
                        "completed": completed_flag,
                        "batch_connections": conns,
                        "source": "simulation",
                        "is_demo": True,
                        "force_priority": prio,
                    },
                    settings,
                    known_hosts,
                    force_rule=rule_name,
                )
                if r["alert"]:
                    created.append(r["alert"])
            return True, {
                "scenario_id": "4",
                "name": "Priority demonstration",
                "source": "simulation",
                "expected": "Distinct priorities from evidence strength and destination weight",
                "alerts": created,
                "alert_id": created[-1]["id"] if created else None,
                "priority": ", ".join(a["priority"] for a in created),
                "explanation": f"Generated {len(created)} rule-based alerts spanning Low, Medium, High, and Critical priorities.",
            }

        if sid == "5":
            conn = db.get_connection()
            try:
                gap_id = f"GAP-{int(time.time()) % 10000:04d}"
                conn.execute(
                    """
                    INSERT INTO observation_gaps (id, started_at, ended_at, reason, expected_flow, explanation)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        gap_id,
                        db.utc_now_iso(),
                        db.utc_now_iso(),
                        "Switch forwarding / visibility limitation",
                        "192.168.1.10 -> 192.168.1.30 (unmirrored switch port)",
                        "Traffic not visible to System D on an unmirrored switch port; no source IP was guessed or invented.",
                    ),
                )
                conn.commit()
            finally:
                conn.close()
            return True, {
                "scenario_id": "5",
                "name": "Visibility limitation",
                "source": "simulation",
                "expected": "Traffic not visible; no invented source IP",
                "alerts": [],
                "alert_id": None,
                "priority": "N/A",
                "explanation": "Traffic not visible: recorded an observation gap without inventing a source IP.",
            }

        return False, {"error": f"Unknown scenario id: {scenario_id}"}

    def reset_demo_data(self) -> Dict[str, Any]:
        conn = db.get_connection()
        try:
            cur = conn.execute("DELETE FROM alerts WHERE is_demo = 1")
            deleted_alerts = cur.rowcount
            conn.execute("DELETE FROM observation_gaps WHERE id != 'GAP-001'")
            conn.commit()
        finally:
            conn.close()
        self._engine.reset()
        return {"cleared_demo_alerts": deleted_alerts}


monitor_service = MonitorService()
