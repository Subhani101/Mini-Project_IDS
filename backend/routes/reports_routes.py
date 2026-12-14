"""Generated report archive and download routes (CSV / PDF)."""

import csv
import io
import json
import secrets
from typing import Any, Dict, List

from flask import Blueprint, Response, g, jsonify, request

import db
import nids_security

reports_bp = Blueprint("reports", __name__, url_prefix="/api/v1")

REPORT_TYPES = ("WEEKLY", "MONTHLY", "QUARTERLY", "THREAT SUMMARY", "COMPLIANCE", "INCIDENT")


def _client_ip() -> str:
    return request.remote_addr or "127.0.0.1"


def _format_size(size_bytes: Any) -> str:
    try:
        n = int(size_bytes or 0)
    except (TypeError, ValueError):
        n = 0
    if n <= 0:
        return "—"
    if n < 1024:
        return f"{n} B"
    if n < 1024 * 1024:
        return f"{n / 1024:.1f} KB"
    return f"{n / (1024 * 1024):.1f} MB"


def _report_dict(row) -> Dict[str, Any]:
    return {
        "id": row["id"],
        "title": row["title"],
        "name": row["title"],
        "type": row["type"],
        "range": row["date_range"],
        "format": row["format"],
        "status": row["status"],
        "size": _format_size(row["size_bytes"]),
        "sizeBytes": int(row["size_bytes"] or 0),
        "createdAt": row["created_at"],
        "createdBy": row["created_by"],
        "createdById": row["created_by_id"],
    }


@reports_bp.get("/reports")
def list_reports():
    return _list_reports_impl()


@reports_bp.post("/reports")
def create_report():
    return _create_report_impl()


@reports_bp.get("/reports/<report_id>/download")
def download_report(report_id: str):
    return _download_report_impl(report_id)


# Routes delegate to implementations guarded explicitly via auth helpers.
def _require_auth_response():
    from auth import get_authenticated_user_with_reason

    user, err = get_authenticated_user_with_reason()
    if not user:
        return None, (jsonify({"error": err}), 401)
    g.current_user = user
    if user.get("mustChangePassword"):
        return None, (jsonify({"error": "Password change required.", "code": "PASSWORD_CHANGE_REQUIRED"}), 403)
    return user, None


def _list_reports_impl():
    user, error = _require_auth_response()
    if error:
        return error
    conn = db.get_connection()
    try:
        rows = conn.execute("SELECT * FROM reports ORDER BY created_at DESC").fetchall()
        return jsonify([_report_dict(r) for r in rows]), 200
    finally:
        conn.close()


def _create_report_impl():
    user, error = _require_auth_response()
    if error:
        return error

    payload = request.get_json(silent=True) or {}
    rtype = str(payload.get("type") or "WEEKLY").strip().upper()[:40] or "WEEKLY"
    fmt = str(payload.get("format") or "PDF").strip().upper()[:16] or "PDF"
    date_range = str(payload.get("dateRange") or payload.get("range") or "7d").strip()[:120] or "7d"
    title = str(payload.get("title") or "").strip()
    if not title:
        title = f"{rtype.title()} Threat Summary ({date_range})"

    rid = f"RPT-{secrets.token_hex(3).upper()}"
    now_iso = db.utc_now_iso()
    conn = db.get_connection()
    try:
        conn.execute(
            """
            INSERT INTO reports (
                id, title, type, date_range, format, status, size_bytes,
                created_by, created_by_id, created_at
            ) VALUES (?, ?, ?, ?, ?, 'READY', 0, ?, ?, ?)
            """,
            (rid, title[:200], rtype, date_range, fmt, user["name"], user["id"], now_iso),
        )
        db.add_audit_log(
            conn,
            user["name"],
            user["role"],
            "REPORT_GENERATE",
            rid,
            f"Generated {rtype} report ({fmt}, range={date_range})",
            "Low",
            _client_ip(),
            user_id=user["id"],
            entity_type="report",
            entity_id=rid,
        )
        conn.commit()
        row = conn.execute("SELECT * FROM reports WHERE id = ?", (rid,)).fetchone()
        return jsonify(_report_dict(row)), 201
    finally:
        conn.close()


def _can_download(user: Dict[str, Any]) -> bool:
    return user.get("role") == "Admin" or bool(user.get("canDownloadReports"))


def _csv_escape(value: Any) -> str:
    try:
        return nids_security.escape_csv_cell(value)
    except Exception:
        return str(value if value is not None else "")


def _alert_rows(conn) -> List[Any]:
    return conn.execute(
        """
        SELECT id, created_at, attack_type, priority, priority_score, confidence,
               status, source_ip, dest_ip, src_port, dst_port, protocol
        FROM alerts
        ORDER BY created_at DESC
        LIMIT 5000
        """
    ).fetchall()


def _build_csv(rows: List[Any]) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(
        [
            "alert_id",
            "created_at",
            "attack_type",
            "priority",
            "priority_score",
            "confidence",
            "status",
            "source_ip",
            "dest_ip",
            "src_port",
            "dst_port",
            "protocol",
        ]
    )
    for r in rows:
        writer.writerow([_csv_escape(v) for v in tuple(r)])
    return buf.getvalue().encode("utf-8")


def _pdf_escape(text: str) -> str:
    return str(text).replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _wrap_line(text: str, width: int = 92) -> List[str]:
    words = str(text).split()
    lines: List[str] = []
    current = ""
    for word in words:
        if not current:
            current = word
        elif len(current) + 1 + len(word) <= width:
            current += " " + word
        else:
            lines.append(current)
            current = word
    if current:
        lines.append(current)
    return lines or [""]


def _build_pdf(title: str, meta: Dict[str, Any], rows: List[Any]) -> bytes:
    counts: Dict[str, int] = {}
    for r in rows:
        key = str(r["priority"] or "Low")
        counts[key] = counts.get(key, 0) + 1

    lines: List[str] = []
    lines.append(title)
    lines.append("")
    lines.extend(
        _wrap_line(
            f"Generated: {meta.get('createdAt', '')}    Requested by: {meta.get('createdBy', '')}    "
            f"Type: {meta.get('type', '')}    Range: {meta.get('range', '')}"
        )
    )
    lines.append("")
    lines.append(
        f"Summary: {len(rows)} alert(s) | High: {counts.get('High', 0)} | "
        f"Medium: {counts.get('Medium', 0)} | Low: {counts.get('Low', 0)}"
    )
    lines.append("")
    lines.append("Most recent alerts:")
    for r in rows[:35]:
        lines.extend(
            _wrap_line(
                f"#{r['id']}  {r['created_at']}  {r['attack_type']}  {r['priority']}  "
                f"{float(r['confidence'] or 0):.2%}  {r['source_ip']} -> {r['dest_ip']}"
            )
        )
    if len(rows) > 35:
        lines.append(f"... {len(rows) - 35} additional alert(s) omitted from this PDF summary.")
    lines.append("")
    lines.append("This report was generated by the NIDS console and is audit logged.")

    stream_lines = [f"/F1 11 Tf", "14 TL", "50 750 Td"]
    for line in lines:
        safe = _pdf_escape(line)
        stream_lines.append(f"({safe}) Tj")
        stream_lines.append("T*")
    stream = "BT\n" + "\n".join(stream_lines) + "\nET"
    stream_bytes = stream.encode("latin-1", errors="replace")

    objects = [
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        "/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        f"<< /Length {len(stream_bytes)} >>\nstream\n{stream}\nendstream",
    ]

    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for index, obj in enumerate(objects, start=1):
        offsets.append(len(out))
        out.extend(f"{index} 0 obj\n".encode("ascii"))
        out.extend(obj.encode("latin-1", errors="replace"))
        out.extend(b"\nendobj\n")
    xref_at = len(out)
    out.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        out.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_at}\n%%EOF".encode(
            "ascii"
        )
    )
    return bytes(out)


def _download_report_impl(report_id: str):
    user, error = _require_auth_response()
    if error:
        return error
    if not _can_download(user):
        return jsonify({"error": "Not authorised: report download access has not been granted for your account."}), 403

    conn = db.get_connection()
    try:
        row = conn.execute("SELECT * FROM reports WHERE id = ?", (report_id,)).fetchone()
        if not row:
            return jsonify({"error": "Report not found."}), 404

        fmt = str(request.args.get("format") or row["format"] or "PDF").strip().upper()
        alerts = _alert_rows(conn)
        meta = _report_dict(row)

        if fmt == "CSV":
            payload = _build_csv(alerts)
            mimetype = "text/csv; charset=utf-8"
            extension = "csv"
        elif fmt == "JSON":
            payload = json.dumps(
                {"report": meta, "alerts": [dict(r) for r in alerts]}, indent=2
            ).encode("utf-8")
            mimetype = "application/json; charset=utf-8"
            extension = "json"
        else:
            payload = _build_pdf(row["title"], meta, alerts)
            mimetype = "application/pdf"
            extension = "pdf"

        conn.execute("UPDATE reports SET size_bytes = ? WHERE id = ?", (len(payload), report_id))
        db.add_audit_log(
            conn,
            user["name"],
            user["role"],
            "REPORT_DOWNLOAD",
            report_id,
            f"Downloaded report as {extension.upper()} ({len(payload)} bytes)",
            "Low",
            _client_ip(),
            user_id=user["id"],
            entity_type="report",
            entity_id=report_id,
        )
        conn.commit()

        filename = f"{report_id}.{extension}"
        return Response(
            payload,
            mimetype=mimetype,
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )
    finally:
        conn.close()
