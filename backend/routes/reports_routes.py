"""Reports (automatic case reports, custom versioned reports, PDF/CSV) and Compliance Records routes."""

import csv
import io
import json
import secrets
from typing import Any, Dict, List

from flask import Blueprint, Response, g, jsonify, request

import auth
import db
import nids_security

reports_bp = Blueprint("reports", __name__, url_prefix="/api/v1")

REPORT_TYPES = ("WEEKLY", "MONTHLY", "QUARTERLY", "THREAT SUMMARY", "COMPLIANCE", "INCIDENT")
COMPLIANCE_STATUSES = ("pending_review", "under_review", "compliant", "non_compliant", "requires_attention")
COMPLIANCE_REVIEW_LABELS = {
    "pending_review": "Pending",
    "under_review": "Under Review",
    "compliant": "Approved",
    "non_compliant": "Non-Compliant",
    "requires_attention": "Requires Attention",
}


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


def _safe_json_loads(raw: Any, default: Any):
    if not raw:
        return default
    try:
        return json.loads(raw)
    except Exception:
        return default


def _report_dict(row, conn=None) -> Dict[str, Any]:
    keys = row.keys()
    body = _safe_json_loads(row["body_json"] if "body_json" in keys else "{}", {})
    ev_refs = _safe_json_loads(row["evidence_refs"] if "evidence_refs" in keys else "[]", [])
    comp_id = None
    comp_status = None
    if conn is not None:
        comp = conn.execute("SELECT id, status FROM compliance_records WHERE report_id = ? LIMIT 1", (row["id"],)).fetchone()
        if comp:
            comp_id = comp["id"]
            comp_status = comp["status"]
    return {
        "id": row["id"],
        "title": row["title"],
        "name": row["title"],
        "type": row["type"],
        "reportKind": row["report_kind"] if "report_kind" in keys else "custom",
        "category": row["category"] if "category" in keys else "",
        "description": row["description"] if "description" in keys else "",
        "severity": row["severity"] if "severity" in keys else "",
        "priority": row["priority"] if "priority" in keys else "",
        "source": row["source"] if "source" in keys else "",
        "sourceIp": row["source_ip"] if "source_ip" in keys else "",
        "destIp": row["dest_ip"] if "dest_ip" in keys else "",
        "detectedAt": row["detected_at"] if "detected_at" in keys else "",
        "assignedAnalystId": row["assigned_analyst_id"] if "assigned_analyst_id" in keys else None,
        "assignedAnalystName": row["assigned_analyst_name"] if "assigned_analyst_name" in keys else "",
        "investigationDetails": row["investigation_details"] if "investigation_details" in keys else "",
        "actionsTaken": row["actions_taken"] if "actions_taken" in keys else "",
        "resolutionSummary": row["resolution_summary"] if "resolution_summary" in keys else "",
        "resolvedAt": row["resolved_at"] if "resolved_at" in keys else None,
        "evidenceRefs": ev_refs,
        "attackCategory": row["attack_category"] if "attack_category" in keys else "",
        "body": body,
        "caseId": row["case_id"] if "case_id" in keys else None,
        "alertId": row["alert_id"] if "alert_id" in keys else None,
        "complianceRecordId": comp_id,
        "complianceStatus": comp_status,
        "range": row["date_range"] if "date_range" in keys else (row["range_label"] if "range_label" in keys else "7d"),
        "format": row["format"] or "PDF",
        "status": row["status"] if "status" in keys else "published",
        "version": int(row["version"] or 1) if "version" in keys else 1,
        "size": _format_size(row["size_bytes"] if "size_bytes" in keys else 0),
        "sizeBytes": int((row["size_bytes"] if "size_bytes" in keys else 0) or 0),
        "createdAt": row["created_at"],
        "updatedAt": (row["updated_at"] if "updated_at" in keys and row["updated_at"] else row["created_at"]),
        "publishedAt": row["published_at"] if "published_at" in keys else None,
        "createdBy": row["created_by"],
        "createdById": row["created_by_id"] if "created_by_id" in keys else None,
    }


def _compliance_dict(row, conn=None) -> Dict[str, Any]:
    item = {
        "id": row["id"],
        "incidentId": row["incident_id"],
        "alertId": row["alert_id"],
        "caseId": row["case_id"],
        "reportId": row["report_id"],
        "framework": row["framework"],
        "category": row["category"],
        "severity": row["severity"],
        "resolutionDetails": row["resolution_details"],
        "evidenceRefs": _safe_json_loads(row["evidence_refs"], []),
        "status": row["status"],
        "reviewStatus": row["review_status"],
        "reviewedBy": row["reviewed_by"],
        "reviewedByName": row["reviewed_by_name"],
        "reviewedAt": row["reviewed_at"],
        "reviewReason": row["review_reason"],
        "lastUpdated": row["last_updated"],
        "createdAt": row["created_at"],
    }
    if conn is not None and row["report_id"]:
        rep = conn.execute("SELECT title, assigned_analyst_name FROM reports WHERE id = ?", (row["report_id"],)).fetchone()
        if rep:
            item["reportTitle"] = rep["title"]
            item["analystName"] = rep["assigned_analyst_name"]
    return item


def _require_auth_response():
    from auth import get_authenticated_user_with_reason

    user, err = get_authenticated_user_with_reason()
    if not user:
        return None, (jsonify({"error": err}), 401)
    g.current_user = user
    if user.get("mustChangePassword"):
        return None, (jsonify({"error": "Password change required.", "code": "PASSWORD_CHANGE_REQUIRED"}), 403)
    return user, None


def _is_compliance_reviewer(user: Dict[str, Any]) -> bool:
    return user.get("role") in ("Admin", "Compliance Reviewer", "Compliance")


def _can_access_report(conn, report_row, user: Dict[str, Any]) -> bool:
    if user.get("role") in ("Admin", "Compliance Reviewer", "Compliance"):
        return True
    keys = report_row.keys()
    kind = report_row["report_kind"] if "report_kind" in keys else "custom"
    if kind == "custom":
        return (report_row["status"] if "status" in keys else "published") == "published"
    alert_id = report_row["alert_id"] if "alert_id" in keys else None
    created_by_id = report_row["created_by_id"] if "created_by_id" in keys else None
    if created_by_id == user.get("id"):
        return True
    if alert_id is not None:
        asn = conn.execute(
            "SELECT 1 FROM alert_assignments WHERE alert_id = ? AND analyst_id = ? AND assignment_status != 'Reassigned' LIMIT 1",
            (alert_id, user.get("id")),
        ).fetchone()
        return asn is not None
    return False


@reports_bp.get("/reports")
def list_reports():
    user, error = _require_auth_response()
    if error:
        return error

    use_paginated = any(
        k in request.args
        for k in ("page", "perPage", "paginated", "reportKind", "severity", "priority", "status", "search", "dateFrom", "dateTo", "sortBy", "type")
    )

    conn = db.get_connection()
    try:
        if not use_paginated:
            rows = conn.execute("SELECT * FROM reports ORDER BY created_at DESC").fetchall()
            visible = [_report_dict(r, conn) for r in rows if _can_access_report(conn, r, user)]
            return jsonify(visible), 200

        try:
            page = max(1, int(request.args.get("page", 1)))
        except ValueError:
            page = 1
        try:
            per_page = max(1, min(100, int(request.args.get("perPage", 20))))
        except ValueError:
            per_page = 20

        where_clauses = ["1=1"]
        params: List[Any] = []

        if user.get("role") not in ("Admin", "Compliance Reviewer", "Compliance"):
            where_clauses.append(
                "((report_kind = 'custom' AND status = 'published') OR created_by_id = ? OR "
                "(alert_id IS NOT NULL AND EXISTS (SELECT 1 FROM alert_assignments aa WHERE aa.alert_id = reports.alert_id AND aa.analyst_id = ? AND aa.assignment_status != 'Reassigned')))"
            )
            params.extend([user["id"], user["id"]])

        f_kind = (request.args.get("reportKind") or request.args.get("type") or "").strip().lower()
        if f_kind and f_kind != "all":
            if f_kind in ("automatic", "custom"):
                where_clauses.append("lower(report_kind) = ?")
                params.append(f_kind)
            else:
                where_clauses.append("lower(type) = ?")
                params.append(f_kind)

        f_sev = (request.args.get("severity") or "").strip()
        if f_sev and f_sev.lower() != "all":
            where_clauses.append("lower(severity) = ?")
            params.append(f_sev.lower())

        f_prio = (request.args.get("priority") or "").strip()
        if f_prio and f_prio.lower() != "all":
            where_clauses.append("lower(priority) = ?")
            params.append(f_prio.lower())

        f_status = (request.args.get("status") or "").strip()
        if f_status and f_status.lower() != "all":
            where_clauses.append("lower(status) = ?")
            params.append(f_status.lower())

        f_from = (request.args.get("dateFrom") or "").strip()
        if f_from:
            where_clauses.append("substr(created_at, 1, 10) >= ?")
            params.append(f_from[:10])

        f_to = (request.args.get("dateTo") or "").strip()
        if f_to:
            where_clauses.append("substr(created_at, 1, 10) <= ?")
            params.append(f_to[:10])

        f_search = (request.args.get("search") or "").strip().lower()
        if f_search:
            where_clauses.append(
                "(lower(id) LIKE ? OR lower(title) LIKE ? OR lower(category) LIKE ? OR lower(description) LIKE ? OR lower(COALESCE(case_id, '')) LIKE ? OR CAST(COALESCE(alert_id, '') AS TEXT) LIKE ?)"
            )
            like = f"%{f_search}%"
            params.extend([like, like, like, like, like, like])

        sort_col_map = {
            "createdAt": "created_at",
            "title": "title",
            "severity": "severity",
            "priority": "priority",
            "status": "status",
            "version": "version",
        }
        sort_by = sort_col_map.get(request.args.get("sortBy", "createdAt"), "created_at")
        sort_dir = "ASC" if (request.args.get("sortDir", "desc").lower() == "asc") else "DESC"

        where_sql = " AND ".join(where_clauses)
        total = conn.execute(f"SELECT COUNT(*) FROM reports WHERE {where_sql}", params).fetchone()[0]
        offset = (page - 1) * per_page
        rows = conn.execute(
            f"SELECT * FROM reports WHERE {where_sql} ORDER BY {sort_by} {sort_dir}, id DESC LIMIT ? OFFSET ?",
            params + [per_page, offset],
        ).fetchall()
        items = [_report_dict(r, conn) for r in rows]
        return jsonify({"reports": items, "total": total, "page": page, "perPage": per_page}), 200
    finally:
        conn.close()


@reports_bp.get("/reports/<report_id>")
def get_report_detail(report_id: str):
    user, error = _require_auth_response()
    if error:
        return error

    conn = db.get_connection()
    try:
        row = conn.execute("SELECT * FROM reports WHERE id = ?", (report_id,)).fetchone()
        if not row:
            return jsonify({"error": "Report not found."}), 404
        if not _can_access_report(conn, row, user):
            return jsonify({"error": "Not authorised to view this report."}), 403

        item = _report_dict(row, conn)
        if item["alertId"] is not None:
            a = conn.execute("SELECT id, attack_type, priority, status, source_ip, dest_ip, created_at FROM alerts WHERE id = ?", (item["alertId"],)).fetchone()
            item["alert"] = dict(a) if a else None
        else:
            item["alert"] = None

        if item["caseId"]:
            c = conn.execute("SELECT id, alert_id, classification, rationale, requires_escalation, incident_id, incident_code, analyst_name, created_at FROM case_reports WHERE id = ?", (item["caseId"],)).fetchone()
            item["case"] = dict(c) if c else None
        else:
            item["case"] = None

        comp = conn.execute("SELECT * FROM compliance_records WHERE report_id = ? LIMIT 1", (report_id,)).fetchone()
        item["complianceRecord"] = _compliance_dict(comp) if comp else None

        ver_count = conn.execute("SELECT COUNT(*) FROM report_versions WHERE report_id = ?", (report_id,)).fetchone()[0]
        item["versionCount"] = int(ver_count or 0)
        return jsonify(item), 200
    finally:
        conn.close()


@reports_bp.post("/reports")
def create_report():
    user, error = _require_auth_response()
    if error:
        return error

    payload = request.get_json(silent=True) or {}
    is_structured_custom = (
        payload.get("reportKind") == "custom"
        or "body" in payload
        or payload.get("status") in ("draft", "published")
        or "category" in payload
    )

    if is_structured_custom and user.get("role") != "Admin":
        return jsonify({"error": "Not authorised: Admin role required to create custom reports."}), 403

    title = str(payload.get("title") or "").strip()
    if is_structured_custom and not title:
        return jsonify({"error": "Report title is required."}), 400

    rtype = str(payload.get("type") or payload.get("category") or "WEEKLY").strip().upper()[:40] or "WEEKLY"
    fmt = str(payload.get("format") or "PDF").strip().upper()[:16] or "PDF"
    date_range = str(payload.get("dateRange") or payload.get("range") or "7d").strip()[:120] or "7d"
    if not title:
        title = f"{rtype.title()} Threat Summary ({date_range})"

    status = str(payload.get("status") or ("draft" if is_structured_custom else "READY")).strip()
    if is_structured_custom and status not in ("draft", "published"):
        return jsonify({"error": "Custom report status must be 'draft' or 'published'."}), 400

    category = str(payload.get("category") or "").strip()
    description = str(payload.get("description") or "").strip()
    severity = str(payload.get("severity") or "").strip()
    prio = str(payload.get("priority") or "").strip()
    body = payload.get("body") if isinstance(payload.get("body"), dict) else {}

    rid = f"RPT-{secrets.token_hex(4).upper()}"
    now_iso = db.utc_now_iso()
    pub_at = now_iso if status == "published" else None

    conn = db.get_connection()
    try:
        conn.execute(
            """
            INSERT INTO reports (
                id, title, type, date_range, format, status, size_bytes,
                created_by, created_by_id, created_at,
                report_kind, category, description, severity, priority,
                body_json, version, updated_at, published_at
            ) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?, 'custom', ?, ?, ?, ?, ?, 1, ?, ?)
            """,
            (
                rid,
                title[:200],
                rtype,
                date_range,
                fmt,
                status,
                user["name"],
                user["id"],
                now_iso,
                category,
                description,
                severity,
                prio,
                json.dumps(body),
                now_iso,
                pub_at,
            ),
        )
        if is_structured_custom:
            snapshot = json.dumps({"title": title[:200], "category": category, "description": description, "status": status, "body": body})
            conn.execute(
                """
                INSERT INTO report_versions (report_id, version, snapshot_json, edited_by, edited_by_name, edited_at)
                VALUES (?, 1, ?, ?, ?, ?)
                """,
                (rid, snapshot, user["id"], user["name"], now_iso),
            )
        db.add_audit_log(
            conn,
            user["name"],
            user["role"],
            "REPORT_GENERATE",
            rid,
            f"Created {rtype} report (status={status})",
            "Low",
            _client_ip(),
            user_id=user["id"],
            entity_type="report",
            entity_id=rid,
        )
        conn.commit()
        row = conn.execute("SELECT * FROM reports WHERE id = ?", (rid,)).fetchone()
        return jsonify(_report_dict(row, conn)), 201
    finally:
        conn.close()


@reports_bp.put("/reports/<report_id>")
@auth.require_admin
def update_custom_report(report_id: str):
    """Edit a custom report and record a new version snapshot."""
    user = g.current_user
    payload = request.get_json(silent=True) or {}

    conn = db.get_connection()
    try:
        row = conn.execute("SELECT * FROM reports WHERE id = ?", (report_id,)).fetchone()
        if not row:
            return jsonify({"error": "Report not found."}), 404
        if (row["report_kind"] or "custom") == "automatic":
            return jsonify({"error": "Automatic case reports are immutable and cannot be edited."}), 400

        title = str(payload.get("title") if payload.get("title") is not None else row["title"]).strip()
        if not title:
            return jsonify({"error": "Report title cannot be empty."}), 400

        category = str(payload.get("category") if payload.get("category") is not None else row["category"]).strip()
        description = str(payload.get("description") if payload.get("description") is not None else row["description"]).strip()
        severity = str(payload.get("severity") if payload.get("severity") is not None else row["severity"]).strip()
        prio = str(payload.get("priority") if payload.get("priority") is not None else row["priority"]).strip()
        body = payload.get("body") if isinstance(payload.get("body"), dict) else _safe_json_loads(row["body_json"], {})
        new_version = int(row["version"] or 1) + 1
        now_iso = db.utc_now_iso()

        conn.execute(
            """
            UPDATE reports
            SET title = ?, category = ?, description = ?, severity = ?, priority = ?,
                body_json = ?, version = ?, updated_at = ?
            WHERE id = ?
            """,
            (title[:200], category, description, severity, prio, json.dumps(body), new_version, now_iso, report_id),
        )
        snapshot = json.dumps({"title": title[:200], "category": category, "description": description, "status": row["status"], "body": body})
        conn.execute(
            """
            INSERT INTO report_versions (report_id, version, snapshot_json, edited_by, edited_by_name, edited_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (report_id, new_version, snapshot, user["id"], user["name"], now_iso),
        )
        db.add_audit_log(
            conn,
            user["name"],
            user["role"],
            "REPORT_EDITED",
            report_id,
            f"Updated report {report_id} to v{new_version}",
            "Low",
            _client_ip(),
            user_id=user["id"],
            entity_type="report",
            entity_id=report_id,
        )
        conn.commit()
        updated = conn.execute("SELECT * FROM reports WHERE id = ?", (report_id,)).fetchone()
        return jsonify(_report_dict(updated, conn)), 200
    finally:
        conn.close()


@reports_bp.post("/reports/<report_id>/publish")
@auth.require_admin
def publish_custom_report(report_id: str):
    """Publish a draft custom report and audit-log the action."""
    user = g.current_user
    conn = db.get_connection()
    try:
        row = conn.execute("SELECT * FROM reports WHERE id = ?", (report_id,)).fetchone()
        if not row:
            return jsonify({"error": "Report not found."}), 404
        now_iso = db.utc_now_iso()
        conn.execute(
            "UPDATE reports SET status = 'published', published_at = COALESCE(published_at, ?), updated_at = ? WHERE id = ?",
            (now_iso, now_iso, report_id),
        )
        db.add_audit_log(
            conn,
            user["name"],
            user["role"],
            "REPORT_PUBLISHED",
            report_id,
            f"Published report {report_id} (v{row['version'] or 1})",
            "Low",
            _client_ip(),
            user_id=user["id"],
            entity_type="report",
            entity_id=report_id,
        )
        conn.commit()
        updated = conn.execute("SELECT * FROM reports WHERE id = ?", (report_id,)).fetchone()
        return jsonify(_report_dict(updated, conn)), 200
    finally:
        conn.close()


@reports_bp.get("/reports/<report_id>/versions")
def get_report_versions(report_id: str):
    user, error = _require_auth_response()
    if error:
        return error
    conn = db.get_connection()
    try:
        row = conn.execute("SELECT * FROM reports WHERE id = ?", (report_id,)).fetchone()
        if not row:
            return jsonify({"error": "Report not found."}), 404
        if not _can_access_report(conn, row, user):
            return jsonify({"error": "Not authorised."}), 403
        rows = conn.execute(
            "SELECT * FROM report_versions WHERE report_id = ? ORDER BY version DESC",
            (report_id,),
        ).fetchall()
        return jsonify(
            {
                "reportId": report_id,
                "versions": [
                    {
                        "id": v["id"],
                        "reportId": v["report_id"],
                        "version": v["version"],
                        "snapshot": _safe_json_loads(v["snapshot_json"], {}),
                        "editedBy": v["edited_by"],
                        "editedByName": v["edited_by_name"],
                        "editedAt": v["edited_at"],
                    }
                    for v in rows
                ],
            }
        ), 200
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


def _build_csv(alerts: List[Any]) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf)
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
    for a in alerts:
        writer.writerow(
            [
                a["id"],
                _csv_escape(a["created_at"]),
                _csv_escape(a["attack_type"]),
                _csv_escape(a["priority"]),
                a["priority_score"],
                a["confidence"],
                _csv_escape(a["status"]),
                _csv_escape(a["source_ip"]),
                _csv_escape(a["dest_ip"]),
                a["src_port"],
                a["dst_port"],
                _csv_escape(a["protocol"]),
            ]
        )
    return buf.getvalue().encode("utf-8")


def _pdf_escape(text: str) -> str:
    return (
        text.replace("\\", "\\\\")
        .replace("(", "\\(")
        .replace(")", "\\)")
        .encode("latin-1", errors="replace")
        .decode("latin-1")
    )


def _render_pdf_lines(lines: List[str]) -> bytes:
    ops = ["BT", "/F1 11 Tf", "50 750 Td", "15 TL"]
    for idx, line in enumerate(lines[:44]):
        safe = _pdf_escape(line[:96])
        if idx == 0:
            ops.append(f"({safe}) Tj")
        else:
            ops.append(f"T* ({safe}) Tj")
    ops.append("ET")
    stream = "\n".join(ops)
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
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_at}\n%%EOF".encode("ascii")
    )
    return bytes(out)


def _build_report_pdf(meta: Dict[str, Any]) -> bytes:
    lines = [
        f"NIDS Report: {meta.get('title', 'Report')}",
        f"Report ID: {meta.get('id')} | Kind: {meta.get('reportKind')} | Status: {meta.get('status')} | v{meta.get('version', 1)}",
        f"Category: {meta.get('category') or '—'} | Severity: {meta.get('severity') or '—'} | Priority: {meta.get('priority') or '—'}",
        f"Created By: {meta.get('createdBy') or '—'} | Created At: {meta.get('createdAt') or '—'}",
        "--------------------------------------------------------------------------------",
    ]
    if meta.get("reportKind") == "automatic":
        lines.extend([
            f"Alert ID: #{meta.get('alertId')} | Case ID: {meta.get('caseId')} | Compliance: {meta.get('complianceRecordId') or '—'}",
            f"Source Engine: {meta.get('source') or '—'} | Attack Category: {meta.get('attackCategory') or '—'}",
            f"Endpoints: {meta.get('sourceIp') or '—'} -> {meta.get('destIp') or '—'}",
            f"Detected At: {meta.get('detectedAt') or '—'} | Resolved At: {meta.get('resolvedAt') or '—'}",
            f"Assigned Analyst: {meta.get('assignedAnalystName') or '—'}",
            f"Resolution Summary: {meta.get('resolutionSummary') or '—'}",
            f"Actions Taken: {meta.get('actionsTaken') or '—'}",
            f"Investigation Details: {(meta.get('investigationDetails') or '—')[:180]}",
        ])
    else:
        body = meta.get("body") or {}
        lines.extend([
            f"Description: {meta.get('description') or '—'}",
            f"Reporting Period: {body.get('reportingPeriod') or meta.get('range') or '—'}",
            f"Incident Details: {body.get('incidentDetails') or '—'}",
            f"Findings: {body.get('findings') or '—'}",
            f"Investigation Summary: {body.get('investigationSummary') or '—'}",
            f"Actions Taken: {body.get('actionsTaken') or '—'}",
            f"Recommendations: {body.get('recommendations') or '—'}",
            f"Compliance References: {body.get('complianceReferences') or '—'}",
            f"Conclusion: {body.get('conclusion') or '—'}",
        ])
    return _render_pdf_lines(lines)


@reports_bp.get("/reports/<report_id>/pdf")
def export_report_pdf(report_id: str):
    user, error = _require_auth_response()
    if error:
        return error
    conn = db.get_connection()
    try:
        row = conn.execute("SELECT * FROM reports WHERE id = ?", (report_id,)).fetchone()
        if not row:
            return jsonify({"error": "Report not found."}), 404
        if not _can_access_report(conn, row, user):
            return jsonify({"error": "Not authorised to export this report."}), 403
        meta = _report_dict(row, conn)
        pdf_bytes = _build_report_pdf(meta)
        conn.execute("UPDATE reports SET size_bytes = ? WHERE id = ?", (len(pdf_bytes), report_id))
        db.add_audit_log(
            conn,
            user["name"],
            user["role"],
            "REPORT_PDF_EXPORT",
            report_id,
            f"Exported PDF for {report_id} ({len(pdf_bytes)} bytes)",
            "Low",
            _client_ip(),
            user_id=user["id"],
            entity_type="report",
            entity_id=report_id,
        )
        conn.commit()
        return Response(
            pdf_bytes,
            mimetype="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="{report_id}.pdf"'},
        )
    finally:
        conn.close()


@reports_bp.get("/reports/<report_id>/download")
def download_report(report_id: str):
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
        meta = _report_dict(row, conn)

        if fmt == "CSV":
            payload = _build_csv(alerts)
            mimetype = "text/csv; charset=utf-8"
            extension = "csv"
        elif fmt == "JSON":
            payload = json.dumps({"report": meta, "alerts": [dict(r) for r in alerts]}, indent=2).encode("utf-8")
            mimetype = "application/json; charset=utf-8"
            extension = "json"
        else:
            payload = _build_report_pdf(meta)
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
        return Response(
            payload,
            mimetype=mimetype,
            headers={"Content-Disposition": f'attachment; filename="{report_id}.{extension}"'},
        )
    finally:
        conn.close()


# ── Compliance Records APIs ─────────────────────────────────────────────────

@reports_bp.get("/compliance")
def list_compliance_records():
    user, error = _require_auth_response()
    if error:
        return error

    try:
        page = max(1, int(request.args.get("page", 1)))
    except ValueError:
        page = 1
    try:
        per_page = max(1, min(100, int(request.args.get("perPage", 20))))
    except ValueError:
        per_page = 20

    where_clauses = ["1=1"]
    params: List[Any] = []

    if not _is_compliance_reviewer(user):
        where_clauses.append(
            "(alert_id IS NOT NULL AND EXISTS (SELECT 1 FROM alert_assignments aa WHERE aa.alert_id = compliance_records.alert_id AND aa.analyst_id = ? AND aa.assignment_status != 'Reassigned'))"
        )
        params.append(user["id"])

    f_fw = (request.args.get("framework") or "").strip()
    if f_fw and f_fw.lower() != "all":
        where_clauses.append("lower(framework) = ?")
        params.append(f_fw.lower())

    f_status = (request.args.get("status") or "").strip()
    if f_status and f_status.lower() != "all":
        where_clauses.append("lower(status) = ?")
        params.append(f_status.lower())

    f_rev = (request.args.get("reviewStatus") or "").strip()
    if f_rev and f_rev.lower() != "all":
        where_clauses.append("lower(review_status) = ?")
        params.append(f_rev.lower())

    f_from = (request.args.get("dateFrom") or "").strip()
    if f_from:
        where_clauses.append("substr(last_updated, 1, 10) >= ?")
        params.append(f_from[:10])

    f_to = (request.args.get("dateTo") or "").strip()
    if f_to:
        where_clauses.append("substr(last_updated, 1, 10) <= ?")
        params.append(f_to[:10])

    f_search = (request.args.get("search") or "").strip().lower()
    if f_search:
        where_clauses.append(
            "(lower(id) LIKE ? OR lower(framework) LIKE ? OR lower(category) LIKE ? OR lower(resolution_details) LIKE ? OR lower(report_id) LIKE ? OR CAST(COALESCE(alert_id, '') AS TEXT) LIKE ?)"
        )
        like = f"%{f_search}%"
        params.extend([like, like, like, like, like, like])

    where_sql = " AND ".join(where_clauses)
    conn = db.get_connection()
    try:
        total = conn.execute(f"SELECT COUNT(*) FROM compliance_records WHERE {where_sql}", params).fetchone()[0]
        offset = (page - 1) * per_page
        rows = conn.execute(
            f"SELECT * FROM compliance_records WHERE {where_sql} ORDER BY last_updated DESC, id DESC LIMIT ? OFFSET ?",
            params + [per_page, offset],
        ).fetchall()
        records = [_compliance_dict(r, conn) for r in rows]

        summary_row = conn.execute(
            f"""
            SELECT
                COUNT(*) AS total,
                SUM(CASE WHEN status = 'pending_review' THEN 1 ELSE 0 END) AS pending_review,
                SUM(CASE WHEN status = 'under_review' THEN 1 ELSE 0 END) AS under_review,
                SUM(CASE WHEN status = 'compliant' THEN 1 ELSE 0 END) AS compliant,
                SUM(CASE WHEN status IN ('non_compliant', 'requires_attention') THEN 1 ELSE 0 END) AS attention
            FROM compliance_records WHERE {where_sql}
            """,
            params,
        ).fetchone()
        summary = {
            "total": int(summary_row["total"] or 0),
            "pending_review": int(summary_row["pending_review"] or 0),
            "under_review": int(summary_row["under_review"] or 0),
            "compliant": int(summary_row["compliant"] or 0),
            "attention": int(summary_row["attention"] or 0),
        }
        return jsonify({"records": records, "total": total, "page": page, "perPage": per_page, "summary": summary}), 200
    finally:
        conn.close()


@reports_bp.get("/compliance/<comp_id>")
def get_compliance_detail(comp_id: str):
    user, error = _require_auth_response()
    if error:
        return error

    conn = db.get_connection()
    try:
        row = conn.execute("SELECT * FROM compliance_records WHERE id = ?", (comp_id,)).fetchone()
        if not row:
            return jsonify({"error": "Compliance record not found."}), 404
        if not _is_compliance_reviewer(user):
            asn = conn.execute(
                "SELECT 1 FROM alert_assignments WHERE alert_id = ? AND analyst_id = ? AND assignment_status != 'Reassigned' LIMIT 1",
                (row["alert_id"], user["id"]),
            ).fetchone()
            if not asn:
                return jsonify({"error": "Not authorised to view this compliance record."}), 403

        item = _compliance_dict(row, conn)
        if row["alert_id"] is not None:
            a = conn.execute("SELECT id, attack_type, priority, status, source_ip, dest_ip, created_at FROM alerts WHERE id = ?", (row["alert_id"],)).fetchone()
            item["alert"] = dict(a) if a else None
        if row["report_id"]:
            rep = conn.execute("SELECT * FROM reports WHERE id = ?", (row["report_id"],)).fetchone()
            item["report"] = _report_dict(rep, conn) if rep else None
        return jsonify(item), 200
    finally:
        conn.close()


@reports_bp.patch("/compliance/<comp_id>/status")
def update_compliance_status(comp_id: str):
    user, error = _require_auth_response()
    if error:
        return error
    if not _is_compliance_reviewer(user):
        return jsonify({"error": "Not authorised: Compliance Reviewer or Admin role required."}), 403

    payload = request.get_json(silent=True) or {}
    new_status = str(payload.get("status") or "").strip()
    reason = str(payload.get("reason") or "").strip()

    if new_status not in COMPLIANCE_STATUSES:
        return jsonify({"error": f"Invalid compliance status. Allowed: {', '.join(COMPLIANCE_STATUSES)}."}), 400
    if len(reason) < 3:
        return jsonify({"error": "A review reason (at least 3 characters) is required."}), 400

    conn = db.get_connection()
    try:
        row = conn.execute("SELECT * FROM compliance_records WHERE id = ?", (comp_id,)).fetchone()
        if not row:
            return jsonify({"error": "Compliance record not found."}), 404

        old_status = row["status"]
        now_iso = db.utc_now_iso()
        rev_label = COMPLIANCE_REVIEW_LABELS.get(new_status, "Reviewed")

        conn.execute(
            """
            UPDATE compliance_records
            SET status = ?, review_status = ?, reviewed_by = ?, reviewed_by_name = ?,
                reviewed_at = ?, review_reason = ?, last_updated = ?
            WHERE id = ?
            """,
            (new_status, rev_label, user["id"], user["name"], now_iso, reason, now_iso, comp_id),
        )
        db.add_audit_log(
            conn,
            user["name"],
            user["role"],
            "COMPLIANCE_STATUS_CHANGED",
            comp_id,
            f"Changed compliance {comp_id} from {old_status} to {new_status}: {reason}",
            row["severity"] or "Medium",
            _client_ip(),
            user_id=user["id"],
            entity_type="compliance",
            entity_id=comp_id,
        )
        conn.commit()
        updated = conn.execute("SELECT * FROM compliance_records WHERE id = ?", (comp_id,)).fetchone()
        return jsonify(_compliance_dict(updated, conn)), 200
    finally:
        conn.close()
