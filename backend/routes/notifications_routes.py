"""User Notifications routes (own notifications only)."""

from flask import Blueprint, g, jsonify, request

import auth
import db

notifications_bp = Blueprint("notifications", __name__, url_prefix="/api/v1/notifications")


@notifications_bp.get("")
@auth.require_auth
def list_notifications():
    page = max(1, int(request.args.get("page", 1)))
    page_size = max(1, min(100, int(request.args.get("pageSize", 20))))
    unread_only = str(request.args.get("unread") or "").strip().lower() in ("1", "true", "yes")

    where = ["recipient_id = ?"]
    params = [g.current_user["id"]]
    if unread_only:
        where.append("is_read = 0")

    where_sql = " AND ".join(where)
    conn = db.get_connection()
    try:
        total = conn.execute(f"SELECT COUNT(*) FROM notifications WHERE {where_sql}", params).fetchone()[0]
        unread_count = conn.execute(
            "SELECT COUNT(*) FROM notifications WHERE recipient_id = ? AND is_read = 0",
            (g.current_user["id"],),
        ).fetchone()[0]
        rows = conn.execute(
            f"SELECT * FROM notifications WHERE {where_sql} ORDER BY created_at DESC LIMIT ? OFFSET ?",
            params + [page_size, (page - 1) * page_size],
        ).fetchall()
        return jsonify(
            {
                "data": [dict(r) for r in rows],
                "meta": {"page": page, "pageSize": page_size, "total": total, "unreadCount": unread_count},
            }
        ), 200
    finally:
        conn.close()


@notifications_bp.patch("/<notif_id>/read")
@auth.require_auth
def mark_notification_read(notif_id: str):
    conn = db.get_connection()
    try:
        row = conn.execute(
            "SELECT * FROM notifications WHERE id = ? AND recipient_id = ?",
            (notif_id, g.current_user["id"]),
        ).fetchone()
        if not row:
            return jsonify({"error": "Notification not found."}), 404
        now_iso = db.utc_now_iso()
        conn.execute(
            "UPDATE notifications SET is_read = 1, read_at = ? WHERE id = ?",
            (now_iso, notif_id),
        )
        conn.commit()
        return jsonify(dict(conn.execute("SELECT * FROM notifications WHERE id = ?", (notif_id,)).fetchone())), 200
    finally:
        conn.close()
