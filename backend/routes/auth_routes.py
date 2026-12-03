"""Authentication, OTP, session, and password recovery routes."""

import secrets
import time
from flask import Blueprint, g, jsonify, request
from werkzeug.security import check_password_hash, generate_password_hash

import auth
import config
import db

auth_bp = Blueprint("auth", __name__, url_prefix="/api/v1/auth")


@auth_bp.post("/login")
def login():
    data = request.get_json(silent=True) or {}
    ident = str(data.get("email", "")).strip().lower()
    password = str(data.get("password", ""))
    if not ident or not password:
        return jsonify({"error": "Email and password are required."}), 400

    conn = db.get_connection()
    try:
        row = conn.execute(
            "SELECT * FROM users WHERE lower(email) = ? OR lower(username) = ?",
            (ident, ident),
        ).fetchone()
        if not row or not check_password_hash(row["password_hash"], password):
            return jsonify({"error": "Incorrect email or password."}), 401
        if row["status"] != "Active":
            return jsonify({"error": "This account has been disabled. Contact an administrator."}), 403

        user = db.row_to_user_dict(row)
        temp_token, _ = auth.sign_token({"kind": "pending_otp", "sub": user["id"]}, ttl_seconds=300)
        return jsonify({"otpRequired": True, "tempToken": temp_token, "user": user})
    finally:
        conn.close()


@auth_bp.post("/otp/verify")
def verify_otp():
    data = request.get_json(silent=True) or {}
    temp_token = str(data.get("tempToken", ""))
    code = str(data.get("code", "")).strip()

    pending = auth.verify_token(temp_token)
    if not pending or pending.get("kind") != "pending_otp":
        return jsonify({"error": "Session expired. Please sign in again."}), 401
    if code != str(config.DEV_OTP_CODE):
        return jsonify({"error": "Invalid 6-digit verification code."}), 401

    user_id = pending.get("sub")
    conn = db.get_connection()
    try:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if not row or row["status"] != "Active":
            return jsonify({"error": "Account not found or disabled."}), 401

        now_iso = db.utc_now_iso()
        sid = "SES-" + secrets.token_hex(4).upper()
        conn.execute("UPDATE users SET last_login = ? WHERE id = ?", (now_iso, user_id))
        conn.execute(
            "INSERT INTO sessions (id, user_id, device, ip, started, last_active, active) VALUES (?, ?, ?, ?, ?, ?, 1)",
            (
                sid,
                user_id,
                request.headers.get("User-Agent", "Browser")[:60],
                request.remote_addr or "127.0.0.1",
                now_iso,
                "Active now",
            ),
        )
        db.add_audit_log(conn, row["name"], row["role"], "LOGIN", row["email"], "Signed in with OTP", "Low", request.remote_addr or "127.0.0.1")
        conn.commit()
        updated = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        user = db.row_to_user_dict(updated)
        token, expires_at = auth.sign_token({"kind": "session", "sub": user["id"], "role": user["role"], "sid": sid})
        return jsonify({"token": token, "expiresAt": expires_at, "user": user})
    finally:
        conn.close()


@auth_bp.post("/register")
def register():
    data = request.get_json(silent=True) or {}
    name = str(data.get("name", "")).strip()
    email = str(data.get("email", "")).strip().lower()
    password = str(data.get("password", ""))
    if not name or not email or not password:
        return jsonify({"error": "All required fields must be filled."}), 400
    if len(password) < 8:
        return jsonify({"error": "Password must be at least 8 characters."}), 400

    conn = db.get_connection()
    try:
        exists = conn.execute("SELECT id FROM users WHERE lower(email) = ?", (email,)).fetchone()
        if exists:
            return jsonify({"error": "An account with this email already exists."}), 409
        count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        uid = f"usr-{count + 1:03d}"
        username = email.split("@")[0]
        conn.execute(
            """
            INSERT INTO users (id, name, username, email, password_hash, role, job_title, shift, station, gateway, status, mfa_enabled, can_download_reports)
            VALUES (?, ?, ?, ?, ?, 'Analyst', ?, ?, ?, 'Campus Border Gateway (eth0)', 'Active', 1, 0)
            """,
            (
                uid,
                name,
                username,
                email,
                generate_password_hash(password),
                data.get("jobTitle") or "SOC Security Analyst",
                data.get("shift") or "Day Shift (08:00-16:00 UTC)",
                f"SOC-ANALYST-{count + 1:02d}",
            ),
        )
        db.add_audit_log(conn, name, "Analyst", "USER_REGISTER", email, "Self-registered Analyst onboarding", "Low", request.remote_addr or "127.0.0.1")
        conn.commit()
        row = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
        return jsonify(db.row_to_user_dict(row)), 201
    finally:
        conn.close()


@auth_bp.post("/forgot-password")
def forgot_password():
    data = request.get_json(silent=True) or {}
    email = str(data.get("email", "")).strip().lower()
    token = "rst-" + secrets.token_hex(6)
    conn = db.get_connection()
    try:
        conn.execute("DELETE FROM reset_tokens WHERE lower(email) = ?", (email,))
        conn.execute(
            "INSERT INTO reset_tokens (token, email, expires_at) VALUES (?, ?, ?)",
            (token, email, time.time() + 900),
        )
        conn.commit()
    finally:
        conn.close()
    return jsonify(
        {
            "message": "If an account exists for this email, a reset link has been sent.",
            "resetUrl": f"reset-password.html?token={token}",
        }
    )


@auth_bp.get("/reset-password/validate")
def validate_reset_token():
    token = str(request.args.get("token", "")).strip()
    if not token:
        return jsonify({"error": "Missing reset token."}), 400
    conn = db.get_connection()
    try:
        rec = conn.execute("SELECT * FROM reset_tokens WHERE token = ?", (token,)).fetchone()
        if not rec:
            return jsonify({"error": "This reset link is invalid or has expired."}), 400
        if time.time() >= float(rec["expires_at"]):
            conn.execute("DELETE FROM reset_tokens WHERE token = ?", (token,))
            conn.commit()
            return jsonify({"error": "This reset link has expired."}), 400
        return jsonify({"valid": True})
    finally:
        conn.close()


@auth_bp.post("/reset-password")
def reset_password():
    data = request.get_json(silent=True) or {}
    token = str(data.get("token", "")).strip()
    new_pwd = str(data.get("newPassword", ""))
    if not token or len(new_pwd) < 8:
        return jsonify({"error": "Valid token and password (min 8 characters) are required."}), 400

    conn = db.get_connection()
    try:
        rec = conn.execute("SELECT * FROM reset_tokens WHERE token = ?", (token,)).fetchone()
        if not rec or time.time() >= float(rec["expires_at"]):
            conn.execute("DELETE FROM reset_tokens WHERE token = ?", (token,))
            conn.commit()
            return jsonify({"error": "This reset link is invalid or has expired."}), 400
        conn.execute("UPDATE users SET password_hash = ? WHERE lower(email) = ?", (generate_password_hash(new_pwd), rec["email"].lower()))
        conn.execute("DELETE FROM reset_tokens WHERE token = ?", (token,))
        conn.commit()
        return jsonify({"message": "Password updated successfully."})
    finally:
        conn.close()


@auth_bp.get("/me")
@auth.require_auth
def me():
    return jsonify(g.current_user)


@auth_bp.post("/logout")
@auth.require_auth
def logout():
    sid = g.current_user.get("_session_id")
    if sid:
        conn = db.get_connection()
        try:
            conn.execute("UPDATE sessions SET active = 0 WHERE id = ?", (sid,))
            conn.commit()
        finally:
            conn.close()
    return jsonify({"message": "Signed out."})


@auth_bp.post("/change-password")
@auth.require_auth
def change_password():
    data = request.get_json(silent=True) or {}
    curr = str(data.get("currentPassword", ""))
    new_pwd = str(data.get("newPassword", ""))
    if len(new_pwd) < 8:
        return jsonify({"error": "New password must be at least 8 characters."}), 400

    conn = db.get_connection()
    try:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (g.current_user["id"],)).fetchone()
        if not row or not check_password_hash(row["password_hash"], curr):
            return jsonify({"error": "Current password is incorrect."}), 400
        conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (generate_password_hash(new_pwd), row["id"]))
        db.add_audit_log(conn, row["name"], row["role"], "PASSWORD_CHANGE", row["email"], "User changed own password")
        conn.commit()
        return jsonify({"message": "Password updated."})
    finally:
        conn.close()


@auth_bp.post("/otp/reenroll")
@auth.require_auth
def reenroll_otp():
    conn = db.get_connection()
    try:
        conn.execute("UPDATE users SET mfa_enabled = 1 WHERE id = ?", (g.current_user["id"],))
        db.add_audit_log(conn, g.current_user["name"], g.current_user["role"], "OTP_REENROLL", g.current_user["email"], "Re-enrolled authenticator app")
        conn.commit()
    finally:
        conn.close()
    return jsonify({"mfaEnabled": True, "otpUri": f"otpauth://totp/NIDS:{g.current_user['email']}?secret=JBSWY3DPEHPK3PXP&issuer=NIDS"})


@auth_bp.get("/sessions")
@auth.require_auth
def list_sessions():
    cur_sid = g.current_user.get("_session_id")
    conn = db.get_connection()
    try:
        rows = conn.execute("SELECT * FROM sessions WHERE user_id = ? AND active = 1 ORDER BY started DESC", (g.current_user["id"],)).fetchall()
        return jsonify(
            [
                {
                    "id": r["id"],
                    "device": r["device"],
                    "ip": r["ip"],
                    "started": r["started"],
                    "lastActive": r["last_active"],
                    "current": r["id"] == cur_sid,
                }
                for r in rows
            ]
        )
    finally:
        conn.close()


@auth_bp.post("/sessions/revoke-others")
@auth.require_auth
def revoke_other_sessions():
    cur_sid = g.current_user.get("_session_id")
    conn = db.get_connection()
    try:
        conn.execute("UPDATE sessions SET active = 0 WHERE user_id = ? AND id != ?", (g.current_user["id"], cur_sid or ""))
        db.add_audit_log(conn, g.current_user["name"], g.current_user["role"], "SESSIONS_REVOKED", "self", "Signed out all other active sessions")
        conn.commit()
        rows = conn.execute("SELECT * FROM sessions WHERE user_id = ? AND active = 1", (g.current_user["id"],)).fetchall()
        return jsonify([{"id": r["id"], "device": r["device"], "ip": r["ip"], "started": r["started"], "lastActive": r["last_active"], "current": True} for r in rows])
    finally:
        conn.close()


@auth_bp.get("/tokens")
@auth.require_auth
def list_tokens():
    return jsonify([])
