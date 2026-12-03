"""Authentication, signed session tokens, and RBAC guards for NIDS."""

import base64
import hashlib
import hmac
import json
import secrets
import time
from functools import wraps
from typing import Any, Dict, Optional, Tuple

from flask import g, jsonify, request

import config
import db


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(val: str) -> bytes:
    pad = "=" * (-len(val) % 4)
    return base64.urlsafe_b64decode(val + pad)


def sign_token(payload: Dict[str, Any], ttl_seconds: Optional[int] = None) -> Tuple[str, int]:
    """Create a compact HMAC-SHA256 signed token."""
    ttl = ttl_seconds or config.SESSION_TTL_SECONDS
    exp = int(time.time()) + ttl
    body = dict(payload)
    body["exp"] = exp
    body.setdefault("jti", secrets.token_hex(8))
    encoded = _b64url_encode(json.dumps(body, separators=(",", ":")).encode("utf-8"))
    sig = hmac.new(config.SECRET_KEY.encode("utf-8"), encoded.encode("ascii"), hashlib.sha256).digest()
    return f"{encoded}.{_b64url_encode(sig)}", exp * 1000


def verify_token(token: str) -> Optional[Dict[str, Any]]:
    """Validate signature and expiry of a signed token."""
    if not token or "." not in token:
        return None
    try:
        encoded, sig_b64 = token.split(".", 1)
        expected = hmac.new(
            config.SECRET_KEY.encode("utf-8"),
            encoded.encode("ascii"),
            hashlib.sha256,
        ).digest()
        actual = _b64url_decode(sig_b64)
        if not hmac.compare_digest(expected, actual):
            return None
        payload = json.loads(_b64url_decode(encoded).decode("utf-8"))
        if int(payload.get("exp", 0)) < int(time.time()):
            return None
        return payload
    except Exception:
        return None


def extract_bearer_token() -> Optional[str]:
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        return auth_header[7:].strip()
    # EventSource cannot easily set custom headers; allow optional ?token= for SSE streams.
    if request.args.get("token"):
        return request.args.get("token", "").strip()
    return None


def get_authenticated_user() -> Optional[Dict[str, Any]]:
    token = extract_bearer_token()
    if not token:
        return None
    payload = verify_token(token)
    if not payload or payload.get("kind") != "session":
        return None

    user_id = payload.get("sub")
    sid = payload.get("sid")
    conn = db.get_connection()
    try:
        if sid:
            sess = conn.execute(
                "SELECT active FROM sessions WHERE id = ? AND user_id = ?",
                (sid, user_id),
            ).fetchone()
            if not sess or not sess["active"]:
                return None
            conn.execute(
                "UPDATE sessions SET last_active = ? WHERE id = ?",
                ("Active now", sid),
            )
            conn.commit()
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if not row or row["status"] != "Active":
            return None
        user = db.row_to_user_dict(row)
        user["_session_id"] = sid
        return user
    finally:
        conn.close()


def require_auth(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = get_authenticated_user()
        if not user:
            return jsonify({"error": "Authentication required or session expired."}), 401
        g.current_user = user
        return fn(*args, **kwargs)

    return wrapper


def require_admin(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = get_authenticated_user()
        if not user:
            return jsonify({"error": "Authentication required or session expired."}), 401
        if user.get("role") != "Admin":
            return jsonify({"error": "Not authorised: Admin role required."}), 403
        g.current_user = user
        return fn(*args, **kwargs)

    return wrapper
