"""Cryptographic hashing, password policy, hash-chain, and CSV sanitization helpers."""

import hashlib
import json
import re
from typing import Any, Dict, Optional

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError, VerificationError
from werkzeug.security import check_password_hash

_ARGON2 = PasswordHasher()

COMMON_PASSWORDS = {
    "password123!",
    "Password123!",
    "Admin@123456",
    "Qwerty12345!",
    "Welcome1234!",
    "Changeme123!",
    "123456789012",
    "P@ssw0rd1234",
    "Letmein1234!",
    "Nids@2026123",
}


def hash_password(password: str) -> str:
    """Hash a password using Argon2id."""
    return _ARGON2.hash(password)


def verify_password(stored_hash: str, candidate: str) -> bool:
    """Verify a password against Argon2id or legacy Werkzeug PBKDF2/scrypt hashes."""
    if not stored_hash or not candidate:
        return False
    if stored_hash.startswith("$argon2"):
        try:
            return bool(_ARGON2.verify(stored_hash, candidate))
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            return False
    return bool(check_password_hash(stored_hash, candidate))


def needs_rehash(stored_hash: str) -> bool:
    """Return True if a stored hash is legacy or needs Argon2id parameter upgrade."""
    if not stored_hash or not stored_hash.startswith("$argon2"):
        return True
    return bool(_ARGON2.check_needs_rehash(stored_hash))


def validate_strong_password(
    password: str,
    username: Optional[str] = None,
    email: Optional[str] = None,
) -> Optional[str]:
    """Enforce 12+ chars, upper, lower, digit, symbol, not equal to username/email, not common."""
    pw = str(password or "")
    if len(pw) < 12:
        return "Password must be at least 12 characters long."
    if not re.search(r"[A-Z]", pw):
        return "Password must include at least one uppercase letter."
    if not re.search(r"[a-z]", pw):
        return "Password must include at least one lowercase letter."
    if not re.search(r"[0-9]", pw):
        return "Password must include at least one digit."
    if not re.search(r"[^A-Za-z0-9]", pw):
        return "Password must include at least one symbol."
    pw_lower = pw.strip().lower()
    if username and pw_lower == username.strip().lower():
        return "Password cannot be the same as the username."
    if email and pw_lower == email.strip().lower():
        return "Password cannot be the same as the email address."
    if pw in COMMON_PASSWORDS or pw_lower in {c.lower() for c in COMMON_PASSWORDS}:
        return "Password is too common. Choose a more unique passphrase."
    return None


def compute_audit_hash(record: Dict[str, Any], prev_hash: str) -> str:
    """Compute SHA-256 over canonical audit row fields + prev_hash."""
    canonical_payload = {
        "id": str(record.get("id") or ""),
        "timestamp": str(record.get("timestamp") or ""),
        "user_id": str(record.get("user_id") or ""),
        "actor": str(record.get("actor") or ""),
        "role": str(record.get("role") or ""),
        "action": str(record.get("action") or ""),
        "target": str(record.get("target") or ""),
        "entity_type": str(record.get("entity_type") or ""),
        "entity_id": str(record.get("entity_id") or ""),
        "result": str(record.get("result") or "SUCCESS"),
        "details": str(record.get("details") or ""),
        "severity": str(record.get("severity") or "Low"),
        "ip": str(record.get("ip") or ""),
        "prev_hash": str(prev_hash or "GENESIS"),
    }
    raw = json.dumps(canonical_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def escape_csv_cell(value: Any) -> str:
    """Prevent CSV formula injection by prefixing risky leading characters with a single quote."""
    if value is None:
        return ""
    s = str(value)
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s
