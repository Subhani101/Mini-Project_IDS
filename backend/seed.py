"""Initial account seed script for NIDS Incident Management."""

import argparse
import getpass
import os
import sys
import uuid
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import config
import db
import nids_security


def _read_account(prefix: str, default_role: str, interactive: bool) -> dict:
    username = os.environ.get(f"{prefix}_USERNAME", "").strip()
    email = os.environ.get(f"{prefix}_EMAIL", "").strip()
    password = os.environ.get(f"{prefix}_PASSWORD", "")
    full_name = os.environ.get(f"{prefix}_NAME", "").strip() or username
    analyst_id = os.environ.get(f"{prefix}_ID", "").strip()

    if interactive:
        if not username:
            username = input(f"{prefix} username: ").strip()
        if not full_name:
            full_name = input(f"{prefix} full name [{username}]: ").strip() or username
        if not email:
            email = input(f"{prefix} email: ").strip()
        if default_role == "Analyst" and not analyst_id:
            analyst_id = input(f"{prefix} analyst ID (e.g. ANL-001): ").strip()
        if not password:
            password = getpass.getpass(f"{prefix} temporary password: ")

    if not username or not email or not password:
        raise ValueError(
            f"Missing required {prefix}_USERNAME, {prefix}_EMAIL, or {prefix}_PASSWORD."
        )
    if default_role == "Analyst" and not analyst_id:
        analyst_id = f"ANL-{username.upper()}"

    err = nids_security.validate_strong_password(password, username=username, email=email)
    if err:
        raise ValueError(f"{prefix} password policy error: {err}")

    return {
        "id": str(uuid.uuid4()),
        "username": username,
        "name": full_name,
        "email": email.lower(),
        "password_hash": nids_security.hash_password(password),
        "role": default_role,
        "analyst_id": analyst_id if default_role == "Analyst" else None,
    }


def seed_initial_accounts(interactive: bool = False) -> list:
    os.environ["NIDS_SKIP_DEFAULT_USERS"] = "1"
    config.validate_config()
    db.init_db()

    conn = db.get_connection()
    try:
        existing_count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if existing_count > 0:
            raise RuntimeError(
                f"Refusing to seed: {existing_count} user(s) already exist in the database."
            )

        accounts = [
            _read_account("ADMIN", "Admin", interactive),
            _read_account("ANALYST1", "Analyst", interactive),
            _read_account("ANALYST2", "Analyst", interactive),
        ]

        now_iso = db.utc_now_iso()
        for acc in accounts:
            conn.execute(
                """
                INSERT INTO users (
                    id, name, username, email, password_hash, role, analyst_id,
                    job_title, status, mfa_enabled, mfa_confirmed, can_download_reports,
                    must_change_password, created_at, updated_at, created_by
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Active', 1, 0, ?, 1, ?, ?, 'seed')
                """,
                (
                    acc["id"],
                    acc["name"],
                    acc["username"],
                    acc["email"],
                    acc["password_hash"],
                    acc["role"],
                    acc["analyst_id"],
                    "Lead NIDS Administrator" if acc["role"] == "Admin" else "SOC Security Analyst",
                    1 if acc["role"] == "Admin" else 0,
                    now_iso,
                    now_iso,
                ),
            )
            db.add_audit_log(
                conn,
                "seed",
                "System",
                "USER_CREATED",
                acc["email"],
                f"Seeded {acc['role']} account ({acc['username']}) with must_change_password=true",
                "Low",
                "127.0.0.1",
                user_id=acc["id"],
                entity_type="user",
                entity_id=acc["id"],
            )
        conn.commit()
        return [acc["username"] for acc in accounts]
    finally:
        conn.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Seed initial NIDS Admin + Analyst accounts")
    parser.add_argument(
        "--prompt",
        action="store_true",
        help="Interactively prompt for any missing account values",
    )
    args = parser.parse_args()
    try:
        created = seed_initial_accounts(interactive=args.prompt)
        print("Seeded accounts:", ", ".join(created))
    except Exception as exc:
        print(f"Seed failed: {exc}", file=sys.stderr)
        sys.exit(1)
