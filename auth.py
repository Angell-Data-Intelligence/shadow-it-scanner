import hashlib
import json
import os
import secrets
from datetime import datetime, timedelta, timezone
from functools import wraps
from urllib.parse import urlparse

from flask import Blueprint, g, jsonify, request
import psycopg
from werkzeug.security import check_password_hash, generate_password_hash

auth_bp = Blueprint("auth", __name__, url_prefix="/auth")

SESSION_TTL_SECONDS = int(os.getenv("AUTH_SESSION_TTL_SECONDS", "604800"))  # 7 days


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _db_conn():
    db_url = os.getenv("DATABASE_URL")
    if not db_url:
        raise RuntimeError("DATABASE_URL is not configured.")
    # Heroku Postgres uses TLS; sslmode=require ensures encrypted transport.
    parsed = urlparse(db_url)
    if "sslmode=" not in (parsed.query or ""):
        sep = "&" if "?" in db_url else "?"
        db_url = f"{db_url}{sep}sslmode=require"
    return psycopg.connect(db_url, autocommit=False)


def init_auth_schema() -> None:
    if not os.getenv("DATABASE_URL"):
        return
    with _db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id TEXT PRIMARY KEY,
                    email TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    stripe_customer_id TEXT,
                    subscription_tier TEXT NOT NULL DEFAULT 'scout',
                    email_verified_at TIMESTAMPTZ,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                );
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS auth_sessions (
                    token_hash TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    expires_at TIMESTAMPTZ NOT NULL,
                    revoked_at TIMESTAMPTZ,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                );
                """
            )
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_auth_sessions_user_id ON auth_sessions(user_id);"
            )
        conn.commit()


def _hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _log_auth(event: str, user_id: str | None, outcome: str, reason: str) -> None:
    line = json.dumps(
        {
            "event": event,
            "timestamp": _utc_now().isoformat(),
            "user_id": user_id,
            "outcome": outcome,
            "reason": reason,
        },
        separators=(",", ":"),
    )
    print(line)


def _extract_bearer_token() -> str | None:
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        token = auth_header.split(" ", 1)[1].strip()
        return token or None
    return None


def _serialize_user(row) -> dict:
    user_id, email, stripe_customer_id, tier, email_verified_at, created_at = row
    return {
        "id": user_id,
        "email": email,
        "stripe_customer_id": stripe_customer_id,
        "subscription_tier": tier,
        "email_verified": email_verified_at is not None,
        "created_at": created_at.isoformat() if created_at else None,
    }


def require_auth(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        raw_token = _extract_bearer_token()
        if not raw_token:
            return jsonify({"error": "Authentication required."}), 401

        token_hash = _hash_token(raw_token)
        now = _utc_now()
        try:
            with _db_conn() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT
                            u.id, u.email, u.stripe_customer_id, u.subscription_tier,
                            u.email_verified_at, u.created_at, s.expires_at, s.revoked_at
                        FROM auth_sessions s
                        JOIN users u ON u.id = s.user_id
                        WHERE s.token_hash = %s
                        """,
                        (token_hash,),
                    )
                    row = cur.fetchone()
        except Exception as exc:
            print(f"[!] Auth lookup error: {exc}")
            return jsonify({"error": "Authentication service unavailable."}), 503

        if not row:
            return jsonify({"error": "Invalid session."}), 401

        user_row = row[:6]
        expires_at, revoked_at = row[6], row[7]
        if revoked_at is not None or expires_at <= now:
            return jsonify({"error": "Session expired or revoked."}), 401

        g.current_user = _serialize_user(user_row)
        g.session_token_hash = token_hash
        return fn(*args, **kwargs)

    return wrapper


def _validate_email(raw: str) -> str | None:
    if not isinstance(raw, str):
        return None
    email = raw.strip().lower()
    if "@" not in email or "." not in email.split("@")[-1] or len(email) > 254:
        return None
    return email


@auth_bp.post("/register")
def register():
    data = request.get_json(silent=True) or {}
    email = _validate_email(data.get("email", ""))
    password = data.get("password") or ""

    if not email:
        return jsonify({"error": "Valid email is required."}), 400
    if not isinstance(password, str) or len(password) < 10:
        return jsonify({"error": "Password must be at least 10 characters."}), 400

    user_id = f"usr_{secrets.token_hex(12)}"
    password_hash = generate_password_hash(password)
    raw_token = f"adi_sess_{secrets.token_urlsafe(32)}"
    expires_at = _utc_now() + timedelta(seconds=SESSION_TTL_SECONDS)

    try:
        with _db_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO users (id, email, password_hash)
                    VALUES (%s, %s, %s)
                    RETURNING id, email, stripe_customer_id, subscription_tier, email_verified_at, created_at
                    """,
                    (user_id, email, password_hash),
                )
                user_row = cur.fetchone()
                cur.execute(
                    """
                    INSERT INTO auth_sessions (token_hash, user_id, expires_at)
                    VALUES (%s, %s, %s)
                    """,
                    (_hash_token(raw_token), user_id, expires_at),
                )
            conn.commit()
    except psycopg.errors.UniqueViolation:
        _log_auth("auth_register", None, "denied", "email_exists")
        return jsonify({"error": "An account with that email already exists."}), 409
    except Exception as exc:
        print(f"[!] Register error: {exc}")
        return jsonify({"error": "Could not create account."}), 500

    _log_auth("auth_register", user_id, "allowed", "created")
    return jsonify({
        "token": raw_token,
        "expires_at": expires_at.isoformat(),
        "user": _serialize_user(user_row),
    }), 201


@auth_bp.post("/login")
def login():
    data = request.get_json(silent=True) or {}
    email = _validate_email(data.get("email", ""))
    password = data.get("password") or ""

    if not email or not isinstance(password, str) or not password:
        return jsonify({"error": "Email and password are required."}), 400

    try:
        with _db_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT id, email, password_hash, stripe_customer_id,
                           subscription_tier, email_verified_at, created_at
                    FROM users
                    WHERE email = %s
                    """,
                    (email,),
                )
                row = cur.fetchone()
                if not row or not check_password_hash(row[2], password):
                    _log_auth("auth_login", row[0] if row else None, "denied", "bad_credentials")
                    return jsonify({"error": "Invalid credentials."}), 401

                raw_token = f"adi_sess_{secrets.token_urlsafe(32)}"
                expires_at = _utc_now() + timedelta(seconds=SESSION_TTL_SECONDS)
                cur.execute(
                    """
                    INSERT INTO auth_sessions (token_hash, user_id, expires_at)
                    VALUES (%s, %s, %s)
                    """,
                    (_hash_token(raw_token), row[0], expires_at),
                )
            conn.commit()
    except Exception as exc:
        print(f"[!] Login error: {exc}")
        return jsonify({"error": "Login failed."}), 500

    user_payload = _serialize_user((row[0], row[1], row[3], row[4], row[5], row[6]))
    _log_auth("auth_login", row[0], "allowed", "password_ok")
    return jsonify({
        "token": raw_token,
        "expires_at": expires_at.isoformat(),
        "user": user_payload,
    }), 200


@auth_bp.post("/logout")
@require_auth
def logout():
    try:
        with _db_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE auth_sessions SET revoked_at = NOW() WHERE token_hash = %s",
                    (g.session_token_hash,),
                )
            conn.commit()
    except Exception as exc:
        print(f"[!] Logout error: {exc}")
        return jsonify({"error": "Logout failed."}), 500

    _log_auth("auth_logout", g.current_user["id"], "allowed", "revoked")
    return jsonify({"status": "logged_out"}), 200


@auth_bp.get("/me")
@require_auth
def me():
    return jsonify({"user": g.current_user}), 200


@auth_bp.patch("/email")
@require_auth
def update_email():
    data = request.get_json(silent=True) or {}
    new_email = _validate_email(data.get("new_email", ""))
    current_password = data.get("current_password") or ""

    if not new_email or not current_password:
        return jsonify({"error": "new_email and current_password are required."}), 400

    user_id = g.current_user["id"]
    try:
        with _db_conn() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT password_hash FROM users WHERE id = %s", (user_id,))
                row = cur.fetchone()
                if not row or not check_password_hash(row[0], current_password):
                    _log_auth("auth_email_update", user_id, "denied", "bad_password")
                    return jsonify({"error": "Current password is incorrect."}), 401

                cur.execute(
                    """
                    UPDATE users
                    SET email = %s, email_verified_at = NULL, updated_at = NOW()
                    WHERE id = %s
                    RETURNING id, email, stripe_customer_id, subscription_tier, email_verified_at, created_at
                    """,
                    (new_email, user_id),
                )
                updated = cur.fetchone()
            conn.commit()
    except psycopg.errors.UniqueViolation:
        return jsonify({"error": "That email is already in use."}), 409
    except Exception as exc:
        print(f"[!] Email update error: {exc}")
        return jsonify({"error": "Could not update email."}), 500

    _log_auth("auth_email_update", user_id, "allowed", "updated")
    return jsonify({"user": _serialize_user(updated)}), 200


@auth_bp.patch("/password")
@require_auth
def update_password():
    data = request.get_json(silent=True) or {}
    current_password = data.get("current_password") or ""
    new_password = data.get("new_password") or ""

    if not current_password or len(new_password) < 10:
        return jsonify({"error": "current_password and a new_password (10+ chars) are required."}), 400

    user_id = g.current_user["id"]
    new_hash = generate_password_hash(new_password)

    try:
        with _db_conn() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT password_hash FROM users WHERE id = %s", (user_id,))
                row = cur.fetchone()
                if not row or not check_password_hash(row[0], current_password):
                    _log_auth("auth_password_update", user_id, "denied", "bad_password")
                    return jsonify({"error": "Current password is incorrect."}), 401

                cur.execute(
                    "UPDATE users SET password_hash = %s, updated_at = NOW() WHERE id = %s",
                    (new_hash, user_id),
                )
                # Revoke all other active sessions so a compromised session can't linger.
                cur.execute(
                    "UPDATE auth_sessions SET revoked_at = NOW() WHERE user_id = %s AND token_hash <> %s",
                    (user_id, g.session_token_hash),
                )
            conn.commit()
    except Exception as exc:
        print(f"[!] Password update error: {exc}")
        return jsonify({"error": "Could not update password."}), 500

    _log_auth("auth_password_update", user_id, "allowed", "updated_and_rotated")
    return jsonify({"status": "password_updated"}), 200