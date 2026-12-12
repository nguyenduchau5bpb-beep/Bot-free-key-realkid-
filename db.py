import hashlib
import hmac
import os
import secrets
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse, urlunparse, parse_qs, urlencode
import asyncpg

pool: asyncpg.Pool | None = None


def normalize_db_url(raw_url: str) -> str:
    url = raw_url.strip()
    if url.lower().startswith("postgresql://"):
        url = "postgresql://" + url[len("postgresql://"):]
    elif url.lower().startswith("postgres://"):
        url = "postgresql://" + url[len("postgres://"):]
    parsed = urlparse(url)
    qs = parse_qs(parsed.query)
    qs.pop("channel_binding", None)
    clean_query = urlencode(qs, doseq=True)
    return urlunparse(parsed._replace(query=clean_query))


async def init_db() -> asyncpg.Pool:
    global pool
    raw_url = os.getenv("DATABASE_URL", "")
    if not raw_url:
        raise RuntimeError("Missing DATABASE_URL environment variable")
    dsn = normalize_db_url(raw_url)
    pool = await asyncpg.create_pool(dsn=dsn, min_size=1, max_size=5)

    async with pool.acquire() as conn:
        await conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id              SERIAL PRIMARY KEY,
            username        VARCHAR(50) NOT NULL UNIQUE,
            password_hash   TEXT NOT NULL,
            discord_tag     VARCHAR(80) NOT NULL DEFAULT '',
            created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );

        CREATE TABLE IF NOT EXISTS keys (
            id               SERIAL PRIMARY KEY,
            key_value        TEXT NOT NULL UNIQUE,
            status           VARCHAR(20) NOT NULL DEFAULT 'available',
            script_name      VARCHAR(50) NOT NULL DEFAULT 'default',
            created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            expires_at       TIMESTAMPTZ NOT NULL,
            cutoff_at        TIMESTAMPTZ NOT NULL,
            notified_discard BOOLEAN NOT NULL DEFAULT FALSE,
            claimed_by       TEXT NULL,
            claimed_at       TIMESTAMPTZ NULL
        );

        CREATE INDEX IF NOT EXISTS idx_keys_available_cutoff
            ON keys (cutoff_at ASC)
            WHERE status = 'available';

        CREATE TABLE IF NOT EXISTS claim_logs (
            id               BIGSERIAL PRIMARY KEY,
            user_key         TEXT NOT NULL,
            username         TEXT NOT NULL,
            source           VARCHAR(20) NOT NULL DEFAULT 'discord',
            key_id           INTEGER NOT NULL REFERENCES keys(id) ON DELETE CASCADE,
            claimed_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            next_claim_at    TIMESTAMPTZ NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_claim_logs_user_time
            ON claim_logs (user_key, claimed_at DESC);

        CREATE TABLE IF NOT EXISTS blacklist (
            user_key         TEXT PRIMARY KEY,
            reason           TEXT NOT NULL DEFAULT 'Vi phạm quy định',
            created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );

        CREATE TABLE IF NOT EXISTS bot_settings (
            key              VARCHAR(50) PRIMARY KEY,
            value            TEXT NOT NULL,
            updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );

        CREATE TABLE IF NOT EXISTS comments (
            id               BIGSERIAL PRIMARY KEY,
            author           VARCHAR(60) NOT NULL,
            role             VARCHAR(20) NOT NULL DEFAULT 'member',
            content          TEXT NOT NULL,
            likes            INTEGER NOT NULL DEFAULT 0,
            created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );

        CREATE TABLE IF NOT EXISTS ip_accounts (
            ip_hash TEXT NOT NULL, user_key TEXT NOT NULL, last_seen TIMESTAMPTZ NOT NULL,
            PRIMARY KEY (ip_hash, user_key)
        );
        CREATE TABLE IF NOT EXISTS ip_history (
            subject TEXT NOT NULL, ip_hash TEXT NOT NULL, seen_at TIMESTAMPTZ NOT NULL,
            PRIMARY KEY (subject, ip_hash)
        );
        CREATE TABLE IF NOT EXISTS penalties (
            subject TEXT PRIMARY KEY, until TIMESTAMPTZ NOT NULL
        );
        """)

        defaults = {
            "min_account_age_days": "7",
            "min_server_days": "0",
            "cooldown_hours": "24",
            "cd_under_24h": "7",
            "cd_under_15h": "5",
            "discord_claim": "true",
            "required_role_id": "",
            "strict_mode": "false",
        }
        for k, v in defaults.items():
            await conn.execute(
                "INSERT INTO bot_settings (key, value) VALUES ($1, $2) ON CONFLICT (key) DO NOTHING",
                k, v
            )
    return pool


async def close_db() -> None:
    global pool
    if pool:
        await pool.close()
        pool = None


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000)
    return f"{salt}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        salt, hex_hash = stored.split("$", 1)
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000)
        return hmac.compare_digest(dk.hex(), hex_hash)
    except Exception:
        return False


async def get_settings() -> dict:
    assert pool is not None
    async with pool.acquire() as conn:
        rows = await conn.fetch("SELECT key, value FROM bot_settings")
    data = {r["key"]: r["value"] for r in rows}
    return {
        "min_account_age_days": int(data.get("min_account_age_days", "7") or 7),
        "min_server_days": int(data.get("min_server_days", "0") or 0),
        "cooldown_hours": int(data.get("cooldown_hours", "24") or 24),
        "cd_under_24h": int(data.get("cd_under_24h") or 7),
        "cd_under_15h": int(data.get("cd_under_15h") or 5),
        "discord_claim": data.get("discord_claim", "true") == "true",
        "required_role_id": data.get("required_role_id", "").strip(),
        "strict_mode": data.get("strict_mode", "false").lower() == "true",
    }


async def add_keys_bulk(key_list: list[str], ttl_hours: float = 36.0, script_name: str = "default") -> tuple[int, int]:
    assert pool is not None
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(hours=ttl_hours)
    cutoff_at = expires_at - timedelta(hours=12)
    added = 0
    skipped = 0
    async with pool.acquire() as conn:
        for raw in key_list:
            val = raw.strip()
            if not val:
                continue
            res = await conn.execute(
                """
                INSERT INTO keys (key_value, status, script_name, created_at, expires_at, cutoff_at)
                VALUES ($1, 'available', $2, $3, $4, $5)
                ON CONFLICT (key_value) DO NOTHING
                """,
                val, script_name, now, expires_at, cutoff_at
            )
            if res == "INSERT 0 1":
                added += 1
            else:
                skipped += 1
    return added, skipped
