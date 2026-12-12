"""Giới hạn tài khoản theo IP và phạt đổi IP liên tục (chỉ áp dụng cho web)."""
import hashlib
import hmac
import ipaddress
import os
import random
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException, Request

import db

MAX_ACCOUNTS = int(os.getenv("IP_MAX_ACCOUNTS", "2"))
SLOT_DAYS = int(os.getenv("IP_SLOT_DAYS", "30"))          # slot tự nhả sau N ngày không dùng
CHURN_MINUTES = int(os.getenv("CHURN_WINDOW_MIN", "60"))
CHURN_MAX_IPS = int(os.getenv("CHURN_MAX_IPS", "3"))      # quá số này trong cửa sổ => phạt
DEVICE_COOKIE = "mgd_device"


def client_ip(request: Request) -> str:
    ip = ""
    # Chỉ tin header proxy khi chạy trên Render (đứng sau Cloudflare)
    if os.getenv("RENDER", "").lower() == "true":
        ip = request.headers.get("cf-connecting-ip") or request.headers.get("x-forwarded-for", "").split(",")[0]
    ip = ip.strip() or (request.client.host if request.client else "0.0.0.0")
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    if addr.version == 6:
        if addr.ipv4_mapped:
            return str(addr.ipv4_mapped)
        # IPv6 đổi đuôi liên tục -> tính theo dải /64
        return str(ipaddress.ip_network(f"{ip}/64", strict=False))
    return ip


def ip_hash(request: Request) -> str:
    secret = os.getenv("SESSION_SECRET") or os.getenv("ADMIN_PASSWORD") or "mgd"
    return hmac.new(secret.encode(), client_ip(request).encode(), hashlib.sha256).hexdigest()


async def check_account_limit(request: Request, user_key: str) -> None:
    iph, now = ip_hash(request), datetime.now(timezone.utc)
    async with db.pool.acquire() as conn:
        async with conn.transaction():
            await conn.execute("SELECT pg_advisory_xact_lock(hashtext($1))", iph)
            rows = await conn.fetch(
                "SELECT user_key FROM ip_accounts WHERE ip_hash = $1 AND last_seen > $2",
                iph, now - timedelta(days=SLOT_DAYS))
            used = {r["user_key"] for r in rows}
            if user_key not in used and len(used) >= MAX_ACCOUNTS:
                raise HTTPException(403, f"Mạng này đã dùng đủ {MAX_ACCOUNTS} tài khoản.")
            await conn.execute(
                """INSERT INTO ip_accounts (ip_hash, user_key, last_seen) VALUES ($1, $2, $3)
                   ON CONFLICT (ip_hash, user_key) DO UPDATE SET last_seen = $3""", iph, user_key, now)


async def track_ip(request: Request, user_key: str) -> datetime | None:
    """Ghi IP của tài khoản + thiết bị; trả về thời điểm hết phạt nếu đang bị phạt."""
    iph, now = ip_hash(request), datetime.now(timezone.utc)
    since = now - timedelta(minutes=CHURN_MINUTES)
    subjects = [f"user:{user_key}", f"dev:{request.state.device_id}"]
    async with db.pool.acquire() as conn:
        until = await conn.fetchval(
            "SELECT MAX(until) FROM penalties WHERE subject = ANY($1::text[]) AND until > $2", subjects, now)
        churned = False
        for s in subjects:
            await conn.execute(
                """INSERT INTO ip_history (subject, ip_hash, seen_at) VALUES ($1, $2, $3)
                   ON CONFLICT (subject, ip_hash) DO UPDATE SET seen_at = $3""", s, iph, now)
            await conn.execute("DELETE FROM ip_history WHERE subject = $1 AND seen_at < $2", s, since)
            n = await conn.fetchval("SELECT COUNT(*) FROM ip_history WHERE subject = $1", s)
            churned = churned or n > CHURN_MAX_IPS
        if churned and not until:
            until = now + timedelta(hours=random.randint(5, 10))
            for s in subjects:
                await conn.execute(
                    """INSERT INTO penalties (subject, until) VALUES ($1, $2)
                       ON CONFLICT (subject) DO UPDATE SET until = $2""", s, until)
    return until


async def reset_user(user_key: str) -> None:
    """Admin gỡ phạt và nhả slot IP của một tài khoản."""
    async with db.pool.acquire() as conn:
        devices = await conn.fetch(
            """SELECT DISTINCT p.subject FROM penalties p
               JOIN ip_history d ON d.subject = p.subject
               JOIN ip_history u ON u.ip_hash = d.ip_hash
               WHERE u.subject = $1""", f"user:{user_key}")
        subjects = [f"user:{user_key}"] + [r["subject"] for r in devices]
        await conn.execute("DELETE FROM penalties WHERE subject = ANY($1::text[])", subjects)
        await conn.execute("DELETE FROM ip_history WHERE subject = ANY($1::text[])", subjects)
        await conn.execute("DELETE FROM ip_accounts WHERE user_key = $1", user_key)
