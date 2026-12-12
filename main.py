import asyncio
import hmac
import logging
import os
import re
import secrets
import time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

import discord
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from pydantic import BaseModel

import db
import ipguard
import oauth
import rules
import monitor
from bot import bot
import extra_commands  # noqa: F401  (đăng ký thêm slash command)

load_dotenv()
monitor.setup_logging()
logger = logging.getLogger("mrghostdev.web")

BASE_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = BASE_DIR / "templates"

SESSION_COOKIE = "mgd_session"
SESSION_MAX_AGE = 7 * 24 * 3600  # 7 ngày


def get_serializer() -> URLSafeTimedSerializer:
    secret = os.getenv("SESSION_SECRET", "").strip()
    if not secret:
        secret = os.getenv("ADMIN_PASSWORD", "fallback-change-me") + "-mgd-secret"
    return URLSafeTimedSerializer(secret, salt="mrghostdev-auth")


def set_session_cookie(response: Response, username: str, role: str, user_key: str | None = None) -> None:
    token = get_serializer().dumps({"u": username, "r": role, "k": user_key or f"web:{username.lower()}"})
    response.set_cookie(
        key=SESSION_COOKIE,
        value=token,
        max_age=SESSION_MAX_AGE,
        httponly=True,
        samesite="lax",
        secure=os.getenv("RENDER", "").lower() == "true",
        path="/",
    )


def get_session(request: Request) -> dict | None:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        return None
    try:
        data = get_serializer().loads(token, max_age=SESSION_MAX_AGE)
        if isinstance(data, dict) and "u" in data and "r" in data:
            return {"username": data["u"], "role": data["r"],
                    "user_key": data.get("k") or f"web:{data['u'].lower()}"}
    except (BadSignature, SignatureExpired):
        return None
    return None


def require_user(request: Request) -> dict:
    sess = get_session(request)
    if not sess:
        raise HTTPException(status_code=401, detail="Vui lòng đăng nhập.")
    return sess


def require_admin(request: Request) -> dict:
    sess = get_session(request)
    if not sess or sess.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Không có quyền truy cập.")
    return sess


async def run_discord_bot() -> None:
    token = os.getenv("DISCORD_TOKEN", "").strip()
    if not token:
        logger.warning("DISCORD_TOKEN chưa được cấu hình — chỉ chạy Web Server.")
        return
    try:
        await bot.start(token)
    except asyncio.CancelledError:
        await bot.close()
    except Exception as exc:
        logger.error(f"Discord Bot dừng đột ngột: {exc}")


@asynccontextmanager
async def lifespan(app: FastAPI):
    await db.init_db()
    logger.info("PostgreSQL Neon DB đã sẵn sàng.")
    bot_task = asyncio.create_task(run_discord_bot())
    try:
        yield
    finally:
        bot_task.cancel()
        try:
            await bot_task
        except asyncio.CancelledError:
            pass
        await db.close_db()


app = FastAPI(title="MrGhostDev Key Hub", docs_url=None, redoc_url=None, lifespan=lifespan)


app.include_router(oauth.build_router(set_session_cookie))


@app.middleware("http")
async def device_cookie(request: Request, call_next):
    device = request.cookies.get(ipguard.DEVICE_COOKIE, "")
    is_new = not re.fullmatch(r"[A-Za-z0-9_-]{20,40}", device)
    if is_new:
        device = secrets.token_urlsafe(24)
    request.state.device_id = device
    response = await call_next(request)
    if is_new:
        response.set_cookie(ipguard.DEVICE_COOKIE, device, max_age=365 * 86400, httponly=True,
                            samesite="lax", secure=os.getenv("RENDER", "").lower() == "true")
    return response


async def check_member_rules(user_key: str, settings: dict) -> None:
    """Áp điều kiện Discord (tuổi tài khoản, role, ngày ở server) cho lượt nhận trên web."""
    needs_server = settings["required_role_id"].isdigit() or settings["min_server_days"] > 0
    if not user_key.isdigit():
        if needs_server:
            raise HTTPException(403, "Hãy đăng nhập bằng Discord để nhận key.")
        return
    now = datetime.now(timezone.utc)
    age = (now - discord.utils.snowflake_time(int(user_key))).days
    if age < settings["min_account_age_days"]:
        raise HTTPException(403, f"Tài khoản Discord cần tối thiểu {settings['min_account_age_days']} ngày.")
    if not needs_server:
        return
    guild_id = os.getenv("GUILD_ID", "").strip()
    guild = bot.get_guild(int(guild_id)) if guild_id.isdigit() else next(iter(bot.guilds), None)
    if guild is None:
        raise HTTPException(503, "Bot đang khởi động, thử lại sau.")
    try:
        member = await guild.fetch_member(int(user_key))
    except discord.NotFound:
        raise HTTPException(403, "Bạn cần vào server Discord trước.")
    except discord.HTTPException:
        raise HTTPException(503, "Không kiểm tra được Discord, thử lại sau.")
    role = settings["required_role_id"]
    if role.isdigit() and not any(r.id == int(role) for r in member.roles):
        raise HTTPException(403, "Bạn chưa có role yêu cầu.")
    if member.joined_at and (now - member.joined_at).days < settings["min_server_days"]:
        raise HTTPException(403, f"Bạn cần ở trong server tối thiểu {settings['min_server_days']} ngày.")


# --- Models ---
class LoginBody(BaseModel):
    username: str
    password: str


class RegisterBody(BaseModel):
    username: str
    password: str
    discord_tag: str = ""


class BulkUploadBody(BaseModel):
    keys_text: str
    ttl_hours: float = 36.0
    script_name: str = "default"
    notify_discord: bool = False


class BanBody(BaseModel):
    user_key: str
    reason: str = "Chặn bởi Admin"


class SettingsBody(BaseModel):
    min_account_age_days: int = 7
    min_server_days: int = 0
    cooldown_hours: int = 24
    required_role_id: str = ""
    strict_mode: bool = False


class CommentBody(BaseModel):
    content: str


# --- Health Check (cho Render & cron-job.org) ---
@app.get("/health")
async def health():
    return {
        "status": "ok",
        "bot_ready": bot.is_ready(),
        "uptime": monitor.format_uptime(time.time() - monitor.START_TIME),
    }


# --- Pages (Tách biệt hoàn toàn Shop & Admin) ---
@app.get("/", response_class=HTMLResponse)
async def page_shop():
    return HTMLResponse((TEMPLATES_DIR / "shop.html").read_text(encoding="utf-8"))


@app.get("/admin")
async def page_admin(request: Request):
    sess = get_session(request)
    if not sess or sess.get("role") != "admin":
        return RedirectResponse(url="/", status_code=302)
    return HTMLResponse((TEMPLATES_DIR / "admin.html").read_text(encoding="utf-8"))


# --- Auth API ---
@app.get("/api/auth/me")
async def auth_me(request: Request):
    sess = get_session(request)
    if not sess:
        return {"authenticated": False}
    return {"authenticated": True, "username": sess["username"], "role": sess["role"]}


@app.post("/api/auth/login")
async def auth_login(body: LoginBody, request: Request):
    uname = body.username.strip()
    pwd = body.password

    admin_user = os.getenv("ADMIN_USERNAME", "mrghostdev").strip()
    admin_pass = os.getenv("ADMIN_PASSWORD", "")

    if admin_pass and hmac.compare_digest(uname.lower(), admin_user.lower()) and hmac.compare_digest(pwd, admin_pass):
        resp = JSONResponse({"ok": True, "role": "admin", "redirect": "/admin"})
        set_session_cookie(resp, admin_user, "admin")
        logger.info(f"[AUTH] Admin {admin_user} đã đăng nhập Web.")
        return resp

    async with db.pool.acquire() as conn:
        row = await conn.fetchrow(
            "SELECT username, password_hash FROM users WHERE LOWER(username) = LOWER($1)",
            uname
        )
    if not row or not db.verify_password(pwd, row["password_hash"]):
        raise HTTPException(status_code=401, detail="Sai tên đăng nhập hoặc mật khẩu.")

    await ipguard.check_account_limit(request, f"web:{row['username'].lower()}")
    resp = JSONResponse({"ok": True, "role": "member", "username": row["username"]})
    set_session_cookie(resp, row["username"], "member")
    return resp


@app.post("/api/auth/register")
async def auth_register(body: RegisterBody, request: Request):
    uname = body.username.strip()
    pwd = body.password
    if len(uname) < 3 or len(uname) > 32:
        raise HTTPException(status_code=400, detail="Tên tài khoản phải từ 3–32 ký tự.")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", uname):
        raise HTTPException(status_code=400, detail="Tên tài khoản chỉ gồm chữ không dấu, số, _ . -")
    if len(pwd) < 6:
        raise HTTPException(status_code=400, detail="Mật khẩu tối thiểu 6 ký tự.")

    admin_user = os.getenv("ADMIN_USERNAME", "mrghostdev").strip()
    if uname.lower() == admin_user.lower():
        raise HTTPException(status_code=400, detail="Tên tài khoản này không khả dụng.")

    pw_hash = db.hash_password(pwd)
    async with db.pool.acquire() as conn:
        exists = await conn.fetchval("SELECT 1 FROM users WHERE LOWER(username) = LOWER($1)", uname)
        if exists:
            raise HTTPException(status_code=400, detail="Tên tài khoản đã tồn tại.")
        await ipguard.check_account_limit(request, f"web:{uname.lower()}")
        await conn.execute(
            "INSERT INTO users (username, password_hash, discord_tag) VALUES ($1, $2, $3)",
            uname, pw_hash, body.discord_tag.strip()[:60]
        )

    resp = JSONResponse({"ok": True, "role": "member", "username": uname})
    set_session_cookie(resp, uname, "member")
    logger.info(f"[REGISTER] Member mới: {uname}")
    return resp


@app.post("/api/auth/logout")
async def auth_logout():
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(SESSION_COOKIE, path="/")
    return resp


# --- Member Shop API (Chỉ trả dữ liệu an toàn của Member) ---
@app.get("/api/shop/status")
async def shop_status(request: Request):
    sess = require_user(request)
    now = datetime.now(timezone.utc)
    settings = await db.get_settings()
    penalty = None
    if sess["role"] != "admin":
        penalty = await ipguard.track_ip(request, sess["user_key"])

    async with db.pool.acquire() as conn:
        avail_count = await conn.fetchval(
            "SELECT COUNT(*) FROM keys WHERE status = 'available' AND cutoff_at > $1",
            now
        )
        my_keys = await conn.fetch(
            """
            SELECT k.key_value, k.script_name, k.created_at, k.expires_at, c.claimed_at
            FROM claim_logs c JOIN keys k ON k.id = c.key_id
            WHERE k.status = 'claimed' AND c.user_key = $1
            ORDER BY c.claimed_at DESC
            LIMIT 10
            """,
            sess["user_key"]
        )
        last_claim = await conn.fetchrow(
            "SELECT next_claim_at FROM claim_logs WHERE user_key = $1 ORDER BY claimed_at DESC LIMIT 1",
            sess["user_key"]
        )

    return {
        "available_count": avail_count,
        "strict_mode": settings["strict_mode"],
        "next_claim_at": last_claim["next_claim_at"].isoformat() if (last_claim and last_claim["next_claim_at"] > now) else None,
        "penalty_until": penalty.isoformat() if penalty else None,
        "my_keys": [
            {
                "key_value": r["key_value"],
                "script_name": r["script_name"],
                "expires_at": r["expires_at"].isoformat(),
                "age_hours": rules.key_age_left(r["created_at"], r["expires_at"])[0],
            }
            for r in my_keys
        ],
    }


@app.post("/api/shop/claim")
async def shop_claim(request: Request):
    sess = require_user(request)
    settings = await db.get_settings()
    if settings["strict_mode"]:
        raise HTTPException(status_code=403, detail="Hệ thống đang tạm khóa phát key (Strict Mode).")

    now = datetime.now(timezone.utc)
    user_key = sess["user_key"]
    if sess["role"] != "admin":
        await ipguard.check_account_limit(request, user_key)
        until = await ipguard.track_ip(request, user_key)
        if until:
            left = max(1, round((until - now).total_seconds() / 3600))
            raise HTTPException(429, f"Bạn đổi IP quá nhiều, tạm khoá nhận key khoảng {left}h.")
        await check_member_rules(user_key, settings)

    async with db.pool.acquire() as conn:
        banned = await conn.fetchrow(
            "SELECT reason FROM blacklist WHERE user_key = $1 OR user_key = $2",
            user_key, sess["username"]
        )
        if banned:
            raise HTTPException(status_code=403, detail=f"Tài khoản đã bị chặn: {banned['reason']}")

        async with conn.transaction():
            # Khoá theo tài khoản để nhiều request cùng lúc không vượt được cooldown
            await conn.execute("SELECT pg_advisory_xact_lock(hashtext($1))", user_key)
            last_claim = await conn.fetchrow(
                "SELECT next_claim_at FROM claim_logs WHERE user_key = $1 ORDER BY claimed_at DESC LIMIT 1",
                user_key
            )
            if last_claim and last_claim["next_claim_at"] > now:
                raise HTTPException(status_code=429, detail="Bạn đang trong thời gian chờ cooldown, vui lòng quay lại sau.")

            picked = await conn.fetchrow(
                """
                UPDATE keys
                SET status = 'claimed', claimed_by = $1, claimed_at = $2
                WHERE id = (
                    SELECT id FROM keys
                    WHERE status = 'available' AND cutoff_at > $2
                    ORDER BY expires_at ASC
                    LIMIT 1
                    FOR UPDATE SKIP LOCKED
                )
                RETURNING id, key_value, created_at, expires_at
                """,
                sess["username"], now
            )
            if not picked:
                raise HTTPException(status_code=404, detail="Kho hiện đã hết key hợp lệ (≥ 12h).")

            cd_hours = rules.cooldown_for(picked["expires_at"], settings)
            next_claim = now + timedelta(hours=cd_hours)
            await conn.execute(
                """
                INSERT INTO claim_logs (user_key, username, source, key_id, claimed_at, next_claim_at)
                VALUES ($1, $2, 'web', $3, $4, $5)
                """,
                user_key, sess["username"], picked["id"], now, next_claim
            )

    logger.info(f"[CLAIM WEB] {sess['username']} nhận key #{picked['id']}")
    return {
        "key_value": picked["key_value"],
        "expires_at": picked["expires_at"].isoformat(),
        "age_hours": rules.key_age_left(picked["created_at"], picked["expires_at"])[0],
        "left_hours": rules.key_age_left(picked["created_at"], picked["expires_at"])[1],
        "cooldown_hours": cd_hours,
    }


# --- Comments API ---
@app.get("/api/comments")
async def list_comments(request: Request):
    require_user(request)
    async with db.pool.acquire() as conn:
        rows = await conn.fetch(
            "SELECT id, author, role, content, likes, created_at FROM comments ORDER BY id DESC LIMIT 50"
        )
    return {
        "comments": [
            {
                "id": r["id"],
                "author": r["author"],
                "role": r["role"],
                "content": r["content"],
                "likes": r["likes"],
                "created_at": r["created_at"].isoformat(),
            }
            for r in rows
        ]
    }


@app.post("/api/comments")
async def create_comment(body: CommentBody, request: Request):
    sess = require_user(request)
    txt = body.content.strip()
    if not txt or len(txt) > 300:
        raise HTTPException(status_code=400, detail="Bình luận phải từ 1–300 ký tự.")
    async with db.pool.acquire() as conn:
        await conn.execute(
            "INSERT INTO comments (author, role, content) VALUES ($1, $2, $3)",
            sess["username"], sess["role"], txt
        )
    return {"ok": True}


@app.post("/api/comments/{comment_id}/like")
async def like_comment(comment_id: int, request: Request):
    require_user(request)
    async with db.pool.acquire() as conn:
        await conn.execute("UPDATE comments SET likes = likes + 1 WHERE id = $1", comment_id)
    return {"ok": True}


# --- ADMIN API (Bắt buộc Cookie Admin - Tuyệt đối không lộ ra ngoài) ---
@app.get("/api/admin/overview")
async def admin_overview(request: Request):
    require_admin(request)
    now = datetime.now(timezone.utc)
    warn_time = now + timedelta(hours=15)
    settings = await db.get_settings()

    async with db.pool.acquire() as conn:
        avail = await conn.fetchval("SELECT COUNT(*) FROM keys WHERE status = 'available' AND cutoff_at > $1", now)
        warn = await conn.fetchval(
            "SELECT COUNT(*) FROM keys WHERE status = 'available' AND cutoff_at > $1 AND expires_at <= $2",
            now, warn_time
        )
        claimed = await conn.fetchval("SELECT COUNT(*) FROM keys WHERE status = 'claimed'")
        discarded = await conn.fetchval("SELECT COUNT(*) FROM keys WHERE status = 'discarded'")
        keys_rows = await conn.fetch(
            "SELECT id, key_value, status, script_name, expires_at, cutoff_at, claimed_by FROM keys ORDER BY id DESC LIMIT 200"
        )
        logs_rows = await conn.fetch(
            "SELECT id, user_key, username, source, claimed_at FROM claim_logs ORDER BY id DESC LIMIT 100"
        )
        bl_rows = await conn.fetch("SELECT user_key, reason, created_at FROM blacklist ORDER BY created_at DESC")

    return {
        "kpi": {
            "available": avail,
            "warning": warn,
            "claimed": claimed,
            "discarded": discarded,
        },
        "settings": settings,
        "keys": [
            {
                "id": r["id"],
                "key_value": r["key_value"],
                "status": r["status"],
                "script_name": r["script_name"],
                "expires_at": r["expires_at"].isoformat(),
                "cutoff_at": r["cutoff_at"].isoformat(),
                "claimed_by": r["claimed_by"],
            }
            for r in keys_rows
        ],
        "logs": [
            {
                "id": r["id"],
                "user_key": r["user_key"],
                "username": r["username"],
                "source": r["source"],
                "claimed_at": r["claimed_at"].isoformat(),
            }
            for r in logs_rows
        ],
        "blacklist": [
            {"user_key": r["user_key"], "reason": r["reason"]}
            for r in bl_rows
        ],
    }


@app.post("/api/admin/keys/bulk")
async def admin_bulk_upload(body: BulkUploadBody, request: Request):
    require_admin(request)
    lines = [x.strip() for x in body.keys_text.splitlines() if x.strip()]
    if not lines:
        raise HTTPException(status_code=400, detail="Danh sách key đang trống.")
    added, skipped = await db.add_keys_bulk(lines, ttl_hours=body.ttl_hours, script_name=body.script_name.strip() or "default")
    logger.info(f"[ADMIN WEB] Nạp {added} key ({body.ttl_hours}h), bỏ qua {skipped} key trùng.")
    if body.notify_discord and added > 0 and bot.is_ready():
        asyncio.create_task(bot.notify_new_keys(added, body.ttl_hours))
    return {"added": added, "skipped": skipped}


@app.post("/api/admin/keys/{key_id}/revoke")
async def admin_revoke_key(key_id: int, request: Request):
    require_admin(request)
    async with db.pool.acquire() as conn:
        await conn.execute("UPDATE keys SET status = 'revoked' WHERE id = $1", key_id)
    logger.info(f"[ADMIN WEB] Thu hồi key #{key_id}")
    return {"ok": True}


@app.delete("/api/admin/keys/{key_id}")
async def admin_delete_key(key_id: int, request: Request):
    require_admin(request)
    async with db.pool.acquire() as conn:
        await conn.execute("DELETE FROM keys WHERE id = $1", key_id)
    return {"ok": True}


@app.post("/api/admin/blacklist")
async def admin_add_ban(body: BanBody, request: Request):
    require_admin(request)
    uk = body.user_key.strip()
    if not uk:
        raise HTTPException(status_code=400, detail="Thiếu User ID hoặc username.")
    async with db.pool.acquire() as conn:
        await conn.execute(
            "INSERT INTO blacklist (user_key, reason) VALUES ($1, $2) ON CONFLICT (user_key) DO UPDATE SET reason = $2",
            uk, body.reason.strip() or "Chặn bởi Admin"
        )
    logger.warning(f"[ADMIN WEB] Đã chặn {uk}")
    return {"ok": True}


@app.delete("/api/admin/blacklist/{user_key:path}")
async def admin_remove_ban(user_key: str, request: Request):
    require_admin(request)
    async with db.pool.acquire() as conn:
        await conn.execute("DELETE FROM blacklist WHERE user_key = $1", user_key)
    return {"ok": True}


@app.post("/api/admin/settings")
async def admin_save_settings(body: SettingsBody, request: Request):
    require_admin(request)
    pairs = {
        "min_account_age_days": str(max(0, body.min_account_age_days)),
        "min_server_days": str(max(0, body.min_server_days)),
        "cooldown_hours": str(max(1, body.cooldown_hours)),
        "required_role_id": body.required_role_id.strip(),
        "strict_mode": "true" if body.strict_mode else "false",
    }
    async with db.pool.acquire() as conn:
        for k, v in pairs.items():
            await conn.execute(
                "INSERT INTO bot_settings (key, value, updated_at) VALUES ($1, $2, NOW()) ON CONFLICT (key) DO UPDATE SET value = $2, updated_at = NOW()",
                k, v
            )
    logger.info("[ADMIN WEB] Đã cập nhật bot_settings.")
    return {"ok": True}


@app.delete("/api/admin/comments/{comment_id}")
async def admin_delete_comment(comment_id: int, request: Request):
    require_admin(request)
    async with db.pool.acquire() as conn:
        await conn.execute("DELETE FROM comments WHERE id = $1", comment_id)
    return {"ok": True}


@app.get("/api/admin/system")
async def admin_system_monitor(request: Request):
    require_admin(request)
    stats = monitor.get_system_stats()
    t0 = time.perf_counter()
    db_ok = True
    try:
        async with db.pool.acquire() as conn:
            await conn.fetchval("SELECT 1")
    except Exception:
        db_ok = False
    db_ping_ms = round((time.perf_counter() - t0) * 1000, 1)

    return {
        "system": stats,
        "db": {"ok": db_ok, "ping_ms": db_ping_ms},
        "discord": {
            "ready": bot.is_ready(),
            "user": str(bot.user) if bot.user else "Đang kết nối...",
            "ping_ms": round(bot.latency * 1000, 1) if bot.is_ready() else None,
            "guilds": len(bot.guilds) if bot.is_ready() else 0,
        },
        "logs": monitor.get_recent_logs(),
    }


@app.post("/api/admin/system/clear-logs")
async def admin_clear_logs(request: Request):
    require_admin(request)
    monitor.clear_logs()
    logger.info("Đã xóa bộ nhớ đệm log.")
    return {"ok": True}
