"""Đăng nhập web bằng Discord (OAuth2, scope identify)."""
import logging
import os
import secrets
from urllib.parse import urlencode

import httpx
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import RedirectResponse

import ipguard

logger = logging.getLogger("mrghostdev.web")
API = "https://discord.com/api/v10"
STATE_COOKIE = "mgd_oauth_state"


def redirect_uri() -> str:
    base = os.getenv("PUBLIC_URL") or os.getenv("RENDER_EXTERNAL_URL") or "http://localhost:8000"
    return base.rstrip("/") + "/api/auth/discord/callback"


def build_router(set_session_cookie) -> APIRouter:
    router = APIRouter()
    secure = os.getenv("RENDER", "").lower() == "true"

    def back(error: str) -> RedirectResponse:
        return RedirectResponse("/?" + urlencode({"error": error}), 302)

    @router.get("/api/auth/discord")
    async def start():
        client_id = os.getenv("DISCORD_CLIENT_ID", "").strip()
        if not client_id:
            return back("Admin chưa cấu hình đăng nhập Discord.")
        state = secrets.token_urlsafe(24)
        resp = RedirectResponse("https://discord.com/oauth2/authorize?" + urlencode({
            "client_id": client_id, "response_type": "code", "scope": "identify",
            "redirect_uri": redirect_uri(), "state": state}), 302)
        resp.set_cookie(STATE_COOKIE, state, max_age=600, httponly=True, samesite="lax", secure=secure)
        return resp

    @router.get("/api/auth/discord/callback")
    async def callback(request: Request, code: str = "", state: str = ""):
        saved = request.cookies.get(STATE_COOKIE, "")
        if not code or not saved or not secrets.compare_digest(state.encode(), saved.encode()):
            return back("Đăng nhập Discord bị huỷ hoặc hết hạn, thử lại nhé.")
        try:
            async with httpx.AsyncClient(timeout=15) as http:
                token = await http.post(f"{API}/oauth2/token", data={
                    "grant_type": "authorization_code", "code": code, "redirect_uri": redirect_uri()},
                    auth=(os.getenv("DISCORD_CLIENT_ID", "").strip(), os.getenv("DISCORD_CLIENT_SECRET", "").strip()))
                token.raise_for_status()
                me = await http.get(f"{API}/users/@me",
                                    headers={"Authorization": f"Bearer {token.json()['access_token']}"})
                me.raise_for_status()
                user = me.json()
        except (httpx.HTTPError, KeyError, ValueError) as exc:
            logger.warning(f"OAuth Discord lỗi: {exc}")
            return back("Không kết nối được Discord, thử lại sau.")
        try:
            await ipguard.check_account_limit(request, user["id"])
        except HTTPException as exc:
            return back(exc.detail)
        resp = RedirectResponse("/", 302)
        set_session_cookie(resp, user["username"], "member", user["id"])
        resp.delete_cookie(STATE_COOKIE)
        logger.info(f"[AUTH] Discord login: {user['username']} ({user['id']})")
        return resp

    return router
