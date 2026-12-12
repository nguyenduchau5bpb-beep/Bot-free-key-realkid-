"""Lệnh bổ sung cho MrGhostDev Key Bot."""
import io
import logging
from datetime import datetime, timedelta, timezone

import discord
from discord import app_commands

import db
import ipguard
import rules
from bot import bot, is_owner_or_admin

logger = logging.getLogger("mrghostdev.bot")


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def ts(dt: datetime, style: str = "R") -> str:
    return f"<t:{int(dt.timestamp())}:{style}>"


async def reply(interaction: discord.Interaction, content: str = None, **kwargs):
    await interaction.followup.send(content, ephemeral=True,
                                    allowed_mentions=discord.AllowedMentions.none(), **kwargs)


async def ready(interaction: discord.Interaction, admin: bool = False) -> bool:
    """Defer sớm (tránh quá hạn 3 giây), kiểm tra DB và quyền."""
    await interaction.response.defer(ephemeral=True, thinking=True)
    if admin and not is_owner_or_admin(interaction):
        await reply(interaction, "Chỉ Admin mới dùng được lệnh này.")
        return False
    if db.pool is None:
        await reply(interaction, "Hệ thống đang khởi động, thử lại sau vài giây.")
        return False
    return True


# ───────────── Thành viên ─────────────

@bot.tree.command(name="help", description="Xem danh sách lệnh")
async def cmd_help(interaction: discord.Interaction):
    text = ("**Thành viên**\n"
            "`/nhan_key` nhận key • `/key_cua_toi` xem lại key\n"
            "`/cooldown` thời gian chờ • `/tonkho` số key còn")
    if is_owner_or_admin(interaction):
        text += ("\n\n**Admin**\n"
                 "`/setup_panel` `/addkey` `/addkey_file` `/kho` `/thongke`\n"
                 "`/tim_key` `/thu_hoi` `/tang_key` `/xuat_key` `/don_kho`\n"
                 "`/reset_cooldown` `/lichsu` `/ds_ban` `/ban_key` `/unban_key`\n"
                 "`/cauhinh` `/strict_mode`")
    await interaction.response.send_message(text, ephemeral=True)


@bot.tree.command(name="key_cua_toi", description="Xem lại các key còn hạn của bạn")
async def cmd_my_keys(interaction: discord.Interaction):
    if not await ready(interaction):
        return
    async with db.pool.acquire() as conn:
        rows = await conn.fetch(
            """SELECT k.key_value, k.created_at, k.expires_at FROM claim_logs c JOIN keys k ON k.id = c.key_id
               WHERE c.user_key = $1 AND k.status = 'claimed' AND k.expires_at > $2
               ORDER BY c.claimed_at DESC LIMIT 5""",
            str(interaction.user.id), utcnow())
    if not rows:
        await reply(interaction, "Bạn chưa có key nào còn hạn.")
        return
    await reply(interaction, "\n".join(
        f"```\n{r['key_value']}\n```{rules.key_info(r['created_at'], r['expires_at'])}" for r in rows)[:2000])


@bot.tree.command(name="cooldown", description="Xem bao lâu nữa được nhận key")
async def cmd_cooldown(interaction: discord.Interaction):
    if not await ready(interaction):
        return
    async with db.pool.acquire() as conn:
        nxt = await conn.fetchval(
            "SELECT next_claim_at FROM claim_logs WHERE user_key = $1 ORDER BY claimed_at DESC, id DESC LIMIT 1",
            str(interaction.user.id))
    if nxt and nxt > utcnow():
        await reply(interaction, f"⏳ Bạn nhận được key tiếp theo {ts(nxt)}.")
    else:
        await reply(interaction, "✅ Bạn có thể nhận key ngay.")


@bot.tree.command(name="tonkho", description="Xem số key còn trong kho")
async def cmd_stock(interaction: discord.Interaction):
    if not await ready(interaction):
        return
    async with db.pool.acquire() as conn:
        n = await conn.fetchval(
            "SELECT COUNT(*) FROM keys WHERE status = 'available' AND cutoff_at > $1", utcnow())
    await reply(interaction, f"📦 Kho còn **{n}** key.")


# ───────────── Admin ─────────────

@bot.tree.command(name="addkey_file", description="[Admin] Nạp key từ file .txt (mỗi dòng 1 key)")
@app_commands.describe(file="File .txt", hours="Số giờ sống, phải lớn hơn 12")
async def cmd_addkey_file(interaction: discord.Interaction, file: discord.Attachment,
                          hours: app_commands.Range[float, 12.1, 8760.0] = 36.0):
    if not await ready(interaction, admin=True):
        return
    if not file.filename.lower().endswith(".txt") or file.size > 200_000:
        await reply(interaction, "Chỉ nhận file .txt tối đa 200KB.")
        return
    try:
        lines = (await file.read()).decode("utf-8-sig").splitlines()
    except UnicodeDecodeError:
        await reply(interaction, "File phải lưu dạng UTF-8.")
        return
    added, skipped = await db.add_keys_bulk(lines, ttl_hours=hours)
    logger.info(f"[ADMIN] {interaction.user} nạp file: {added} key, trùng {skipped}")
    await reply(interaction, f"Đã nạp **{added}** key, bỏ qua **{skipped}** key trùng.")


@bot.tree.command(name="tim_key", description="[Admin] Tra cứu thông tin một key")
async def cmd_find_key(interaction: discord.Interaction, key: str):
    if not await ready(interaction, admin=True):
        return
    async with db.pool.acquire() as conn:
        r = await conn.fetchrow("SELECT * FROM keys WHERE key_value = $1", key.strip())
    if not r:
        await reply(interaction, "Không tìm thấy key.")
        return
    await reply(interaction,
                f"**Key #{r['id']}**\n• Trạng thái: `{r['status']}`\n"
                f"• Người nhận: {r['claimed_by'] or '—'}\n• Hết hạn: {ts(r['expires_at'], 'f')}")


@bot.tree.command(name="thu_hoi", description="[Admin] Thu hồi một key")
async def cmd_revoke(interaction: discord.Interaction, key: str):
    if not await ready(interaction, admin=True):
        return
    async with db.pool.acquire() as conn:
        kid = await conn.fetchval(
            "UPDATE keys SET status = 'revoked' WHERE key_value = $1 RETURNING id", key.strip())
    if kid:
        logger.info(f"[ADMIN] {interaction.user} thu hồi key #{kid}")
    await reply(interaction, f"Đã thu hồi key #{kid} trong kho." if kid else "Không tìm thấy key.")


@bot.tree.command(name="tang_key", description="[Admin] Tặng 1 key cho thành viên qua DM")
async def cmd_gift(interaction: discord.Interaction, user: discord.User):
    if not await ready(interaction, admin=True):
        return
    if user.bot:
        await reply(interaction, "Không thể tặng key cho bot.")
        return
    now, uid = utcnow(), str(user.id)
    try:
        async with db.pool.acquire() as conn:
            async with conn.transaction():
                picked = await conn.fetchrow(
                    """UPDATE keys SET status = 'claimed', claimed_by = $1, claimed_at = $2
                       WHERE id = (SELECT id FROM keys WHERE status = 'available' AND cutoff_at > $2
                                   ORDER BY expires_at LIMIT 1 FOR UPDATE SKIP LOCKED)
                       RETURNING id, key_value, created_at, expires_at""", str(user), now)
                if not picked:
                    await reply(interaction, "Kho đã hết key hợp lệ.")
                    return
                # Giữ nguyên cooldown hiện tại của người nhận
                old = await conn.fetchval(
                    "SELECT next_claim_at FROM claim_logs WHERE user_key = $1 ORDER BY claimed_at DESC, id DESC LIMIT 1", uid)
                await conn.execute(
                    """INSERT INTO claim_logs (user_key, username, source, key_id, claimed_at, next_claim_at)
                       VALUES ($1, $2, 'gift', $3, $4, $5)""",
                    uid, str(user), picked["id"], now, old or now)
                # DM lỗi -> transaction rollback, key trở lại kho
                await user.send(f"🎁 Bạn được tặng key:\n```\n{picked['key_value']}\n```"
                                f"{rules.key_info(picked['created_at'], picked['expires_at'])}")
    except discord.HTTPException:
        await reply(interaction, "Không gửi được DM (người này đang tắt tin nhắn). Key vẫn còn trong kho.")
        return
    logger.info(f"[GIFT] {interaction.user} tặng key #{picked['id']} cho {user}")
    await reply(interaction, f"Đã gửi key cho **{user}**.")


@bot.tree.command(name="reset_cooldown", description="[Admin] Cho thành viên nhận key lại ngay")
async def cmd_reset_cooldown(interaction: discord.Interaction, user: discord.User):
    if not await ready(interaction, admin=True):
        return
    async with db.pool.acquire() as conn:
        await conn.execute(
            "UPDATE claim_logs SET next_claim_at = $2 WHERE user_key = $1 AND next_claim_at > $2",
            str(user.id), utcnow())
    await ipguard.reset_user(str(user.id))
    logger.info(f"[ADMIN] {interaction.user} reset cooldown cho {user}")
    await reply(interaction, f"Đã reset cooldown cho **{user}**.")


@bot.tree.command(name="lichsu", description="[Admin] 10 lượt nhận key gần nhất")
async def cmd_history(interaction: discord.Interaction, user: discord.User = None):
    if not await ready(interaction, admin=True):
        return
    async with db.pool.acquire() as conn:
        rows = await conn.fetch(
            """SELECT username, source, key_id, claimed_at FROM claim_logs
               WHERE $1::text IS NULL OR user_key = $1 ORDER BY id DESC LIMIT 10""",
            str(user.id) if user else None)
    text = "\n".join(
        f"• {discord.utils.escape_markdown(r['username'])} ({r['source']}) key #{r['key_id']} {ts(r['claimed_at'])}"
        for r in rows)
    await reply(interaction, text or "Chưa có lượt nhận nào.")


@bot.tree.command(name="thongke", description="[Admin] Số lượt nhận key 24h / 7 ngày")
async def cmd_stats(interaction: discord.Interaction):
    if not await ready(interaction, admin=True):
        return
    now = utcnow()
    async with db.pool.acquire() as conn:
        r = await conn.fetchrow(
            """SELECT COUNT(*) FILTER (WHERE claimed_at > $1) AS d,
                      COUNT(*) FILTER (WHERE claimed_at > $2) AS w,
                      COUNT(DISTINCT user_key) FILTER (WHERE claimed_at > $2) AS u
               FROM claim_logs""", now - timedelta(days=1), now - timedelta(days=7))
    await reply(interaction, f"📊 24h: **{r['d']}** lượt\n7 ngày: **{r['w']}** lượt từ **{r['u']}** người")


@bot.tree.command(name="ds_ban", description="[Admin] Danh sách đang bị chặn")
async def cmd_ban_list(interaction: discord.Interaction):
    if not await ready(interaction, admin=True):
        return
    async with db.pool.acquire() as conn:
        rows = await conn.fetch("SELECT user_key, reason FROM blacklist ORDER BY created_at DESC LIMIT 20")
    text = "\n".join(
        f"• {'<@' + r['user_key'] + '>' if r['user_key'].isdigit() else r['user_key']}: {r['reason'][:60]}"
        for r in rows)
    await reply(interaction, text[:2000] or "Danh sách trống.")


@bot.tree.command(name="xuat_key", description="[Admin] Tải file các key còn trong kho")
async def cmd_export(interaction: discord.Interaction):
    if not await ready(interaction, admin=True):
        return
    async with db.pool.acquire() as conn:
        rows = await conn.fetch(
            "SELECT key_value FROM keys WHERE status = 'available' AND cutoff_at > $1 ORDER BY expires_at", utcnow())
    if not rows:
        await reply(interaction, "Kho trống.")
        return
    data = "\n".join(r["key_value"] for r in rows).encode("utf-8")
    logger.info(f"[ADMIN] {interaction.user} xuất {len(rows)} key")
    await reply(interaction, f"{len(rows)} key:", file=discord.File(io.BytesIO(data), "keys.txt"))


@bot.tree.command(name="don_kho", description="[Admin] Xoá key đã huỷ/thu hồi chưa từng phát")
async def cmd_purge(interaction: discord.Interaction):
    if not await ready(interaction, admin=True):
        return
    # Không đụng key đã phát: xoá chúng sẽ mất lịch sử và cooldown (ON DELETE CASCADE)
    async with db.pool.acquire() as conn:
        res = await conn.execute(
            """DELETE FROM keys k WHERE k.status IN ('discarded', 'revoked')
               AND NOT EXISTS (SELECT 1 FROM claim_logs c WHERE c.key_id = k.id)""")
    await reply(interaction, f"🧹 Đã xoá **{res.split()[-1]}** key.")


@bot.tree.command(name="cauhinh", description="[Admin] Xem hoặc đổi điều kiện nhận key")
@app_commands.describe(cooldown_gio="Giờ chờ giữa 2 lượt", tuoi_tk_ngay="Tuổi tài khoản tối thiểu",
                       ngay_trong_server="Số ngày ở server tối thiểu", role="Role bắt buộc",
                       bo_role="Bỏ yêu cầu role", cd_duoi_24h="Cooldown khi key còn dưới 24h",
                       cd_duoi_15h="Cooldown khi key còn dưới 15h",
                       phat_qua_discord="Tắt để chỉ phát key trên web (chặn theo IP được)")
async def cmd_config(interaction: discord.Interaction,
                     cooldown_gio: app_commands.Range[int, 1, 720] = None,
                     tuoi_tk_ngay: app_commands.Range[int, 0, 3650] = None,
                     ngay_trong_server: app_commands.Range[int, 0, 3650] = None,
                     role: discord.Role = None, bo_role: bool = False,
                     cd_duoi_24h: app_commands.Range[int, 1, 720] = None,
                     cd_duoi_15h: app_commands.Range[int, 1, 720] = None,
                     phat_qua_discord: bool = None):
    if not await ready(interaction, admin=True):
        return
    changes = {k: str(v) for k, v in {
        "cooldown_hours": cooldown_gio, "min_account_age_days": tuoi_tk_ngay,
        "min_server_days": ngay_trong_server, "cd_under_24h": cd_duoi_24h, "cd_under_15h": cd_duoi_15h,
        "discord_claim": None if phat_qua_discord is None else str(phat_qua_discord).lower(), "required_role_id": role.id if role else None,
    }.items() if v is not None}
    if bo_role:
        changes["required_role_id"] = ""
    async with db.pool.acquire() as conn:
        for k, v in changes.items():
            await conn.execute(
                """INSERT INTO bot_settings (key, value) VALUES ($1, $2)
                   ON CONFLICT (key) DO UPDATE SET value = $2, updated_at = NOW()""", k, v)
    s = await db.get_settings()
    req = f"<@&{s['required_role_id']}>" if s["required_role_id"] else "không"
    await reply(interaction,
                f"⚙️ Cooldown: **{s['cooldown_hours']}h** (<24h: {s['cd_under_24h']}h, <15h: {s['cd_under_15h']}h)\n"
                f"Phát qua Discord: **{'bật' if s['discord_claim'] else 'tắt'}**\nTuổi tài khoản: **{s['min_account_age_days']} ngày**\n"
                f"Ở server: **{s['min_server_days']} ngày**\nRole: {req}\n"
                f"Strict mode: **{'bật' if s['strict_mode'] else 'tắt'}**")
