import asyncio
import logging
import os
from datetime import datetime, timedelta, timezone
import discord
from discord import app_commands
from discord.ext import commands, tasks
import db
import oauth
import rules

logger = logging.getLogger("mrghostdev.bot")
user_locks: dict[int, asyncio.Lock] = {}


def get_user_lock(uid: int) -> asyncio.Lock:
    if uid not in user_locks:
        user_locks[uid] = asyncio.Lock()
    return user_locks[uid]


def is_owner_or_admin(interaction: discord.Interaction) -> bool:
    owner_id = os.getenv("OWNER_DISCORD_ID", "").strip()
    if owner_id and str(interaction.user.id) == owner_id:
        return True
    if isinstance(interaction.user, discord.Member) and interaction.user.guild_permissions.administrator:
        return True
    return False


async def process_discord_claim(interaction: discord.Interaction) -> None:
    if db.pool is None:
        await interaction.response.send_message("Hệ thống đang khởi động, vui lòng thử lại sau vài giây.", ephemeral=True)
        return

    lock = get_user_lock(interaction.user.id)
    if lock.locked():
        await interaction.response.send_message("Đang xử lý yêu cầu trước đó của bạn, vui lòng chờ!", ephemeral=True)
        return

    async with lock:
        # Neon ngủ có thể mất >3s, phải defer trước
        await interaction.response.defer(ephemeral=True, thinking=True)
        settings = await db.get_settings()
        if settings["strict_mode"]:
            await interaction.followup.send("Hệ thống đang tạm khóa phát key (Strict Mode). Vui lòng thử lại sau.", ephemeral=True)
            return

        if not settings["discord_claim"]:
            url = oauth.redirect_uri().removesuffix("/api/auth/discord/callback")
            await interaction.followup.send(f"Vui lòng nhận key trên web: {url}", ephemeral=True)
            return

        uid_str = str(interaction.user.id)
        now = datetime.now(timezone.utc)

        async with db.pool.acquire() as conn:
            banned = await conn.fetchrow("SELECT reason FROM blacklist WHERE user_key = $1", uid_str)
            if banned:
                await interaction.followup.send(f"Bạn đã bị hạn chế nhận key. Lý do: {banned['reason']}", ephemeral=True)
                return

            # Anti-clone mức nhẹ, ổn định
            account_age_days = (now - interaction.user.created_at).days
            if account_age_days < settings["min_account_age_days"]:
                await interaction.followup.send(
                    f"Tài khoản Discord cần tạo tối thiểu **{settings['min_account_age_days']} ngày** để nhận key (hiện tại: {account_age_days} ngày).",
                    ephemeral=True
                )
                return

            if isinstance(interaction.user, discord.Member):
                if settings["min_server_days"] > 0 and interaction.user.joined_at:
                    guild_days = (now - interaction.user.joined_at).days
                    if guild_days < settings["min_server_days"]:
                        await interaction.followup.send(
                            f"Bạn cần ở trong server tối thiểu **{settings['min_server_days']} ngày** (hiện tại: {guild_days} ngày).",
                            ephemeral=True
                        )
                        return

                req_role = settings["required_role_id"]
                if req_role.isdigit():
                    has_role = any(r.id == int(req_role) for r in interaction.user.roles)
                    if not has_role:
                        await interaction.followup.send(
                            f"Bạn cần có Role <@&{req_role}> để nhận key.",
                            ephemeral=True
                        )
                        return

            last_claim = await conn.fetchrow(
                "SELECT next_claim_at FROM claim_logs WHERE user_key = $1 ORDER BY claimed_at DESC LIMIT 1",
                uid_str
            )
            if last_claim and last_claim["next_claim_at"] > now:
                unix_ts = int(last_claim["next_claim_at"].timestamp())
                await interaction.followup.send(
                    f"Bạn đã nhận key rồi! Có thể nhận lượt tiếp theo <t:{unix_ts}:R>.",
                    ephemeral=True
                )
                return

            # Bốc key trong transaction để rollback nếu gửi tin nhắn lỗi
            async with conn.transaction():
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
                    str(interaction.user), now
                )
                if not picked:
                    await interaction.followup.send(
                        "Kho hiện đã hết key hợp lệ (còn ≥ 12h). Vui lòng chờ Admin nạp thêm!",
                        ephemeral=True
                    )
                    return

                cd_hours = rules.cooldown_for(picked["expires_at"], settings)
                next_claim = now + timedelta(hours=cd_hours)
                await conn.execute(
                    """
                    INSERT INTO claim_logs (user_key, username, source, key_id, claimed_at, next_claim_at)
                    VALUES ($1, $2, 'discord', $3, $4, $5)
                    """,
                    uid_str, str(interaction.user), picked["id"], now, next_claim
                )

                exp_unix = int(picked["expires_at"].timestamp())
                embed = discord.Embed(
                    title="🔑 Key Script của bạn",
                    description=(f"```\n{picked['key_value']}\n```\n"
                                 f"{rules.key_info(picked['created_at'], picked['expires_at'])}\n"
                                 f"Hết hạn: <t:{exp_unix}:f>\n"
                                 f"⏳ Lượt sau: <t:{int(next_claim.timestamp())}:R> (cooldown {cd_hours}h)"),
                    color=0x6366F1
                )
                embed.set_footer(text="MrGhostDev Key Hub • Không chia sẻ key cho người khác")
                # Nếu send_message ném exception, transaction tự rollback trả key về available
                await interaction.followup.send(embed=embed, ephemeral=True)
                logger.info(f"[CLAIM] Discord user {interaction.user} ({uid_str}) nhận key #{picked['id']}")


class KeyClaimView(discord.ui.View):
    def __init__(self):
        super().__init__(timeout=None)

    @discord.ui.button(
        label="Nhận Key Ngay",
        style=discord.ButtonStyle.primary,
        emoji="🔑",
        custom_id="mrghostdev:claim_key"
    )
    async def claim_button(self, interaction: discord.Interaction, button: discord.ui.Button):
        await process_discord_claim(interaction)


class MrGhostBot(commands.Bot):
    def __init__(self):
        intents = discord.Intents.default()
        super().__init__(command_prefix="!", intents=intents)

    async def setup_hook(self) -> None:
        self.add_view(KeyClaimView())
        await self.tree.sync()
        if not self.check_expiring_keys.is_running():
            self.check_expiring_keys.start()
        logger.info("Bot slash commands synced & persistent view registered.")

    async def on_ready(self) -> None:
        logger.info(f"Discord Bot online: {self.user} (ID: {self.user.id})")

    @tasks.loop(minutes=5)
    async def check_expiring_keys(self) -> None:
        if db.pool is None:
            return
        now = datetime.now(timezone.utc)
        try:
            async with db.pool.acquire() as conn:
                discarded = await conn.fetch(
                    """
                    UPDATE keys
                    SET status = 'discarded', notified_discard = TRUE
                    WHERE status = 'available'
                      AND cutoff_at <= $1
                      AND notified_discard = FALSE
                    RETURNING id
                    """,
                    now
                )
                if not discarded:
                    return
                remaining = await conn.fetchval(
                    "SELECT COUNT(*) FROM keys WHERE status = 'available' AND cutoff_at > $1",
                    now
                )
            msg = (
                f"⚠️ **Cảnh báo Kho Key (< 12h):**\n"
                f"• Đã tự hủy **{len(discarded)} key** do thời hạn còn dưới 12 giờ.\n"
                f"• Số key hợp lệ còn lại trong kho: **{remaining} key**."
            )
            logger.warning(f"Auto-discarded {len(discarded)} keys (<12h). Remaining: {remaining}")
            await self.notify_owner(msg)
        except Exception as exc:
            logger.error(f"Error in check_expiring_keys: {exc}")

    @check_expiring_keys.before_loop
    async def before_check(self) -> None:
        await self.wait_until_ready()

    async def notify_owner(self, message: str) -> None:
        owner_id = os.getenv("OWNER_DISCORD_ID", "").strip()
        if owner_id.isdigit():
            try:
                user = await self.fetch_user(int(owner_id))
                await user.send(message)
            except Exception as exc:
                logger.warning(f"Không thể DM cho OWNER_DISCORD_ID ({owner_id}): {exc}")

        log_ch_id = os.getenv("ADMIN_LOG_CHANNEL_ID", "").strip()
        if log_ch_id.isdigit():
            try:
                ch = self.get_channel(int(log_ch_id)) or await self.fetch_channel(int(log_ch_id))
                if ch:
                    await ch.send(message)
            except Exception as exc:
                logger.warning(f"Không thể gửi vào ADMIN_LOG_CHANNEL_ID: {exc}")

    async def notify_new_keys(self, count: int, ttl_hours: float) -> None:
        ch_id = os.getenv("DISCORD_NOTIFY_CHANNEL_ID", "").strip()
        if not ch_id.isdigit():
            return
        try:
            ch = self.get_channel(int(ch_id)) or await self.fetch_channel(int(ch_id))
            if ch:
                embed = discord.Embed(
                    title="📦 Kho Key vừa được nạp thêm!",
                    description=f"Admin vừa nạp **{count} key mới** (hạn {ttl_hours:g}h). Bấm nút nhận key để lấy ngay!",
                    color=0x10B981
                )
                await ch.send(embed=embed)
        except Exception as exc:
            logger.warning(f"Không thể gửi thông báo kênh Discord: {exc}")


bot = MrGhostBot()


@bot.tree.command(name="nhan_key", description="Nhận 1 key script miễn phí (ẩn riêng tư)")
async def cmd_nhan_key(interaction: discord.Interaction):
    await process_discord_claim(interaction)


@bot.tree.command(name="setup_panel", description="[Admin] Gửi bảng nút Nhận Key vào kênh này")
async def cmd_setup_panel(interaction: discord.Interaction):
    if not is_owner_or_admin(interaction):
        await interaction.response.send_message("Chỉ Admin mới dùng được lệnh này.", ephemeral=True)
        return
    embed = discord.Embed(
        title="👻 MrGhostDev — Kho Key Script",
        description=(
            "Nhấn nút **🔑 Nhận Key Ngay** bên dưới để lấy key trực tiếp.\n"
            "• Không cần vượt link quảng cáo.\n"
            "• Mỗi key đều còn ít nhất **12 giờ** sử dụng."
        ),
        color=0x6366F1
    )
    embed.set_footer(text="MrGhostDev Key Hub")
    await interaction.channel.send(embed=embed, view=KeyClaimView())
    await interaction.response.send_message("Đã tạo bảng Nhận Key thành công!", ephemeral=True)


@bot.tree.command(name="addkey", description="[Admin] Nạp nhanh key vào kho (cách nhau bởi dấu phẩy hoặc khoảng trắng)")
@app_commands.describe(keys="Danh sách key", hours="Số giờ sống (mặc định 36)")
async def cmd_addkey(interaction: discord.Interaction, keys: str, hours: app_commands.Range[float, 12.1, 8760.0] = 36.0):
    if not is_owner_or_admin(interaction):
        await interaction.response.send_message("Chỉ Admin mới dùng được lệnh này.", ephemeral=True)
        return
    raw_list = [x.strip() for x in keys.replace(",", "\n").split() if x.strip()]
    added, skipped = await db.add_keys_bulk(raw_list, ttl_hours=hours)
    logger.info(f"[ADMIN DISCORD] {interaction.user} added {added} keys, skipped {skipped}")
    await interaction.response.send_message(
        f"Đã nạp **{added} key** (hạn {hours:g}h), bỏ qua **{skipped} key** trùng.",
        ephemeral=True
    )


@bot.tree.command(name="kho", description="[Admin] Kiểm tra nhanh số lượng key trong kho")
async def cmd_kho(interaction: discord.Interaction):
    if not is_owner_or_admin(interaction):
        await interaction.response.send_message("Chỉ Admin mới dùng được lệnh này.", ephemeral=True)
        return
    now = datetime.now(timezone.utc)
    warn_time = now + timedelta(hours=15)
    async with db.pool.acquire() as conn:
        avail = await conn.fetchval("SELECT COUNT(*) FROM keys WHERE status = 'available' AND cutoff_at > $1", now)
        warn = await conn.fetchval("SELECT COUNT(*) FROM keys WHERE status = 'available' AND cutoff_at > $1 AND expires_at <= $2", now, warn_time)
        claimed = await conn.fetchval("SELECT COUNT(*) FROM keys WHERE status = 'claimed'")
        discarded = await conn.fetchval("SELECT COUNT(*) FROM keys WHERE status = 'discarded'")
    await interaction.response.send_message(
        f"📦 **Thống kê kho:**\n• Sẵn sàng (≥ 12h): **{avail}**\n• Sắp chạm 12h (12–15h): **{warn}**\n• Đã phát: **{claimed}**\n• Đã hủy (< 12h): **{discarded}**",
        ephemeral=True
    )


@bot.tree.command(name="ban_key", description="[Admin] Chặn một thành viên khỏi nhận key")
async def cmd_ban_key(interaction: discord.Interaction, user: discord.User, reason: str = "Chặn bởi Admin"):
    if not is_owner_or_admin(interaction):
        await interaction.response.send_message("Chỉ Admin mới dùng được lệnh này.", ephemeral=True)
        return
    async with db.pool.acquire() as conn:
        await conn.execute(
            "INSERT INTO blacklist (user_key, reason) VALUES ($1, $2) ON CONFLICT (user_key) DO UPDATE SET reason = $2",
            str(user.id), reason
        )
    logger.warning(f"[BAN] {interaction.user} banned {user} ({user.id})")
    await interaction.response.send_message(f"Đã chặn **{user}** khỏi hệ thống nhận key.", ephemeral=True)


@bot.tree.command(name="unban_key", description="[Admin] Gỡ chặn thành viên")
async def cmd_unban_key(interaction: discord.Interaction, user: discord.User):
    if not is_owner_or_admin(interaction):
        await interaction.response.send_message("Chỉ Admin mới dùng được lệnh này.", ephemeral=True)
        return
    async with db.pool.acquire() as conn:
        await conn.execute("DELETE FROM blacklist WHERE user_key = $1", str(user.id))
    await interaction.response.send_message(f"Đã gỡ chặn **{user}**.", ephemeral=True)


@bot.tree.command(name="strict_mode", description="[Admin] Bật hoặc tắt chế độ tạm khóa phát key")
async def cmd_strict_mode(interaction: discord.Interaction, enabled: bool):
    if not is_owner_or_admin(interaction):
        await interaction.response.send_message("Chỉ Admin mới dùng được lệnh này.", ephemeral=True)
        return
    val = "true" if enabled else "false"
    async with db.pool.acquire() as conn:
        await conn.execute(
            "INSERT INTO bot_settings (key, value) VALUES ('strict_mode', $1) ON CONFLICT (key) DO UPDATE SET value = $1, updated_at = NOW()",
            val
        )
    await interaction.response.send_message(f"Đã {'BẬT' if enabled else 'TẮT'} Strict Mode.", ephemeral=True)
