# MrGhostDev — Key Vault & Discord Bot

Hệ thống chạy chung **Discord Bot (`discord.py`)** + **Web Portal (`FastAPI`)** trên cùng 1 service Render Free, lưu trữ bền vững trên **Neon.tech PostgreSQL**.

## 1. Cấu hình biến môi trường trên Render (Environment Variables)

- `DISCORD_TOKEN`: Token bot từ Discord Developer Portal.
- `DATABASE_URL`: Chuỗi kết nối PostgreSQL từ Neon.tech (dạng `postgresql://...sslmode=require`).
- `OWNER_DISCORD_ID`: ID Discord của bạn (để nhận DM tự động khi có key còn dưới 12h).
- `ADMIN_USERNAME`: Tên đăng nhập Admin (mặc định `mrghostdev`).
- `ADMIN_PASSWORD`: Mật khẩu Admin bạn tự đặt.
- `SESSION_SECRET`: Chuỗi ký tự ngẫu nhiên dài để bảo vệ cookie đăng nhập.
- `ADMIN_LOG_CHANNEL_ID` *(tùy chọn)*: ID kênh Discord riêng nếu muốn nhận thông báo hủy key ngoài DM.
- `DISCORD_NOTIFY_CHANNEL_ID` *(tùy chọn)*: ID kênh Discord để bot báo khi bạn nạp key mới từ Web.

## 2. Lệnh Deploy trên Render

- **Build Command:** `pip install -r requirements.txt`
- **Start Command:** `uvicorn main:app --host 0.0.0.0 --port $PORT`
- **Health Check Path:** `/health`

## 3. Giữ Bot thức 24/7 trên Render Free

Tạo một lịch miễn phí trên **cron-job.org** hoặc **UptimeRobot** gọi `GET https://<ten-app>.onrender.com/health` mỗi **5 phút** để Render không tự ngủ.

## 4. Các lệnh Discord Bot

- `/setup_panel` *(Admin)*: Gửi bảng nút **🔑 Nhận Key Ngay** vào kênh.
- `/addkey` *(Admin)*: Nạp nhanh 1 hoặc nhiều key trực tiếp trên Discord.
- `/kho` *(Admin)*: Xem thống kê kho hiện tại.
- `/ban_key` & `/unban_key` *(Admin)*: Chặn / gỡ chặn thành viên.
- `/strict_mode` *(Admin)*: Bật/tắt tạm khóa phát key.
- `/nhan_key` *(Member)*: Lấy key trực tiếp (tin nhắn ẩn chỉ người nhận thấy).

### Lệnh mới

- Thành viên: `/help`, `/key_cua_toi`, `/cooldown`, `/tonkho`
- Admin: `/addkey_file`, `/tim_key`, `/thu_hoi`, `/tang_key`, `/reset_cooldown`, `/lichsu`, `/thongke`, `/ds_ban`, `/xuat_key`, `/don_kho`, `/cauhinh`

## Đăng nhập bằng Discord

1. Discord Developer Portal → app của bot → **OAuth2** → copy Client ID, Client Secret.
2. Thêm Redirect: `https://<ten-app>.onrender.com/api/auth/discord/callback`
3. Thêm biến `DISCORD_CLIENT_ID`, `DISCORD_CLIENT_SECRET` trên Render (`PUBLIC_URL` nếu dùng domain riêng).

## Cooldown và chống lạm dụng

- Key còn dưới 24h: cooldown 7h; dưới 15h: 5h (đổi bằng `/cauhinh`).
- Web: tối đa 2 tài khoản/IP (slot nhả sau 30 ngày); quá 3 IP trong 60 phút thì khoá nhận key 5–10h. Admin được miễn.
- Lệnh trong Discord không thấy được IP. Muốn mọi người đều bị kiểm tra: `/cauhinh phat_qua_discord:False`.
- `/reset_cooldown` gỡ cooldown, phạt và slot IP.
