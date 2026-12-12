"""Luật chung cho bot và web: thời gian key và cooldown linh hoạt."""
from datetime import datetime, timezone


def hours_between(a: datetime, b: datetime) -> float:
    return max(0.0, (b - a).total_seconds() / 3600)


def key_age_left(created_at: datetime, expires_at: datetime) -> tuple[float, float]:
    now = datetime.now(timezone.utc)
    return round(hours_between(created_at, now), 1), round(hours_between(now, expires_at), 1)


def key_info(created_at: datetime, expires_at: datetime) -> str:
    age, left = key_age_left(created_at, expires_at)
    return f"🕒 Key đã up **{age:g}h** • còn **{left:g}h** là hết hạn"


def cooldown_for(expires_at: datetime, settings: dict) -> int:
    """Key càng gần hết hạn thì cooldown càng ngắn (không bao giờ dài hơn mặc định)."""
    left = hours_between(datetime.now(timezone.utc), expires_at)
    hours = settings["cooldown_hours"]
    if left < 15:
        return min(hours, settings["cd_under_15h"])
    if left < 24:
        return min(hours, settings["cd_under_24h"])
    return hours
