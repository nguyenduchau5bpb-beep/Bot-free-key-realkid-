import logging
import os
import time
from collections import deque
from datetime import datetime, timezone, timedelta
import psutil

VN_TZ = timezone(timedelta(hours=7))
START_TIME = time.time()


class MemoryLogHandler(logging.Handler):
    def __init__(self, maxlen: int = 250):
        super().__init__()
        self.buffer: deque[dict] = deque(maxlen=maxlen)

    def emit(self, record: logging.LogRecord) -> None:
        try:
            dt = datetime.fromtimestamp(record.created, tz=VN_TZ).strftime("%H:%M:%S")
            msg = self.format(record)
            self.buffer.append({
                "time": dt,
                "level": record.levelname,
                "logger": record.name,
                "message": msg,
            })
        except Exception:
            pass


log_handler = MemoryLogHandler(maxlen=250)
log_handler.setFormatter(logging.Formatter("%(message)s"))


def setup_logging() -> None:
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    if log_handler not in root.handlers:
        root.addHandler(log_handler)


def format_uptime(seconds: float) -> str:
    s = int(seconds)
    days, s = divmod(s, 86400)
    hours, s = divmod(s, 3600)
    minutes, s = divmod(s, 60)
    parts = []
    if days:
        parts.append(f"{days}d")
    if hours or days:
        parts.append(f"{hours}h")
    parts.append(f"{minutes}m {s}s")
    return " ".join(parts)


def get_system_stats() -> dict:
    proc = psutil.Process(os.getpid())
    mem_info = proc.memory_info()
    rss_mb = round(mem_info.rss / (1024 * 1024), 2)
    render_limit_mb = 512.0
    vm = psutil.virtual_memory()
    return {
        "process_ram_mb": rss_mb,
        "render_free_limit_mb": render_limit_mb,
        "ram_percent_of_512": round((rss_mb / render_limit_mb) * 100, 1),
        "system_ram_used_mb": round(vm.used / (1024 * 1024), 1),
        "system_ram_total_mb": round(vm.total / (1024 * 1024), 1),
        "cpu_percent": proc.cpu_percent(interval=None),
        "uptime": format_uptime(time.time() - START_TIME),
    }


def get_recent_logs() -> list[dict]:
    return list(log_handler.buffer)[::-1]


def clear_logs() -> None:
    log_handler.buffer.clear()
