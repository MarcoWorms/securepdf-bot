from __future__ import annotations

import logging
import os
from ipaddress import ip_address
from dataclasses import dataclass
from pathlib import Path


def _required_env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"{name} is required")
    return value


def _int_env(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise RuntimeError(f"{name} must be an integer") from exc
    if value < 0:
        raise RuntimeError(f"{name} must not be negative")
    return value


def _admin_ids() -> frozenset[int]:
    raw = os.environ.get("ADMIN_USER_IDS", "").strip()
    if not raw:
        return frozenset()
    values = [item.strip() for item in raw.split(",")]
    if any(not item.isascii() or not item.isdecimal() or len(item) > 19 or int(item) == 0
           for item in values):
        raise RuntimeError("ADMIN_USER_IDS must be comma-separated positive Telegram user IDs")
    return frozenset(int(item) for item in values)


def _optional_ip_env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        return ""
    try:
        if "%" in value:
            raise ValueError("Scoped addresses are not supported")
        return str(ip_address(value))
    except ValueError as exc:
        raise RuntimeError(f"{name} must be one IP address") from exc


@dataclass(frozen=True)
class Config:
    telegram_bot_token: str
    data_dir: Path
    database_path: Path
    spool_dir: Path
    lifetime_price_stars: int
    free_scans_per_day: int
    scan_price_stars: int
    free_scans_per_month: int
    small_pack_price_stars: int
    small_pack_scan_credits: int
    power_pack_price_stars: int
    power_pack_scan_credits: int
    monthly_pass_price_stars: int
    monthly_pass_scan_credits: int
    max_telegram_file_bytes: int
    max_scan_file_bytes: int
    unpaid_scan_ttl_hours: int
    log_level: int
    clamav_host: str = ""
    clamav_port: int = 3310
    clamav_timeout_seconds: int = 30
    public_base_url: str = ""
    web_host: str = "0.0.0.0"
    web_port: int = 8080
    trusted_web_proxy_ip: str = ""
    admin_user_ids: frozenset[int] = frozenset()

    @classmethod
    def from_env(cls) -> "Config":
        data_dir = Path(os.environ.get("DATA_DIR", "./data")).expanduser()
        log_name = os.environ.get("LOG_LEVEL", "INFO").upper()
        log_level = getattr(logging, log_name, logging.INFO)
        return cls(
            telegram_bot_token=_required_env("TELEGRAM_BOT_TOKEN"),
            admin_user_ids=_admin_ids(),
            data_dir=data_dir,
            database_path=data_dir / "securepdf.sqlite3",
            spool_dir=data_dir / "spool",
            lifetime_price_stars=_int_env("LIFETIME_PRICE_STARS", 1000),
            free_scans_per_day=_int_env("FREE_SCANS_PER_DAY", 3),
            scan_price_stars=_int_env("SCAN_PRICE_STARS", 25),
            free_scans_per_month=_int_env("FREE_SCANS_PER_MONTH", 3),
            small_pack_price_stars=_int_env("SMALL_PACK_PRICE_STARS", 100),
            small_pack_scan_credits=_int_env("SMALL_PACK_SCAN_CREDITS", 5),
            power_pack_price_stars=_int_env("POWER_PACK_PRICE_STARS", 300),
            power_pack_scan_credits=_int_env("POWER_PACK_SCAN_CREDITS", 20),
            monthly_pass_price_stars=_int_env("MONTHLY_PASS_PRICE_STARS", 999),
            monthly_pass_scan_credits=_int_env("MONTHLY_PASS_SCAN_CREDITS", 100),
            max_telegram_file_bytes=_int_env("MAX_TELEGRAM_FILE_BYTES", 20 * 1024 * 1024),
            max_scan_file_bytes=_int_env("MAX_SCAN_FILE_BYTES", 32 * 1024 * 1024),
            unpaid_scan_ttl_hours=_int_env("UNPAID_SCAN_TTL_HOURS", 24),
            log_level=log_level,
            clamav_host=os.environ.get("CLAMAV_HOST", "").strip(),
            clamav_port=_int_env("CLAMAV_PORT", 3310),
            clamav_timeout_seconds=_int_env("CLAMAV_TIMEOUT_SECONDS", 30),
            public_base_url=os.environ.get("PUBLIC_BASE_URL", "").strip().rstrip("/"),
            web_host=os.environ.get("WEB_HOST", "0.0.0.0").strip() or "0.0.0.0",
            web_port=_int_env("WEB_PORT", 8080),
            trusted_web_proxy_ip=_optional_ip_env("TRUSTED_WEB_PROXY_IP"),
        )

    def ensure_dirs(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.spool_dir.mkdir(parents=True, exist_ok=True)

    def clear_spool_dir(self) -> None:
        self.spool_dir.mkdir(parents=True, exist_ok=True)
        for path in self.spool_dir.iterdir():
            if path.is_file():
                path.unlink()
