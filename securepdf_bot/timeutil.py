from __future__ import annotations

from datetime import UTC, datetime, timedelta


def utc_now() -> datetime:
    return datetime.now(UTC)


def iso_now() -> str:
    return utc_now().isoformat(timespec="seconds")


def parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def utc_month_key(moment: datetime | None = None) -> str:
    current = moment or utc_now()
    current = current.astimezone(UTC)
    return f"{current.year:04d}-{current.month:02d}"


def utc_day_key(moment: datetime | None = None) -> str:
    current = moment or utc_now()
    return current.astimezone(UTC).date().isoformat()


def next_utc_day() -> datetime:
    now = utc_now()
    return (now + timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)


def next_utc_month() -> datetime:
    now = utc_now()
    if now.month == 12:
        return now.replace(year=now.year + 1, month=1, day=1, hour=0, minute=0, second=0, microsecond=0)
    return now.replace(month=now.month + 1, day=1, hour=0, minute=0, second=0, microsecond=0)


def seconds_until(moment: datetime) -> float:
    return max(0.0, (moment - utc_now()).total_seconds())
