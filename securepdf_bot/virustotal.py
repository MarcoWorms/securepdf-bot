from __future__ import annotations

import asyncio
import hashlib
import html
import logging
from dataclasses import dataclass
from datetime import UTC, timedelta
from pathlib import Path
from typing import Any

import aiohttp

from .config import Config
from .db import Database
from .timeutil import next_utc_day, next_utc_month, parse_iso, seconds_until, utc_now

LOG = logging.getLogger(__name__)


class QuotaExceeded(RuntimeError):
    def __init__(self, limit_name: str, reset_at: str):
        self.limit_name = limit_name
        self.reset_at = reset_at
        super().__init__(f"VirusTotal {limit_name} quota exhausted until {reset_at}")


class VirusTotalError(RuntimeError):
    pass


@dataclass(frozen=True)
class ScanResult:
    summary: str
    result: dict[str, Any]
    permalink: str | None


class QuotaManager:
    def __init__(self, db: Database, config: Config):
        self.db = db
        self.config = config
        self._lock = asyncio.Lock()

    async def reserve(self, endpoint: str) -> None:
        while True:
            async with self._lock:
                wait_seconds = self._check_locked()
                if wait_seconds <= 0:
                    self.db.record_vt_request(endpoint)
                    return
            await asyncio.sleep(wait_seconds)

    def _check_locked(self) -> float:
        now = utc_now()
        minute_start = (now - timedelta(seconds=60)).isoformat(timespec="seconds")
        day_start = now.replace(hour=0, minute=0, second=0, microsecond=0).isoformat(timespec="seconds")
        month_start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0).isoformat(timespec="seconds")

        day_count = self.db.count_vt_requests_since(day_start)
        if self.config.vt_requests_per_day and day_count >= self.config.vt_requests_per_day:
            raise QuotaExceeded("daily", next_utc_day().isoformat(timespec="seconds"))

        month_count = self.db.count_vt_requests_since(month_start)
        if self.config.vt_requests_per_month and month_count >= self.config.vt_requests_per_month:
            raise QuotaExceeded("monthly", next_utc_month().isoformat(timespec="seconds"))

        minute_count = self.db.count_vt_requests_since(minute_start)
        if self.config.vt_requests_per_minute and minute_count >= self.config.vt_requests_per_minute:
            oldest = parse_iso(self.db.oldest_vt_request_since(minute_start))
            if oldest is None:
                return 1.0
            return max(1.0, (oldest + timedelta(seconds=61) - now).total_seconds())
        return 0.0


class VirusTotalClient:
    def __init__(self, api_key: str, session: aiohttp.ClientSession, quota: QuotaManager):
        self.api_key = api_key
        self.session = session
        self.quota = quota
        self.base_url = "https://www.virustotal.com/api/v3"

    async def get_file_report(self, sha256: str) -> dict[str, Any] | None:
        return await self._request("GET", f"/files/{sha256}")

    async def upload_file(self, path: Path) -> dict[str, Any]:
        endpoint = "/files"
        await self.quota.reserve(endpoint)
        form = aiohttp.FormData()
        with path.open("rb") as handle:
            form.add_field("file", handle, filename=path.name, content_type="application/pdf")
            async with self.session.post(
                f"{self.base_url}{endpoint}",
                headers={"x-apikey": self.api_key},
                data=form,
            ) as response:
                data = await self._read_response(response, endpoint)
        if data is None:
            raise VirusTotalError("VirusTotal upload did not return a response")
        return data

    async def get_analysis(self, analysis_id: str) -> dict[str, Any] | None:
        return await self._request("GET", f"/analyses/{analysis_id}")

    async def _request(self, method: str, endpoint: str) -> dict[str, Any] | None:
        await self.quota.reserve(endpoint)
        async with self.session.request(
            method,
            f"{self.base_url}{endpoint}",
            headers={"x-apikey": self.api_key},
        ) as response:
            return await self._read_response(response, endpoint)

    async def _read_response(self, response: aiohttp.ClientResponse, endpoint: str) -> dict[str, Any] | None:
        if response.status == 404:
            return None
        if response.status == 204:
            raise QuotaExceeded("remote", (utc_now() + timedelta(minutes=1)).isoformat(timespec="seconds"))
        if response.status == 429:
            raise QuotaExceeded("remote", (utc_now() + timedelta(minutes=1)).isoformat(timespec="seconds"))
        text = await response.text()
        if response.status >= 400:
            raise VirusTotalError(f"{endpoint} failed with HTTP {response.status}: {text[:300]}")
        try:
            return await response.json()
        except Exception as exc:  # noqa: BLE001
            raise VirusTotalError(f"{endpoint} returned invalid JSON") from exc


async def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = await asyncio.to_thread(handle.read, 1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def parse_report(data: dict[str, Any], *, sha256: str, file_name: str) -> ScanResult:
    vt_object = data.get("data") or {}
    attributes = vt_object.get("attributes") or {}
    stats = attributes.get("last_analysis_stats") or attributes.get("stats") or {}
    results = attributes.get("last_analysis_results") or attributes.get("results") or {}
    status = attributes.get("status")

    malicious = int(stats.get("malicious") or 0)
    suspicious = int(stats.get("suspicious") or 0)
    harmless = int(stats.get("harmless") or 0)
    undetected = int(stats.get("undetected") or 0)
    timeout = int(stats.get("timeout") or 0)
    total = sum(int(value or 0) for value in stats.values()) if stats else 0

    if malicious or suspicious:
        verdict = "Detections found"
    elif status and status != "completed":
        verdict = f"Analysis status: {status}"
    else:
        verdict = "No detections reported"

    flagged: list[str] = []
    for engine_name, engine_result in sorted(results.items()):
        category = engine_result.get("category")
        if category in {"malicious", "suspicious"}:
            label = engine_result.get("result") or category
            flagged.append(f"{engine_name}: {label}")
        if len(flagged) >= 5:
            break

    permalink = f"https://www.virustotal.com/gui/file/{sha256}"
    result = {
        "sha256": sha256,
        "file_name": file_name,
        "verdict": verdict,
        "stats": {
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "undetected": undetected,
            "timeout": timeout,
            "total": total,
        },
        "flagged": flagged,
        "permalink": permalink,
        "raw_type": vt_object.get("type"),
        "raw_id": vt_object.get("id"),
    }
    summary = (
        f"{verdict}. Malicious: {malicious}, suspicious: {suspicious}, "
        f"harmless: {harmless}, undetected: {undetected}."
    )
    return ScanResult(summary=summary, result=result, permalink=permalink)


def render_result_message(result: ScanResult) -> str:
    data = result.result
    stats = data["stats"]
    malicious = int(stats["malicious"])
    suspicious = int(stats["suspicious"])
    if malicious:
        emoji = "🔴"
        verdict = "Unsafe"
    elif suspicious:
        emoji = "🟡"
        verdict = "Suspicious"
    elif str(data.get("verdict", "")).lower().startswith("virustotal analysis is still pending"):
        emoji = "🟡"
        verdict = "Still checking"
    else:
        emoji = "🟢"
        verdict = "No threats found"

    lines = [
        f"{emoji} <b>{verdict}</b>",
        f"<code>{html.escape(str(data['file_name']))}</code>",
        "",
        (
            f"Malicious: <b>{malicious}</b> | "
            f"Suspicious: <b>{suspicious}</b> | "
            f"Clean: <b>{stats['harmless']}</b>"
        ),
    ]
    if data.get("flagged"):
        lines.append("")
        lines.append("<b>Detections</b>")
        for item in data["flagged"]:
            lines.append(f"- {html.escape(item)}")
    if result.permalink:
        lines.append("")
        lines.append(f'<a href="{html.escape(result.permalink)}">Full report</a>')
    return "\n".join(lines)


def quota_wait_message(exc: QuotaExceeded) -> str:
    return (
        "⏳ Scan queued. The provider limit is full right now.\n"
        f"Retry after: {exc.reset_at} UTC"
    )


async def sleep_until_iso(value: str | None, fallback_seconds: float) -> None:
    target = parse_iso(value)
    if target is None:
        await asyncio.sleep(fallback_seconds)
        return
    await asyncio.sleep(max(fallback_seconds, seconds_until(target)))
