from __future__ import annotations

import asyncio
import ipaddress
import socket
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urljoin, urlsplit

import aiohttp
from aiohttp.abc import AbstractResolver


class RemotePDFError(RuntimeError):
    pass


@dataclass(frozen=True)
class RemotePDFProbe:
    url: str
    file_size: int


class PublicResolver(AbstractResolver):
    """Resolve only globally routable addresses to keep remote fetching out of private networks."""

    async def resolve(self, host: str, port: int = 0, family: int = socket.AF_UNSPEC) -> list[dict[str, object]]:
        loop = asyncio.get_running_loop()
        try:
            records = await loop.getaddrinfo(host, port, family=family, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise RemotePDFError("Could not resolve that link.") from exc
        resolved: list[dict[str, object]] = []
        for address_family, socktype, protocol, _canonical, sockaddr in records:
            address = str(sockaddr[0])
            if not _is_public_address(address):
                continue
            resolved.append(
                {
                    "hostname": host,
                    "host": address,
                    "port": int(sockaddr[1]),
                    "family": address_family,
                    "proto": protocol,
                    "flags": 0,
                }
            )
        if not resolved:
            raise RemotePDFError("Private or local-network links are not allowed.")
        return resolved

    async def close(self) -> None:
        return None


def validate_public_http_url(value: str) -> str:
    url = value.strip()
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise RemotePDFError("Send one public http(s) PDF link.")
    if parsed.username or parsed.password:
        raise RemotePDFError("Links with embedded credentials are not allowed.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise RemotePDFError("That link has an invalid port.") from exc
    if port not in {None, 80, 443}:
        raise RemotePDFError("Only standard web ports are allowed.")
    if _is_ip_literal(parsed.hostname) and not _is_public_address(parsed.hostname):
        raise RemotePDFError("Private or local-network links are not allowed.")
    return url


async def probe_pdf_url(session: aiohttp.ClientSession, url: str, *, max_bytes: int) -> RemotePDFProbe:
    async with _safe_session(session) as safe_session:
        response, final_url = await _request_following_redirects(
            safe_session, "HEAD", url, allowed_statuses={405, 501}
        )
        try:
            size = _content_size(response)
            if size is None or response.status in {405, 501}:
                response.release()
                response, final_url = await _request_following_redirects(
                    safe_session, "GET", url, headers={"Range": "bytes=0-0"}
                )
                await response.content.read(2048)
                size = _content_size(response)
            if size is None:
                raise RemotePDFError("That link must provide a file size.")
            if size <= 0 or size > max_bytes:
                raise RemotePDFError(f"PDF too large. Limit: {max_bytes // (1024 * 1024)} MB")
            content_type = response.headers.get("Content-Type", "").lower()
            if "pdf" not in content_type and not urlsplit(final_url).path.lower().endswith(".pdf"):
                raise RemotePDFError("That link does not appear to be a PDF.")
            return RemotePDFProbe(url=final_url, file_size=size)
        finally:
            response.release()


async def download_pdf_url(
    session: aiohttp.ClientSession,
    url: str,
    destination: Path,
    *,
    max_bytes: int,
) -> int:
    async with _safe_session(session) as safe_session:
        response, _final_url = await _request_following_redirects(safe_session, "GET", url)
        written = 0
        try:
            content_length = _content_size(response)
            if content_length is not None and (content_length <= 0 or content_length > max_bytes):
                raise RemotePDFError(f"PDF too large. Limit: {max_bytes // (1024 * 1024)} MB")
            destination.parent.mkdir(parents=True, exist_ok=True)
            with destination.open("wb") as handle:
                async for chunk in response.content.iter_chunked(1024 * 1024):
                    written += len(chunk)
                    if written > max_bytes:
                        raise RemotePDFError(f"PDF too large. Limit: {max_bytes // (1024 * 1024)} MB")
                    handle.write(chunk)
            with destination.open("rb") as handle:
                if b"%PDF-" not in handle.read(1024):
                    raise RemotePDFError("That link did not return a recognizable PDF.")
            return written
        except Exception:
            destination.unlink(missing_ok=True)
            raise
        finally:
            response.release()


def _safe_session(source: aiohttp.ClientSession) -> aiohttp.ClientSession:
    connector = aiohttp.TCPConnector(resolver=PublicResolver(), use_dns_cache=False)
    return aiohttp.ClientSession(connector=connector, timeout=source.timeout, trust_env=False)


async def _request_following_redirects(
    session: aiohttp.ClientSession,
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    allowed_statuses: set[int] | None = None,
) -> tuple[aiohttp.ClientResponse, str]:
    current = validate_public_http_url(url)
    for _ in range(4):
        try:
            response = await session.request(method, current, allow_redirects=False, headers=headers)
        except (aiohttp.ClientError, asyncio.TimeoutError) as exc:
            raise RemotePDFError("Could not fetch that link.") from exc
        if response.status not in {301, 302, 303, 307, 308}:
            if response.status >= 400 and response.status not in (allowed_statuses or set()):
                response.release()
                raise RemotePDFError(f"Link returned HTTP {response.status}.")
            return response, current
        location = response.headers.get("Location")
        response.release()
        if not location:
            raise RemotePDFError("Link redirect had no destination.")
        current = validate_public_http_url(urljoin(str(response.url), location))
    raise RemotePDFError("Too many redirects.")


def _content_size(response: aiohttp.ClientResponse) -> int | None:
    content_range = response.headers.get("Content-Range", "")
    if "/" in content_range:
        value = content_range.rsplit("/", 1)[1]
        if value.isdigit():
            return int(value)
    value = response.headers.get("Content-Length")
    return int(value) if value and value.isdigit() else None


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _is_public_address(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False
