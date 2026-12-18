from __future__ import annotations

import ipaddress
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit


@dataclass(frozen=True)
class LinkItem:
    raw: str
    url: str
    scheme: str
    host: str
    domain: str
    source: str


@dataclass(frozen=True)
class LinkFinding:
    severity: str
    title: str
    detail: str = ""


_URL_RE = re.compile(
    r"(?i)(?:https?://|www\.)[^\s<>()\"'\[\]{}]+|(?:javascript|file|data):[^\s<>()\"'\[\]{}]{0,256}"
)
_URI_ACTION_RE = re.compile(rb"/URI\s*(\((?:\\.|[^\\)]){0,4096}\)|<\s*[0-9a-fA-F\s]{4,4096}\s*>)", re.I | re.S)
_ACTION_FILE_RE = re.compile(
    rb"/S\s*/(?:SubmitForm|GoToR|GoToE|Launch|ImportData)\b.{0,2400}/F\s*"
    rb"(\((?:\\.|[^\\)]){0,4096}\)|<\s*[0-9a-fA-F\s]{4,4096}\s*>)",
    re.I | re.S,
)

_SHORTENER_DOMAINS = {
    "bit.ly",
    "bitly.com",
    "buff.ly",
    "cutt.ly",
    "goo.gl",
    "is.gd",
    "lnkd.in",
    "ow.ly",
    "rb.gy",
    "rebrand.ly",
    "shorturl.at",
    "t.co",
    "tiny.cc",
    "tinyurl.com",
}

_LINK_HUB_DOMAINS = {
    "beacons.ai",
    "bio.link",
    "linktr.ee",
    "lnk.bio",
    "solo.to",
    "taplink.cc",
}

_RISKY_DOWNLOAD_EXTENSIONS = {
    ".apk",
    ".bat",
    ".cmd",
    ".com",
    ".dmg",
    ".exe",
    ".hta",
    ".iso",
    ".js",
    ".msi",
    ".pkg",
    ".ps1",
    ".scr",
    ".vbs",
    ".wsf",
}

_ARCHIVE_EXTENSIONS = {".7z", ".gz", ".rar", ".tar", ".zip"}

_BRAND_DOMAINS = {
    "aave": ("aave.com",),
    "binance": ("binance.com",),
    "bybit": ("bybit.com",),
    "calendly": ("calendly.com",),
    "coinbase": ("coinbase.com", "coinbasewallet.com"),
    "docusign": ("docusign.com", "docusign.net"),
    "dropbox": ("dropbox.com", "dropboxusercontent.com"),
    "google": ("google.com", "googleusercontent.com"),
    "kraken": ("kraken.com",),
    "ledger": ("ledger.com",),
    "metamask": ("metamask.io",),
    "notion": ("notion.so", "notion.site"),
    "okx": ("okx.com",),
    "opensea": ("opensea.io",),
    "phantom": ("phantom.app",),
    "telegram": ("telegram.org", "t.me"),
    "trezor": ("trezor.io",),
    "uniswap": ("uniswap.org",),
    "walletconnect": ("walletconnect.com", "walletconnect.network", "walletconnect.org"),
}

_CRYPTO_ACTION_PATTERNS = {
    "wallet connection request": re.compile(
        r"\b(?:connect|sync|validate|verify|authenticate|import|restore)\s+(?:your\s+)?wallet\b|\bwallet\s+(?:connect|verification|validation|sync)\b",
        re.I,
    ),
    "transaction signing request": re.compile(
        r"\b(?:sign|approve|authorize)\s+(?:a\s+)?(?:message|transaction|approval|spend|spending|permit)\b",
        re.I,
    ),
}

_CONCRETE_LINK_RISK_TITLES = {
    "Brand-like domain",
    "Link hub",
    "Lookalike Unicode domain",
    "Misleading @ in link",
    "Raw IP address link",
    "Shortened link",
}

_SECRET_TERMS = r"(?:seed phrase|secret recovery phrase|recovery phrase|private key|mnemonic|12 words|24 words)"
_SECRET_VERBS = r"(?:enter|provide|submit|paste|share|send|verify|confirm|import|restore|sync|validate|type)"
_SECRET_REQUEST_RE = re.compile(
    rf"\b{_SECRET_VERBS}\b.{{0,100}}\b{_SECRET_TERMS}\b|\b{_SECRET_TERMS}\b.{{0,100}}\b{_SECRET_VERBS}\b",
    re.I | re.S,
)
_SECRET_SAFE_CONTEXT_RE = re.compile(r"\b(?:never|do not|don't|dont|cannot|will not|should not)\b.{0,80}\b(?:share|send|provide|enter|paste)\b", re.I | re.S)


def analyze_pdf_link_safety(
    path: Path,
    views: list[bytes],
    *,
    timeout_seconds: int = 8,
    discovered_urls: list[str] | None = None,
) -> dict:
    visible_text = _extract_visible_text(path, timeout_seconds=timeout_seconds)
    qr_texts = _extract_qr_texts(path, timeout_seconds=timeout_seconds)
    text_blobs = [visible_text, *qr_texts]
    text_blobs.extend(_extract_printable_stream_texts(views))

    links: list[LinkItem] = []
    for url in discovered_urls or []:
        parsed = _parse_link(url, source="pdf-structured")
        if parsed:
            links.append(parsed)
    for index, view in enumerate(views):
        links.extend(_links_from_pdf_actions(view, source=f"pdf:{index}"))
    if visible_text:
        links.extend(_links_from_text(visible_text, source="text"))
    for qr_text in qr_texts:
        qr_links = _links_from_text(qr_text, source="qr")
        if qr_links:
            links.extend(qr_links)

    links = _dedupe_links(links)
    findings = _analyze_links(links)
    text_findings = _analyze_crypto_text("\n".join(text_blobs), findings)
    findings.extend(text_findings)
    findings = _dedupe_findings(findings)

    warning_count = sum(1 for finding in findings if finding.severity == "warning")
    critical_count = sum(1 for finding in findings if finding.severity == "critical")
    if critical_count:
        status = "unsafe"
    elif warning_count:
        status = "review"
    elif links:
        status = "links_found"
    else:
        status = "clean"

    domains = sorted({link.domain for link in links if link.domain})
    qr_domains = sorted({link.domain for link in links if link.domain and link.source == "qr"})
    flagged = [
        f"{finding.title}: {finding.detail}" if finding.detail else finding.title
        for finding in findings[:10]
    ]
    return {
        "status": status,
        "external_link_count": len([link for link in links if link.scheme in {"http", "https"}]),
        "qr_link_count": len([link for link in links if link.source == "qr"]),
        "domains": domains[:12],
        "qr_domains": qr_domains[:8],
        "warnings": warning_count,
        "critical": critical_count,
        "flagged": flagged,
    }


def _links_from_pdf_actions(data: bytes, *, source: str) -> list[LinkItem]:
    texts: list[str] = []
    for match in _URI_ACTION_RE.finditer(data[: 12 * 1024 * 1024]):
        token = match.group(1)
        if token.startswith(b"("):
            texts.append(_decode_pdf_literal_string(token[1:-1]))
        elif token.startswith(b"<"):
            texts.append(_decode_pdf_hex_string(token[1:-1]))
    for match in _ACTION_FILE_RE.finditer(data[: 12 * 1024 * 1024]):
        token = match.group(1)
        if token.startswith(b"("):
            texts.append(_decode_pdf_literal_string(token[1:-1]))
        elif token.startswith(b"<"):
            texts.append(_decode_pdf_hex_string(token[1:-1]))
    return [link for text in texts for link in _links_from_text(text, source=source)]


def _extract_printable_stream_texts(views: list[bytes]) -> list[str]:
    texts: list[str] = []
    for view in views:
        for match in re.finditer(rb"(?s)(\d+)\s+(\d+)\s+obj\b(.*?)\bendobj\b", view[: 12 * 1024 * 1024]):
            body = match.group(3)
            stream_pos = body.find(b"stream")
            if stream_pos < 0:
                continue
            dictionary = body[:stream_pos].lower()
            if _is_metadata_or_private_stream(dictionary):
                continue
            end_pos = body.find(b"endstream", stream_pos)
            if end_pos < 0:
                continue
            stream = body[stream_pos + len(b"stream") : end_pos].strip(b"\r\n")[: 256 * 1024]
            if not _looks_printable_text(stream):
                continue
            text = stream.decode("utf-8", "ignore") or stream.decode("latin1", "ignore")
            if text.strip():
                texts.append(text)
            if len(texts) >= 16:
                return texts
    return texts


def _is_metadata_or_private_stream(dictionary: bytes) -> bool:
    return (
        b"/type /metadata" in dictionary
        or b"/subtype /xml" in dictionary
        or b"/pieceinfo" in dictionary
        or b"/private" in dictionary
    )


def _looks_printable_text(data: bytes) -> bool:
    if not data:
        return False
    sample = data[:8192]
    printable = sum(1 for byte in sample if byte in b"\t\r\n" or 32 <= byte <= 126)
    return printable / max(1, len(sample)) >= 0.75


def _links_from_text(text: str, *, source: str) -> list[LinkItem]:
    links: list[LinkItem] = []
    for match in _URL_RE.finditer(text):
        raw = _clean_url_token(match.group(0))
        parsed = _parse_link(raw, source=source)
        if parsed:
            links.append(parsed)
    return links


def _parse_link(raw: str, *, source: str) -> LinkItem | None:
    cleaned = raw.strip()
    if not cleaned:
        return None
    url = f"https://{cleaned}" if cleaned.lower().startswith("www.") else cleaned
    try:
        parsed = urlsplit(url)
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https", "javascript", "file", "data"}:
        return None
    if scheme in {"javascript", "file", "data"}:
        return LinkItem(raw=raw, url=url, scheme=scheme, host="", domain="", source=source)
    host = (parsed.hostname or "").strip(".").lower()
    if not _is_valid_host(host):
        return None
    display_host = _idna_display(host) if host else ""
    if not _is_valid_display_host(display_host):
        return None
    domain = _base_domain(display_host)
    return LinkItem(raw=raw, url=url, scheme=scheme, host=display_host, domain=domain, source=source)


def _analyze_links(links: list[LinkItem]) -> list[LinkFinding]:
    findings: list[LinkFinding] = []
    for link in links:
        host = link.host.lower()
        domain = link.domain.lower()
        path = urlsplit(link.url).path.lower() if link.scheme in {"http", "https"} else ""

        if link.scheme in {"javascript", "file", "data"}:
            findings.append(LinkFinding("critical", "Dangerous link scheme", link.scheme + ":"))
            continue
        if not host:
            continue
        if "@" in urlsplit(link.url).netloc:
            findings.append(LinkFinding("warning", "Misleading @ in link", _safe_domain_detail(domain)))
        if _is_ip_address(host):
            findings.append(LinkFinding("warning", "Raw IP address link", _safe_domain_detail(domain)))
        if "xn--" in host or _has_non_ascii(host):
            findings.append(LinkFinding("warning", "Lookalike Unicode domain", _safe_domain_detail(domain)))
        if domain in _SHORTENER_DOMAINS:
            findings.append(LinkFinding("warning", "Shortened link", _safe_domain_detail(domain)))
        if domain in _LINK_HUB_DOMAINS:
            findings.append(LinkFinding("warning", "Link hub", _safe_domain_detail(domain)))
        if any(path.endswith(ext) for ext in _RISKY_DOWNLOAD_EXTENSIONS):
            findings.append(LinkFinding("warning", "Direct app/script download", _safe_domain_detail(domain)))
        if any(path.endswith(ext) for ext in _ARCHIVE_EXTENSIONS):
            findings.append(LinkFinding("warning", "Archive download link", _safe_domain_detail(domain)))

        compact_host = re.sub(r"[^a-z0-9]", "", host)
        for brand, official_domains in _BRAND_DOMAINS.items():
            if brand in compact_host and not _host_matches_any(host, official_domains):
                findings.append(LinkFinding("warning", "Brand-like domain", f"{brand} in {domain}"))
                break

    return findings


def _analyze_crypto_text(text: str, link_findings: list[LinkFinding]) -> list[LinkFinding]:
    if not text:
        return []
    findings: list[LinkFinding] = []

    for match in _SECRET_REQUEST_RE.finditer(text[: 2 * 1024 * 1024]):
        window = text[max(0, match.start() - 120) : min(len(text), match.end() + 120)]
        if _SECRET_SAFE_CONTEXT_RE.search(window):
            continue
        findings.append(LinkFinding("critical", "Seed phrase/private key request"))
        break

    concrete_link_risk = any(finding.title in _CONCRETE_LINK_RISK_TITLES for finding in link_findings)
    if concrete_link_risk:
        matched = [
            label
            for label, pattern in _CRYPTO_ACTION_PATTERNS.items()
            if pattern.search(text[: 2 * 1024 * 1024])
        ]
        if matched:
            findings.append(LinkFinding("warning", "Wallet action paired with risky link", ", ".join(matched[:2])))
    return findings


def _extract_visible_text(path: Path, *, timeout_seconds: int) -> str:
    pdftotext = shutil.which("pdftotext")
    if not pdftotext:
        return ""
    try:
        proc = subprocess.run(
            [pdftotext, "-raw", "-enc", "UTF-8", str(path), "-"],
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    if proc.returncode != 0:
        return ""
    return proc.stdout[: 2 * 1024 * 1024]


def _extract_qr_texts(path: Path, *, timeout_seconds: int) -> list[str]:
    pdftoppm = shutil.which("pdftoppm")
    zbarimg = shutil.which("zbarimg")
    if not pdftoppm or not zbarimg:
        return []
    texts: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
        prefix = str(Path(tmp) / "page")
        try:
            proc = subprocess.run(
                [pdftoppm, "-f", "1", "-l", "5", "-r", "110", "-png", str(path), prefix],
                capture_output=True,
                text=True,
                timeout=max(5, timeout_seconds),
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return []
        if proc.returncode != 0:
            return []
        for image_path in sorted(Path(tmp).glob("page-*.png"))[:5]:
            try:
                qr_proc = subprocess.run(
                    [zbarimg, "--quiet", "--raw", str(image_path)],
                    capture_output=True,
                    text=True,
                    timeout=4,
                    check=False,
                )
            except (OSError, subprocess.TimeoutExpired):
                continue
            if qr_proc.stdout:
                texts.extend(line.strip() for line in qr_proc.stdout.splitlines() if line.strip())
    return texts[:8]


def _decode_pdf_literal_string(data: bytes) -> str:
    output = bytearray()
    index = 0
    while index < len(data):
        byte = data[index]
        index += 1
        if byte != 0x5C:
            output.append(byte)
            continue
        if index >= len(data):
            break
        escaped = data[index]
        index += 1
        if escaped in b"nrtbf":
            output.append({ord("n"): 10, ord("r"): 13, ord("t"): 9, ord("b"): 8, ord("f"): 12}[escaped])
        elif escaped in b"()\\":
            output.append(escaped)
        elif escaped in b"\r\n":
            if escaped == 13 and index < len(data) and data[index] == 10:
                index += 1
        elif 48 <= escaped <= 55:
            octal = bytes([escaped])
            for _ in range(2):
                if index < len(data) and 48 <= data[index] <= 55:
                    octal += bytes([data[index]])
                    index += 1
                else:
                    break
            output.append(int(octal, 8) & 0xFF)
        else:
            output.append(escaped)
    return _decode_pdf_text(bytes(output))


def _decode_pdf_hex_string(data: bytes) -> str:
    cleaned = re.sub(rb"\s+", b"", data)
    if len(cleaned) % 2:
        cleaned += b"0"
    try:
        return _decode_pdf_text(bytes.fromhex(cleaned.decode("ascii", "ignore")))
    except ValueError:
        return ""


def _decode_pdf_text(data: bytes) -> str:
    if data.startswith(b"\xfe\xff"):
        return data[2:].decode("utf-16-be", "ignore")
    if data.startswith(b"\xff\xfe"):
        return data[2:].decode("utf-16-le", "ignore")
    return data.decode("utf-8", "ignore") or data.decode("latin1", "ignore")


def _clean_url_token(raw: str) -> str:
    cleaned = raw.strip().strip("<>\"'")
    while cleaned and cleaned[-1] in ".,;:!?)]}":
        cleaned = cleaned[:-1]
    return cleaned


def _dedupe_links(links: list[LinkItem]) -> list[LinkItem]:
    seen: set[str] = set()
    unique: list[LinkItem] = []
    for link in links:
        key = link.url.lower()
        if key in seen:
            continue
        seen.add(key)
        unique.append(link)
    return unique[:40]


def _dedupe_findings(findings: list[LinkFinding]) -> list[LinkFinding]:
    seen: set[tuple[str, str, str]] = set()
    unique: list[LinkFinding] = []
    for finding in findings:
        key = (finding.severity, finding.title, finding.detail)
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    return unique


def _idna_display(host: str) -> str:
    try:
        return host.encode("ascii").decode("idna").lower()
    except UnicodeError:
        return host.lower()


def _base_domain(host: str) -> str:
    if not host:
        return ""
    host = host.strip(".").lower()
    if _is_ip_address(host):
        return host
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    multi_part_suffixes = {
        ("co", "jp"),
        ("co", "uk"),
        ("com", "au"),
        ("com", "br"),
        ("com", "mx"),
        ("com", "sg"),
        ("net", "au"),
        ("org", "uk"),
    }
    if len(labels) >= 3 and tuple(labels[-2:]) in multi_part_suffixes:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _is_ip_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _is_valid_host(host: str) -> bool:
    if not host or len(host) > 253:
        return False
    if any(ord(char) <= 32 or char in "\\/%" for char in host):
        return False
    if _is_ip_address(host):
        return True
    ascii_host = host.rstrip(".")
    if not re.fullmatch(r"[a-z0-9.-]+", ascii_host):
        return False
    labels = ascii_host.split(".")
    if len(labels) < 2:
        return False
    return all(label and len(label) <= 63 and not label.startswith("-") and not label.endswith("-") for label in labels)


def _is_valid_display_host(host: str) -> bool:
    if not host or len(host) > 253:
        return False
    if any(ord(char) <= 32 or char in "\\/%" for char in host):
        return False
    return "." in host or _is_ip_address(host)


def _has_non_ascii(text: str) -> bool:
    try:
        text.encode("ascii")
        return False
    except UnicodeEncodeError:
        return True


def _host_matches_any(host: str, domains: tuple[str, ...]) -> bool:
    return any(host == domain or host.endswith("." + domain) for domain in domains)


def _safe_domain_detail(domain: str) -> str:
    return domain or "unknown domain"
