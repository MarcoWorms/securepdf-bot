from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import html
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .clamav import ClamAVClient
from .link_safety import analyze_pdf_link_safety
from .pdf_structure import (
    PDFAction,
    PDFSemanticAnalysis,
    analyze_qpdf_structure,
    decode_pdf_filter_chain,
    decode_pdf_stream_checked,
)


@dataclass(frozen=True)
class Finding:
    severity: str
    title: str
    detail: str = ""


@dataclass(frozen=True)
class ScanResult:
    summary: str
    result: dict[str, Any]
    permalink: str | None = None


async def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = await asyncio.to_thread(handle.read, 1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


class LocalPDFScanner:
    def __init__(
        self,
        *,
        max_decompressed_stream_bytes: int = 20 * 1024 * 1024,
        qpdf_timeout_seconds: int = 12,
        clamav_client: ClamAVClient | None = None,
        require_qpdf: bool = False,
        require_clamav: bool = False,
    ):
        self.max_decompressed_stream_bytes = max_decompressed_stream_bytes
        self.qpdf_timeout_seconds = qpdf_timeout_seconds
        self.clamav_client = clamav_client
        self.require_qpdf = require_qpdf
        self.require_clamav = require_clamav

    def scan(self, path: Path, *, file_name: str, sha256: str) -> ScanResult:
        data = path.read_bytes()
        findings: list[Finding] = []
        container_findings: list[Finding] = []
        passed: list[str] = []

        def add(severity: str, title: str, detail: str = "") -> None:
            if any(item.severity == severity and item.title == title for item in findings):
                return
            findings.append(Finding(severity, title, detail))

        def add_container(severity: str, title: str, detail: str = "") -> None:
            container_findings.append(Finding(severity, title, detail))

        self._check_container(data, add_container, passed)
        semantic = analyze_qpdf_structure(path, timeout_seconds=self.qpdf_timeout_seconds)
        for finding in container_findings:
            if finding.severity == "critical" or not semantic.complete:
                add(finding.severity, finding.title, finding.detail)
        if semantic.complete:
            _add_passed(passed, "Structured PDF parsing")
            self._check_lexical_consistency(data, semantic, add, passed)
            self._check_semantic_structure(semantic, add, passed)
        else:
            if semantic.available or self.require_qpdf:
                add("unverified", "Full PDF structure could not be inspected")
            self._check_fallback_structure(data, add, passed)

        self._check_clamav(path, add, passed)

        link_safety = analyze_pdf_link_safety(
            path,
            [data],
            timeout_seconds=self.qpdf_timeout_seconds,
            discovered_urls=list(semantic.link_targets),
        )
        critical = sum(1 for finding in findings if finding.severity == "critical")
        warning = sum(1 for finding in findings if finding.severity == "warning")
        unverified = sum(1 for finding in findings if finding.severity == "unverified")
        risk_score = min(100, critical * 35 + warning * 12)
        if critical:
            verdict = "Unsafe PDF"
        elif warning:
            verdict = "Review PDF"
        elif unverified:
            verdict = "Could Not Verify PDF"
        else:
            verdict = "Clean PDF"

        flagged = [
            f"{finding.title}: {finding.detail}" if finding.detail else finding.title
            for finding in findings
            if finding.severity in {"critical", "warning"}
        ][:8]
        incomplete = [
            f"{finding.title}: {finding.detail}" if finding.detail else finding.title
            for finding in findings
            if finding.severity == "unverified"
        ]
        result = {
            "engine": "SecurePDF local scanner v3",
            "sha256": sha256,
            "file_name": file_name,
            "verdict": verdict,
            "risk_score": risk_score,
            "stats": {
                "malicious": critical,
                "suspicious": warning,
                "harmless": len(passed),
                "undetected": unverified,
                "timeout": 0,
                "total": len(passed) + len(findings),
            },
            "flagged": flagged,
            "unverified": incomplete[:6],
            "passed": passed[:12],
            "link_safety": link_safety,
        }
        return ScanResult(
            summary=f"{verdict}. {critical} critical, {warning} review, {unverified} incomplete.",
            result=result,
        )

    def _check_container(self, data: bytes, add: Any, passed: list[str]) -> None:
        header_at = data[:1024].find(b"%PDF-")
        if header_at < 0:
            add("unverified", "Not a recognizable PDF")
            return
        if header_at > 0:
            prefix = data[:header_at].lstrip(b"\x00\t\r\n \xef\xbb\xbf")
            payload_risk = _payload_risk(prefix)
            if payload_risk and payload_risk[0] == "critical":
                add("critical", "Executable/PDF polyglot", payload_risk[1])
            else:
                add("unverified", "PDF starts after extra file data")
        else:
            passed.append("PDF header")

        version = data[header_at : header_at + 16]
        if not re.search(rb"%PDF-(1\.[0-7]|2\.0)", version):
            add("unverified", "Unsupported PDF version")
        else:
            passed.append("PDF version")

        tail = data[-4096:] if len(data) > 4096 else data
        if b"%%EOF" not in tail:
            add("unverified", "PDF is incomplete or truncated")
        else:
            passed.append("PDF EOF marker")

        if b"startxref" not in tail and b"/XRef" not in data:
            add("unverified", "PDF cross-reference data is missing")
        else:
            passed.append("Cross-reference data")

        last_eof = data.rfind(b"%%EOF")
        if last_eof >= 0:
            trailing = data[last_eof + 5 :].strip(b"\x00\t\r\n ")
            payload_risk = _payload_risk(trailing)
            if payload_risk:
                add(payload_risk[0], "Payload appended after PDF", payload_risk[1])

    def _check_semantic_structure(
        self,
        semantic: PDFSemanticAnalysis,
        add: Any,
        passed: list[str],
    ) -> None:
        if semantic.object_count:
            _add_passed(passed, "PDF object graph")
        else:
            add("unverified", "PDF object graph is empty")

        active_count = 0
        for action in semantic.actions:
            active_count += self._check_action(action, add)
        if not active_count:
            _add_passed(passed, "No risky active actions")

        if semantic.xfa_packets:
            _add_passed(passed, "XFA forms inspected")
        if semantic.richmedia_annotations:
            _add_passed(passed, "RichMedia inspected")
        if semantic.active_content_decode_failures:
            add(
                "unverified",
                "Active content could not be fully decoded",
                ", ".join(semantic.active_content_decode_failures[:3]),
            )

        if semantic.embedded_streams:
            for stream in semantic.embedded_streams:
                decoded, complete = decode_pdf_stream_checked(stream, self.max_decompressed_stream_bytes)
                candidates = [decoded] if decoded else []
                if not complete:
                    add("unverified", "Embedded file could not be fully decoded")
                self._check_embedded_candidates(candidates, add, file_name=stream.file_name)
        else:
            _add_passed(passed, "No embedded files")

    def _check_lexical_consistency(
        self,
        data: bytes,
        semantic: PDFSemanticAnalysis,
        add: Any,
        passed: list[str],
    ) -> None:
        lexical_actions = _lexical_action_types(data)
        semantic_actions = {action.action_type for action in semantic.actions}
        unresolved = sorted(lexical_actions - semantic_actions)
        if unresolved:
            add(
                "unverified",
                "Independent PDF syntax cross-check disagreed",
                ", ".join(unresolved[:4]),
            )
        else:
            _add_passed(passed, "Canonical PDF-name cross-check")

    def _check_action(self, action: PDFAction, add: Any) -> int:
        action_type = action.action_type.lower()
        automatic = action.trigger in {"automatic", "xfa-automatic"}
        target = action.target.strip()
        lowered_target = target.lower().replace("\x00", "")

        if action_type == "javascript":
            critical, review = _javascript_risk(action.javascript)
            if action.source == "xfa" and not critical and not review:
                review = _xfa_script_risk(action.javascript)
            if critical:
                add("critical", "Exploit-like PDF JavaScript", critical)
            elif action.source == "xfa" and review:
                title = "Auto-running XFA script with risky behavior" if automatic else "XFA script with file/network behavior"
                add("warning", title, review)
            elif action.source == "xfa":
                return 0
            elif automatic and review:
                add("warning", "Auto-running JavaScript with risky behavior", review)
            elif automatic:
                add("warning", "Auto-running JavaScript")
            elif review:
                add("warning", "JavaScript with privileged file/network behavior", review)
            return 1 if critical or review or automatic else 0

        if action_type == "launch":
            add("critical", "Launch action", _safe_target_detail(target))
            return 1
        if _dangerous_action_scheme(lowered_target):
            add("critical", "Dangerous action target", lowered_target.split(":", 1)[0] + ":")
            return 1
        if action_type in {"gotor", "gotoe"} and _dangerous_file_target_text(target):
            add("critical", "External file action", _safe_target_detail(target))
            return 1
        if action_type == "submitform" and automatic and lowered_target.startswith(("http://", "https://")):
            add("warning", "Auto-submitting form", _safe_target_detail(target))
            return 1
        if action_type in {"gotor", "gotoe"} and automatic and lowered_target.startswith(("http://", "https://")):
            add("warning", "Auto-opening remote document", _safe_target_detail(target))
            return 1
        if action_type == "importdata" and automatic:
            add("warning", "Auto-importing external form data")
            return 1
        return 0

    def _check_embedded_candidates(self, candidates: list[bytes], add: Any, *, file_name: str = "") -> None:
        seen: set[tuple[str, str]] = set()
        for candidate in candidates[:3]:
            variants = [candidate]
            variants.extend(_derived_payloads(candidate))
            for variant in variants[:24]:
                risk = _payload_risk(variant)
                if not risk or risk in seen:
                    continue
                seen.add(risk)
                add(risk[0], risk[1])
        extension_risk = _embedded_extension_risk(file_name)
        if extension_risk and not any(item[0] == "critical" for item in seen):
            add(extension_risk[0], extension_risk[1], extension_risk[2])

    def _check_fallback_structure(self, data: bytes, add: Any, passed: list[str]) -> None:
        decoded = _decode_pdf_name_escapes(data)
        lowered = _mask_pdf_stream_data(decoded).lower()
        auto_javascript = _has_autorun_javascript(lowered)
        scripts = _fallback_javascript_payloads(decoded)
        for script in scripts:
            critical, review = _javascript_risk(script)
            if critical:
                add("critical", "Exploit-like PDF JavaScript", critical)
            elif auto_javascript and review:
                add("warning", "Auto-running JavaScript with risky behavior", review)
            elif review:
                add("warning", "JavaScript with privileged file/network behavior", review)
        if auto_javascript:
            add("warning", "Auto-running JavaScript")
        if _has_launch_action(lowered):
            add("critical", "Launch action")
        if _has_dangerous_url_action(lowered):
            add("critical", "Dangerous action target")
        if _has_file_action_target(lowered):
            add("critical", "External file action")
        if _has_remote_document_action(lowered):
            add("warning", "Auto-opening remote document")

        for dictionary, stream_data in _fallback_embedded_streams(decoded):
            filters = _stream_filters(dictionary)
            expanded, _ = _decode_stream_limited(
                stream_data,
                filters,
                self.max_decompressed_stream_bytes,
                dictionary=dictionary,
            )
            candidates = [expanded] if expanded else ([] if filters else [stream_data])
            self._check_embedded_candidates(candidates, add)

        _add_passed(passed, "Fallback active-content scan")

    def _check_clamav(self, path: Path, add: Any, passed: list[str]) -> None:
        if self.clamav_client is None:
            if self.require_clamav:
                add("unverified", "Malware signature engine is unavailable")
            return
        result = self.clamav_client.scan(path)
        if result.status == "clean":
            _add_passed(passed, "Current malware signatures")
            return
        if result.status != "detected":
            add("unverified", "Malware signature engine is unavailable")
            return

        signature = result.signature[:160]
        lowered = signature.lower()
        if lowered.startswith("heuristics.encrypted.") or "limits.exceeded" in lowered:
            add("unverified", "Signature scan could not fully inspect this PDF")
        elif lowered.startswith("pua.") or lowered.startswith("heuristics."):
            add("warning", "Reputation/heuristic signature", signature)
        else:
            add("critical", "Known malware signature", signature)


def _payload_risk(payload: bytes) -> tuple[str, str] | None:
    stripped = payload.lstrip(b"\x00\r\n\t ")
    if stripped.startswith(b"MZ"):
        return "critical", "Embedded Windows executable"
    if stripped.startswith(b"\x7fELF"):
        return "critical", "Embedded Linux executable"
    if stripped.startswith((b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe")):
        return "critical", "Embedded macOS executable"
    if stripped.startswith((b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf", b"\xbe\xba\xfe\xca", b"\xbf\xba\xfe\xca")):
        architecture_count = int.from_bytes(stripped[4:8], "big") if len(stripped) >= 8 else 0
        if 1 <= architecture_count <= 32 and len(stripped) >= 8 + architecture_count * 20:
            return "critical", "Embedded macOS executable"
        return "warning", "Embedded Java/Mach-O binary"
    if stripped.startswith(b"\x4c\x00\x00\x00\x01\x14\x02\x00"):
        return "critical", "Embedded Windows shortcut"
    if stripped.startswith((b"FWS", b"CWS", b"ZWS")):
        return "critical", "Embedded Flash payload"
    lowered = stripped[:256].lower()
    if lowered.startswith((b"#!/bin/sh", b"#!/bin/bash", b"#!/usr/bin/env sh", b"#!/usr/bin/env bash")):
        return "critical", "Embedded shell script"
    if lowered.startswith((b"<?php", b"<hta:")):
        return "critical", "Embedded executable script"
    if stripped.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "warning", "Embedded Office/OLE file"
    if stripped.startswith(b"PK\x03\x04"):
        return "warning", "Embedded archive or Office file"
    if stripped.startswith(b"Rar!\x1a\x07"):
        return "warning", "Embedded RAR archive"
    if stripped.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "warning", "Embedded 7z archive"
    if stripped.startswith(b"\x1f\x8b\x08"):
        return "warning", "Embedded gzip archive"
    if stripped.startswith(b"ITSF"):
        return "warning", "Embedded Windows Help file"
    if stripped.startswith(b"MSCF"):
        return "warning", "Embedded Windows cabinet"
    if stripped.startswith(b"\x00asm"):
        return "warning", "Embedded WebAssembly module"
    if lowered.startswith(b"{\\rtf"):
        return "warning", "Embedded RTF document"
    if lowered.startswith((b"<script", b"<html")):
        return "warning", "Embedded HTML/script content"
    return None


def _javascript_risk(script: bytes) -> tuple[str, str]:
    if not script:
        return "", ""
    variants = [script.lower(), script.lower().replace(b"\x00", b"")]
    variants.extend(payload.lower().replace(b"\x00", b"") for payload in _derived_payloads(script))
    sample = b"\n".join(variants[:20])[: 12 * 1024 * 1024]

    exploit_apis = (
        b"collab.collectemailinfo",
        b"util.printf",
        b"media.newplayer",
        b"spell.customdictionaryopen",
        b"doc.printseps",
    )
    spray_markers = (
        b"shellcode",
        b"0c0c0c0c",
        b"%u9090",
        b"%u0c0c",
        b"heap spray",
    )
    obfuscators = (
        b"eval(",
        b"unescape(",
        b"fromcharcode",
        b"frombase64string",
    )
    command_markers = (
        b"powershell",
        b"cmd.exe",
        b"wscript.shell",
        b"mshta",
        b"rundll32",
        b"/bin/sh",
    )
    privileged_apis = {
        b"exportdataobject": "embedded-file export",
        b"importdataobject": "embedded-file import",
        b"opendataobject": "embedded-file access",
        b"createdataobject": "embedded-file creation",
        b"opendoc": "document opening",
        b"saveas": "file saving",
        b"net.http.request": "network request",
        b"net.soap": "network request",
        b"soap.request": "network request",
        b"soap.connect": "network request",
    }

    exploit_hits = sum(marker in sample for marker in exploit_apis)
    spray_hits = sum(marker in sample for marker in spray_markers)
    obfuscation_hits = sum(marker in sample for marker in obfuscators)
    command_hits = sum(marker in sample for marker in command_markers)
    long_encoded_payload = len(re.findall(rb"%u[0-9a-f]{4}", sample)) >= 32

    if spray_hits and (exploit_hits or obfuscation_hits or long_encoded_payload):
        return "heap-spray/exploit indicators", ""
    if exploit_hits and obfuscation_hits >= 2 and len(sample) >= 512:
        return "obfuscated exploit API use", ""
    if command_hits >= 2 and obfuscation_hits:
        return "obfuscated command-launch indicators", ""

    privileged = [label for marker, label in privileged_apis.items() if marker in sample]
    if privileged:
        return "", ", ".join(dict.fromkeys(privileged))
    if command_hits:
        return "", "command-related strings"
    if obfuscation_hits >= 3 and len(sample) >= 2048:
        return "", "heavy JavaScript obfuscation"
    return "", ""


def _xfa_script_risk(script: bytes) -> str:
    if not script:
        return ""
    sample = script.lower().replace(b"\x00", b"")[: 4 * 1024 * 1024]
    behaviors = {
        b"xfa.host.gotourl": "external URL opening",
        b"app.launchurl": "external URL opening",
        b"submitform": "form submission",
        b"maildoc": "email submission",
        b"mailform": "email submission",
        b"xfa.connectionset": "external data connection",
        b"xfa.sourceset": "external data connection",
        b"getdataobjectcontents": "embedded-file access",
        b"setdataobjectcontents": "embedded-file modification",
    }
    matched = [label for marker, label in behaviors.items() if marker in sample]
    return ", ".join(dict.fromkeys(matched))


def _embedded_extension_risk(file_name: str) -> tuple[str, str, str] | None:
    normalized = file_name.strip().lower().replace("\\", "/")
    leaf = normalized.rsplit("/", 1)[-1]
    extension = "." + leaf.rsplit(".", 1)[-1] if "." in leaf else ""
    executable_extensions = {
        ".app",
        ".apk",
        ".bat",
        ".chm",
        ".cmd",
        ".com",
        ".cpl",
        ".dll",
        ".dmg",
        ".exe",
        ".hta",
        ".jar",
        ".js",
        ".lnk",
        ".msi",
        ".pkg",
        ".ps1",
        ".reg",
        ".scr",
        ".sct",
        ".sh",
        ".vbe",
        ".vbs",
        ".wsf",
        ".xll",
    }
    macro_extensions = {".docm", ".dotm", ".pptm", ".ppam", ".xlsm", ".xlam"}
    if extension in executable_extensions:
        return "warning", "Embedded executable/script attachment", extension
    if extension in macro_extensions:
        return "warning", "Embedded macro-enabled Office attachment", extension
    return None


def _fallback_javascript_payloads(data: bytes) -> list[bytes]:
    objects = _pdf_object_map(data)
    scripts: list[bytes] = []
    action_bodies = [
        body
        for body in objects.values()
        if _has_pdf_name(_mask_pdf_stream_data(body).lower(), b"javascript")
        and _has_pdf_name(_mask_pdf_stream_data(body).lower(), b"js")
    ]
    if _has_javascript_context(_mask_pdf_stream_data(data).lower()):
        action_bodies.append(data[: 8 * 1024 * 1024])

    for body in action_bodies[:64]:
        token_match = re.search(rb"/js\s*" + _PDF_STRING_TOKEN, body, flags=re.I | re.S)
        if token_match:
            script = _decode_pdf_string_token_bytes(token_match.group(1))
            if script:
                scripts.append(script)
        ref_match = re.search(rb"/js\s+(\d+)\s+(\d+)\s+r\b", body, flags=re.I)
        if not ref_match:
            continue
        target = objects.get((ref_match.group(1), ref_match.group(2)), b"")
        stream = _raw_stream_from_object(target)
        if stream:
            dictionary, stream_data = stream
            decoded, _ = _decode_stream_limited(
                stream_data,
                _stream_filters(dictionary),
                8 * 1024 * 1024,
                dictionary=dictionary,
            )
            scripts.append(decoded or stream_data[: 8 * 1024 * 1024])

    unique: list[bytes] = []
    seen: set[bytes] = set()
    for script in scripts:
        digest = hashlib.sha256(script).digest()
        if digest in seen:
            continue
        seen.add(digest)
        unique.append(script)
    return unique[:32]


def _fallback_embedded_streams(data: bytes) -> list[tuple[bytes, bytes]]:
    objects = _pdf_object_map(data)
    embedded_refs: set[tuple[bytes, bytes]] = set()
    for body in objects.values():
        if not _has_pdf_name(body.lower(), b"ef"):
            continue
        for ref in _indirect_refs(body[:4000]):
            embedded_refs.add(ref)

    streams: list[tuple[bytes, bytes]] = []
    for ref, body in objects.items():
        stream = _raw_stream_from_object(body)
        if not stream:
            continue
        dictionary, stream_data = stream
        if _has_pdf_name(dictionary.lower(), b"embeddedfile") or ref in embedded_refs:
            streams.append((dictionary, stream_data))
    return streams[:64]


def _raw_stream_from_object(body: bytes) -> tuple[bytes, bytes] | None:
    match = re.search(rb"\bstream\r?\n", body)
    if not match:
        return None
    end = body.find(b"endstream", match.end())
    if end < 0:
        return None
    return body[: match.start()], body[match.end() : end].rstrip(b"\r\n")


def _mask_pdf_stream_data(data: bytes) -> bytes:
    output = bytearray(data)
    for match in re.finditer(rb"\bstream(?:\r\n|\r|\n)", data, re.I):
        end = data.find(b"endstream", match.end())
        if end < 0:
            continue
        output[match.end() : end] = b" " * (end - match.end())
    return bytes(output)


def _dangerous_file_target_text(target: str) -> bool:
    return _looks_like_dangerous_file_target(target.encode("utf-8", "ignore"))


def _dangerous_action_scheme(target: str) -> bool:
    scheme = target.split(":", 1)[0].lower() if ":" in target else ""
    return scheme in {
        "data",
        "file",
        "javascript",
        "ms-msdt",
        "powershell",
        "search-ms",
        "shell",
        "smb",
        "vbscript",
    }


def _safe_target_detail(target: str) -> str:
    lowered = target.strip().lower().replace("\x00", "")
    if lowered.startswith(("http://", "https://")):
        try:
            return (urlsplit(lowered).hostname or "external URL")[:120]
        except ValueError:
            return "external URL"
    if lowered.startswith(("file:", "\\\\", "//")) or re.match(r"^[a-z]:[\\/]", lowered):
        return "local or network file"
    suffix = Path(lowered.split("?", 1)[0]).suffix
    return f"{suffix} target" if suffix else "external target"


def render_result_message(result: ScanResult) -> str:
    data = result.result
    stats = data["stats"]
    critical = int(stats["malicious"])
    warning = int(stats["suspicious"])
    unverified = int(stats.get("undetected") or 0)
    link_safety = data.get("link_safety") or {}
    link_critical = int(link_safety.get("critical") or 0)
    link_warning = int(link_safety.get("warnings") or 0)
    if critical:
        emoji = "🔴"
        verdict = "Unsafe PDF"
    elif link_critical:
        emoji = "🔴"
        verdict = "Unsafe Link Request"
    elif warning:
        emoji = "🟡"
        verdict = "Review PDF"
    elif link_warning:
        emoji = "🟡"
        verdict = "Review Links"
    elif unverified:
        emoji = "🟠"
        verdict = "Could Not Verify PDF"
    else:
        emoji = "🟢"
        verdict = "Clean PDF"

    lines = [
        f"{emoji} <b>{verdict}</b>",
        f"<code>{html.escape(str(data['file_name']))}</code>",
        "",
        "Engine: SecurePDF local scan v3",
        f"SHA-256: <code>{_short_sha256(str(data.get('sha256') or ''))}</code>",
        "",
        _malware_summary_line(critical, warning, unverified),
        _link_summary_line(link_safety),
    ]
    if data.get("flagged"):
        lines.append("")
        lines.append("<b>PDF risk</b>")
        for item in data["flagged"]:
            lines.append(f"- {html.escape(item)}")
    if data.get("unverified"):
        lines.append("")
        lines.append("<b>Scan coverage</b>")
        for item in data["unverified"]:
            lines.append(f"- {html.escape(item)}")
    if link_safety.get("flagged"):
        lines.append("")
        lines.append("<b>Link risk</b>")
        for item in link_safety["flagged"]:
            lines.append(f"- {html.escape(str(item))}")
    if link_safety.get("domains"):
        lines.append("")
        lines.append("<b>Domains to verify</b>")
        for domain in link_safety["domains"][:8]:
            lines.append(f"- {html.escape(str(domain))}")
    else:
        lines.append("")
        lines.append("No external links found.")
    next_step = _next_step_line(critical, warning, unverified, link_critical, link_warning)
    if next_step:
        lines.append("")
        lines.append(next_step)
    lines.append("")
    lines.append("🔒 File deleted from SecurePDF after this scan.")
    return "\n".join(lines)


def _short_sha256(value: str) -> str:
    cleaned = re.sub(r"[^0-9a-fA-F]", "", value)
    if len(cleaned) < 12:
        return "unavailable"
    return f"{cleaned[:12].lower()}..."


def _next_step_line(
    critical: int,
    warning: int,
    unverified: int,
    link_critical: int,
    link_warning: int,
) -> str:
    if critical:
        return "Next: do not open this PDF. Ask the sender for a clean copy."
    if link_critical:
        return "Next: do not click links, connect a wallet, or enter seed/private keys."
    if warning:
        return "Next: verify the sender before opening this PDF."
    if link_warning:
        return "Next: verify the sender and every domain before clicking or connecting a wallet."
    if unverified:
        return "Next: ask the sender for a complete, unencrypted PDF and scan it again."
    return ""


def _malware_summary_line(critical: int, warning: int, unverified: int) -> str:
    if critical:
        return f"PDF malware: ❌ {critical} critical signal(s)"
    if warning:
        return f"PDF risk: ⚠️ {warning} active-content signal(s)"
    if unverified:
        return "PDF scan: 🟠 incomplete"
    return "PDF malware: ✅ No compromise signals"


def _link_summary_line(link_safety: dict[str, Any]) -> str:
    status = link_safety.get("status") or "clean"
    count = int(link_safety.get("external_link_count") or 0)
    qr_count = int(link_safety.get("qr_link_count") or 0)
    if status == "unsafe":
        return "Links: ❌ unsafe request detected"
    if status == "review":
        return f"Links: ⚠️ review {count} link(s)"
    if count:
        suffix = f", {qr_count} QR" if qr_count else ""
        return f"Links: 🔗 {count} found{suffix}"
    return "Links: ✅ none found"


def _decode_pdf_name_escapes(data: bytes) -> bytes:
    def replace(match: re.Match[bytes]) -> bytes:
        return bytes([int(match.group(1), 16)])

    return re.sub(rb"#([0-9a-fA-F]{2})", replace, data)


def _lexical_action_types(data: bytes) -> set[str]:
    relevant = {"GoToE", "GoToR", "ImportData", "JavaScript", "Launch", "SubmitForm"}
    tokens = _pdf_syntax_tokens(data)
    actions: set[str] = set()
    for index in range(len(tokens) - 1):
        current_kind, current_value = tokens[index]
        next_kind, next_value = tokens[index + 1]
        if current_kind == "name" and current_value == "S" and next_kind == "name" and next_value in relevant:
            actions.add(next_value)
    return actions


def _pdf_syntax_tokens(data: bytes) -> list[tuple[str, str]]:
    source = data[: 32 * 1024 * 1024]
    tokens: list[tuple[str, str]] = []
    whitespace = b"\x00\t\n\x0c\r "
    delimiters = b"()<>[]{}/%"
    index = 0

    while index < len(source) and len(tokens) < 250_000:
        byte = source[index]
        if byte in whitespace:
            index += 1
            continue
        if byte == ord("%"):
            end = source.find(b"\n", index + 1)
            index = len(source) if end < 0 else end + 1
            continue
        if byte == ord("("):
            depth = 1
            index += 1
            while index < len(source) and depth:
                if source[index] == ord("\\"):
                    index += 2
                    continue
                if source[index] == ord("("):
                    depth += 1
                elif source[index] == ord(")"):
                    depth -= 1
                index += 1
            tokens.append(("string", ""))
            continue
        if byte == ord("<"):
            if index + 1 < len(source) and source[index + 1] == ord("<"):
                tokens.append(("delimiter", "<<"))
                index += 2
            else:
                end = source.find(b">", index + 1)
                index = len(source) if end < 0 else end + 1
                tokens.append(("string", ""))
            continue
        if byte == ord(">"):
            if index + 1 < len(source) and source[index + 1] == ord(">"):
                tokens.append(("delimiter", ">>"))
                index += 2
            else:
                tokens.append(("delimiter", ">"))
                index += 1
            continue
        if byte == ord("/"):
            end = index + 1
            while end < len(source) and source[end] not in whitespace and source[end] not in delimiters:
                end += 1
            name = _decode_pdf_name_escapes(source[index + 1 : end]).decode("latin1", "ignore")
            tokens.append(("name", name))
            index = end
            continue
        if byte in b"[]{}":
            tokens.append(("delimiter", chr(byte)))
            index += 1
            continue

        end = index + 1
        while end < len(source) and source[end] not in whitespace and source[end] not in delimiters:
            end += 1
        word = source[index:end]
        tokens.append(("word", word.decode("latin1", "ignore")))
        index = end
        if word == b"stream":
            if index < len(source) and source[index] == ord("\r"):
                index += 1
                if index < len(source) and source[index] == ord("\n"):
                    index += 1
            elif index < len(source) and source[index] == ord("\n"):
                index += 1
            stream_end = source.find(b"endstream", index)
            index = len(source) if stream_end < 0 else stream_end + len(b"endstream")
            tokens.append(("word", "endstream"))
    return tokens


def _has_pdf_name(data: bytes, name: bytes) -> bool:
    return re.search(rb"/" + re.escape(name) + rb"(?=[\x00\s<>\[\]\(\)/%{}])", data) is not None


def _stream_filters(dictionary: bytes) -> list[bytes]:
    decoded = _decode_pdf_name_escapes(dictionary).lower()
    known = {
        b"flatedecode",
        b"lzwdecode",
        b"asciihexdecode",
        b"ascii85decode",
        b"runlengthdecode",
        b"ccittfaxdecode",
        b"jbig2decode",
        b"dctdecode",
        b"jpxdecode",
        b"crypt",
    }
    names: list[bytes] = []
    for match in re.finditer(rb"/([a-z0-9#]+)", decoded):
        name = _decode_pdf_name_escapes(match.group(1))
        if name in known:
            names.append(name)
    return names


def _decode_stream_limited(
    data: bytes,
    filters: list[bytes],
    limit: int,
    *,
    dictionary: bytes = b"",
) -> tuple[bytes, bool]:
    names = [pdf_filter.decode("ascii", "ignore") for pdf_filter in filters]
    parameters: list[dict[str, Any] | None] = []
    decoded_dictionary = _decode_pdf_name_escapes(dictionary)
    for name in names:
        values: dict[str, Any] = {}
        if name == "lzwdecode":
            early_change = re.search(rb"/EarlyChange\s+([01])\b", decoded_dictionary, re.I)
            if early_change:
                values["/EarlyChange"] = int(early_change.group(1))
        if name in {"flatedecode", "lzwdecode"}:
            for key in ("Predictor", "Colors", "BitsPerComponent", "Columns"):
                match = re.search(rb"/" + key.encode("ascii") + rb"\s+(\d+)\b", decoded_dictionary, re.I)
                if match:
                    values["/" + key] = int(match.group(1))
        parameters.append(values or None)
    aliases = {
        "flatedecode": "FlateDecode",
        "lzwdecode": "LZWDecode",
        "asciihexdecode": "ASCIIHexDecode",
        "ascii85decode": "ASCII85Decode",
        "runlengthdecode": "RunLengthDecode",
    }
    normalized = [aliases.get(name, name) for name in names]
    return decode_pdf_filter_chain(data, normalized, limit, parameters)


def _derived_payloads(data: bytes) -> list[bytes]:
    payloads: list[bytes] = []
    payloads.extend(_hex_string_payloads(data))
    payloads.extend(_base64_payloads(data))
    payloads.extend(_percent_encoded_payloads(data))
    without_nuls = data.replace(b"\x00", b"")
    if without_nuls != data:
        payloads.append(without_nuls)
    return payloads[:48]


def _hex_string_payloads(data: bytes) -> list[bytes]:
    payloads: list[bytes] = []
    for match in re.finditer(rb"<([0-9a-fA-F\s]{8,})>", data[: 8 * 1024 * 1024]):
        cleaned = re.sub(rb"\s+", b"", match.group(1))
        if len(cleaned) % 2:
            cleaned += b"0"
        try:
            payloads.append(bytes.fromhex(cleaned[: 1024 * 1024].decode("ascii", "ignore")))
        except ValueError:
            continue
        if len(payloads) >= 16:
            break
    return payloads


def _base64_payloads(data: bytes) -> list[bytes]:
    payloads: list[bytes] = []
    pattern = rb"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{40,}={0,2})(?![A-Za-z0-9+/=])"
    for match in re.finditer(pattern, data[: 4 * 1024 * 1024]):
        token = match.group(1)[: 1024 * 1024]
        if len(token) % 4:
            token += b"=" * (4 - len(token) % 4)
        try:
            decoded = base64.b64decode(token, validate=True)
        except (binascii.Error, ValueError):
            continue
        if len(decoded) >= 16:
            payloads.append(decoded)
        if len(payloads) >= 12:
            break
    return payloads


def _percent_encoded_payloads(data: bytes) -> list[bytes]:
    sample = data[: 4 * 1024 * 1024]
    if b"%" not in sample:
        return []
    payloads: list[bytes] = []
    for match in re.finditer(rb"(?:%(?:[0-9a-fA-F]{2}|u[0-9a-fA-F]{4})){4,}", sample):
        token = match.group(0)
        decoded = bytearray()
        index = 0
        while index < len(token):
            if token[index : index + 2].lower() == b"%u" and index + 6 <= len(token):
                try:
                    value = int(token[index + 2 : index + 6], 16)
                except ValueError:
                    break
                decoded.extend(value.to_bytes(2, "little"))
                index += 6
            elif token[index : index + 1] == b"%" and index + 3 <= len(token):
                try:
                    decoded.append(int(token[index + 1 : index + 3], 16))
                except ValueError:
                    break
                index += 3
            else:
                break
        if decoded:
            payloads.append(bytes(decoded))
        if len(payloads) >= 12:
            break
    return payloads


def _has_javascript_context(data: bytes) -> bool:
    return _has_pdf_name(data, b"javascript") or _has_pdf_name(data, b"js")


def _has_autorun_javascript(data: bytes) -> bool:
    if (
        re.search(rb"/openaction\b.{0,800}/s\s*/javascript\b", data, flags=re.S) is not None
        or re.search(rb"/openaction\b.{0,800}/js\b", data, flags=re.S) is not None
        or re.search(rb"/aa\b.{0,800}/s\s*/javascript\b", data, flags=re.S) is not None
        or re.search(rb"/aa\b.{0,800}/js\b", data, flags=re.S) is not None
    ):
        return True

    objects = _pdf_object_map(data)
    for body in objects.values():
        if not (_has_pdf_name(body, b"openaction") or _has_pdf_name(body, b"aa")):
            continue
        for window in _autorun_action_windows(body):
            if _has_javascript_context(window):
                return True
            for ref in _indirect_refs(window):
                if _object_tree_matches(objects, ref, _has_javascript_context):
                    return True
    return False


def _has_launch_action(data: bytes) -> bool:
    return re.search(rb"/s\s*/launch\b", data) is not None


def _has_remote_document_action(data: bytes) -> bool:
    objects = _pdf_object_map(data)
    for window in _autorun_action_windows(data):
        if _has_remote_action_target(window):
            return True
        for ref in _indirect_refs(window):
            if _object_tree_matches(objects, ref, _has_remote_action_target):
                return True
    return False


def _has_dangerous_url_action(data: bytes) -> bool:
    if re.search(
        rb"/s\s*/uri\b.{0,400}/uri\s*(?:\((?:\s)*(?:javascript|file|data):|<\s*(?:6a617661736372697074|66696c65|64617461)3a)",
        data,
        flags=re.S,
    ) is not None:
        return True
    for target in _uri_action_targets(data):
        if _dangerous_action_scheme(target.decode("utf-8", "ignore").lstrip().lower()):
            return True
    for target in _action_file_targets(data):
        if _dangerous_action_scheme(target.decode("utf-8", "ignore").lstrip().lower()):
            return True
    return False


def _has_file_action_target(data: bytes) -> bool:
    if re.search(rb"/s\s*/launch\b.*?/f(?=[\x00\s<>\[\]\(\)/%{}])", data, flags=re.S) is not None:
        return True
    return any(_looks_like_dangerous_file_target(target) for target in _action_file_targets(data))


def _has_remote_action_target(data: bytes) -> bool:
    if re.search(rb"/s\s*/(?:gotor|gotoe|submitform|importdata)\b", data) is None:
        return False
    return any(_looks_like_external_url(target) for target in _action_file_targets(data))


def _pdf_object_map(data: bytes) -> dict[tuple[bytes, bytes], bytes]:
    return {
        (match.group(1), match.group(2)): match.group(3)
        for match in re.finditer(rb"(?s)(\d+)\s+(\d+)\s+obj\b(.*?)\bendobj\b", data[: 24 * 1024 * 1024])
    }


def _autorun_action_windows(data: bytes) -> list[bytes]:
    windows: list[bytes] = []
    for name in (b"openaction", b"aa"):
        for match in re.finditer(rb"/" + name + rb"(?=[\x00\s<>\[\]\(\)/%{}])", data):
            windows.append(data[match.start() : match.start() + 3000])
    return windows[:48]


def _indirect_refs(data: bytes) -> list[tuple[bytes, bytes]]:
    return [(match.group(1), match.group(2)) for match in re.finditer(rb"\b(\d+)\s+(\d+)\s+r\b", data)]


def _object_tree_matches(
    objects: dict[tuple[bytes, bytes], bytes],
    ref: tuple[bytes, bytes],
    predicate: Any,
    *,
    depth: int = 0,
    seen: set[tuple[bytes, bytes]] | None = None,
) -> bool:
    if depth > 4:
        return False
    seen = seen or set()
    if ref in seen:
        return False
    seen.add(ref)
    body = objects.get(ref)
    if not body:
        return False
    if predicate(body):
        return True
    return any(
        _object_tree_matches(objects, child, predicate, depth=depth + 1, seen=seen)
        for child in _indirect_refs(body)
    )


_PDF_STRING_TOKEN = rb"(\((?:\\.|[^\\)]){0,4096}\)|<\s*[0-9a-fA-F\s]{2,4096}\s*>)"


def _uri_action_targets(data: bytes) -> list[bytes]:
    targets: list[bytes] = []
    for match in re.finditer(rb"/uri\s*" + _PDF_STRING_TOKEN, data[: 16 * 1024 * 1024], flags=re.S):
        decoded = _decode_pdf_string_token_bytes(match.group(1))
        if decoded:
            targets.append(decoded)
    return targets[:64]


def _action_file_targets(data: bytes) -> list[bytes]:
    targets: list[bytes] = []
    pattern = rb"/s\s*/(?:launch|gotor|gotoe|submitform|importdata)\b.{0,2400}/f\s*" + _PDF_STRING_TOKEN
    for match in re.finditer(pattern, data[: 16 * 1024 * 1024], flags=re.S):
        decoded = _decode_pdf_string_token_bytes(match.group(1))
        if decoded:
            targets.append(decoded)
    return targets[:64]


def _decode_pdf_string_token_bytes(token: bytes) -> bytes:
    token = token.strip()
    if token.startswith(b"(") and token.endswith(b")"):
        return _decode_pdf_literal_bytes(token[1:-1])
    if token.startswith(b"<") and token.endswith(b">"):
        cleaned = re.sub(rb"\s+", b"", token[1:-1])
        if len(cleaned) % 2:
            cleaned += b"0"
        try:
            return bytes.fromhex(cleaned.decode("ascii", "ignore"))
        except ValueError:
            return b""
    return b""


def _decode_pdf_literal_bytes(data: bytes) -> bytes:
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
    return bytes(output)


def _looks_like_external_url(target: bytes) -> bool:
    lowered = target.strip().lower().replace(b"\x00", b"")
    return lowered.startswith((b"http://", b"https://", b"file://", b"\\\\"))


def _looks_like_dangerous_file_target(target: bytes) -> bool:
    lowered = target.strip().lower().replace(b"\x00", b"")
    if lowered.startswith((b"file:", b"\\\\", b"//")):
        return True
    if re.match(rb"^[a-z]:[\\/]", lowered):
        return True
    if lowered.startswith((b"/bin/", b"/usr/bin/", b"/tmp/", b"/var/tmp/", b"/etc/")):
        return True
    dangerous_exts = (
        b".app",
        b".apk",
        b".bat",
        b".chm",
        b".cmd",
        b".com",
        b".cpl",
        b".dll",
        b".dmg",
        b".exe",
        b".hta",
        b".iso",
        b".jar",
        b".js",
        b".lnk",
        b".msi",
        b".pkg",
        b".ps1",
        b".reg",
        b".scr",
        b".sct",
        b".sh",
        b".vbe",
        b".vbs",
        b".wsf",
        b".xll",
    )
    path = re.split(rb"[?#]", lowered, maxsplit=1)[0]
    return any(path.endswith(ext) for ext in dangerous_exts)


def _add_passed(passed: list[str], label: str) -> None:
    if label not in passed:
        passed.append(label)
