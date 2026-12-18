from __future__ import annotations

import tempfile
import unittest
import base64
import shutil
import subprocess
import zlib
from pathlib import Path
from unittest import mock

from securepdf_bot.clamav import ClamAVResult
from securepdf_bot.local_scan import LocalPDFScanner, _lexical_action_types, render_result_message
from securepdf_bot.pdf_structure import PDFAction, PDFSemanticAnalysis, PDFStream


def make_pdf(
    extra_objects: list[bytes] | None = None,
    trailer_extra: bytes = b"",
    catalog_extra: bytes = b"",
) -> bytes:
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R " + catalog_extra + b" >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
    ]
    objects.extend(extra_objects or [])

    chunks = [b"%PDF-1.4\n"]
    offsets = [0]
    for index, body in enumerate(objects, start=1):
        offsets.append(sum(len(chunk) for chunk in chunks))
        chunks.append(f"{index} 0 obj\n".encode("ascii") + body + b"\nendobj\n")
    xref_offset = sum(len(chunk) for chunk in chunks)
    chunks.append(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    chunks.append(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        chunks.append(f"{offset:010d} 00000 n \n".encode("ascii"))
    chunks.append(
        b"trailer\n"
        + b"<< /Root 1 0 R /Size "
        + str(len(objects) + 1).encode("ascii")
        + trailer_extra
        + b" >>\n"
    )
    chunks.append(f"startxref\n{xref_offset}\n%%EOF\n".encode("ascii"))
    return b"".join(chunks)


def fixed_9bit_lzw(payload: bytes) -> bytes:
    accumulator = 0
    bit_count = 0
    output = bytearray()
    for code in [256, *payload, 257]:
        accumulator = (accumulator << 9) | code
        bit_count += 9
        while bit_count >= 8:
            bit_count -= 8
            output.append((accumulator >> bit_count) & 0xFF)
            accumulator &= (1 << bit_count) - 1 if bit_count else 0
    if bit_count:
        output.append((accumulator << (8 - bit_count)) & 0xFF)
    return bytes(output)


class _StaticClamAV:
    def __init__(self, result: ClamAVResult):
        self.result = result

    def scan(self, path: Path) -> ClamAVResult:
        _ = path
        return self.result


class LocalPDFScannerTest(unittest.TestCase):
    def scan(self, content: bytes) -> dict:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.pdf"
            path.write_bytes(content)
            result = LocalPDFScanner().scan(path, file_name="sample.pdf", sha256="0" * 64)
            return result.result

    def scan_with(self, content: bytes, scanner: LocalPDFScanner) -> dict:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.pdf"
            path.write_bytes(content)
            return scanner.scan(path, file_name="sample.pdf", sha256="0" * 64).result

    def test_clean_minimal_pdf(self) -> None:
        result = self.scan(make_pdf())
        self.assertEqual(result["verdict"], "Clean PDF")
        self.assertEqual(result["stats"]["malicious"], 0)
        self.assertEqual(result["stats"]["suspicious"], 0)

    def test_javascript_open_action_requests_review(self) -> None:
        result = self.scan(
            make_pdf(
                [],
                catalog_extra=b"/OpenAction << /S /JavaScript /JS (app.alert('x')) >>",
            )
        )
        self.assertEqual(result["verdict"], "Review PDF")
        self.assertEqual(result["stats"]["malicious"], 0)
        self.assertGreaterEqual(result["stats"]["suspicious"], 1)

    def test_indirect_javascript_open_action_requests_review(self) -> None:
        result = self.scan(
            make_pdf(
                [b"<< /S /JavaScript /JS (app.alert('x')) >>"],
                catalog_extra=b"/OpenAction 4 0 R",
            )
        )
        self.assertEqual(result["verdict"], "Review PDF")

    def test_indirect_additional_action_javascript_requests_review(self) -> None:
        result = self.scan(
            make_pdf(
                [b"<< /S /JavaScript /JS (app.alert('x')) >>"],
                catalog_extra=b"/AA << /O 4 0 R >>",
            )
        )
        self.assertEqual(result["verdict"], "Review PDF")

    def test_external_uri_is_clean(self) -> None:
        result = self.scan(make_pdf([b"<< /Type /Action /S /URI /URI (https://example.com) >>"]))
        self.assertEqual(result["verdict"], "Clean PDF")
        self.assertEqual(result["stats"]["malicious"], 0)
        self.assertEqual(result["stats"]["suspicious"], 0)
        self.assertEqual(result["link_safety"]["status"], "links_found")
        self.assertEqual(result["link_safety"]["warnings"], 0)

    def test_normal_link_render_stays_green(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.pdf"
            path.write_bytes(make_pdf([b"<< /Type /Action /S /URI /URI (https://example.com) >>"]))
            scan_result = LocalPDFScanner().scan(path, file_name="sample.pdf", sha256="0" * 64)
        message = render_result_message(scan_result)
        self.assertTrue(message.startswith("🟢 <b>Clean PDF</b>"))
        self.assertIn("Engine: SecurePDF local scan v3", message)
        self.assertIn("SHA-256: <code>000000000000...</code>", message)
        self.assertIn("Links: 🔗 1 found", message)
        self.assertIn("🔒 File deleted from SecurePDF after this scan.", message)
        self.assertNotIn("Next:", message)

    def test_encryption_marker_alone_is_clean(self) -> None:
        result = self.scan(make_pdf(trailer_extra=b" /Encrypt 4 0 R"))
        self.assertEqual(result["verdict"], "Clean PDF")

    def test_compressed_executable_payload_is_unsafe(self) -> None:
        payload = zlib.compress(b"MZ\x90\x00stub")
        stream = (
            b"<< /Type /EmbeddedFile /Length "
            + str(len(payload)).encode("ascii")
            + b" /Filter /FlateDecode >>\nstream\n"
            + payload
            + b"\nendstream"
        )
        result = self.scan(make_pdf([stream]))
        self.assertEqual(result["verdict"], "Unsafe PDF")

    def test_lzw_encoded_executable_payload_is_unsafe(self) -> None:
        payload = fixed_9bit_lzw(b"MZ\x90\x00payload")
        stream = (
            b"<< /Type /EmbeddedFile /Length "
            + str(len(payload)).encode("ascii")
            + b" /Filter /LZWDecode >>\nstream\n"
            + payload
            + b"\nendstream"
        )
        result = self.scan(make_pdf([stream]))
        self.assertEqual(result["verdict"], "Unsafe PDF")

    def test_java_class_magic_is_review_not_mislabeled_macos(self) -> None:
        payload = b"\xca\xfe\xba\xbe\x00\x00\x00\x34example"
        stream = (
            b"<< /Type /EmbeddedFile /Length "
            + str(len(payload)).encode("ascii")
            + b" >>\nstream\n"
            + payload
            + b"\nendstream"
        )
        result = self.scan(make_pdf([stream]))
        self.assertEqual(result["verdict"], "Review PDF")
        self.assertTrue(any("Java/Mach-O" in item for item in result["flagged"]))

    def test_base64_encoded_payload_is_unsafe(self) -> None:
        encoded = base64.b64encode(b"MZ" + (b"\x90" * 64))
        stream = b"<< /Type /EmbeddedFile /Length " + str(len(encoded)).encode("ascii") + b" >>\nstream\n" + encoded + b"\nendstream"
        result = self.scan(make_pdf([stream]))
        self.assertEqual(result["verdict"], "Unsafe PDF")

    def test_image_stream_that_decodes_to_executable_header_is_clean(self) -> None:
        payload = zlib.compress(b"MZ" + (b"\x00" * 128))
        stream = (
            b"<< /Subtype /Image /Width 16 /Height 8 /BitsPerComponent 8 /ColorSpace /DeviceGray /Length "
            + str(len(payload)).encode("ascii")
            + b" /Filter /FlateDecode >>\nstream\n"
            + payload
            + b"\nendstream"
        )
        result = self.scan(make_pdf([stream]))
        self.assertEqual(result["verdict"], "Clean PDF")

    def test_name_escaped_autorun_javascript_requests_review(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.pdf"
            path.write_bytes(
                make_pdf(
                    [],
                    catalog_extra=b"/OpenAction << /S /J#61vaScript /JS (app.alert('x')) >>",
                )
            )
            scan_result = LocalPDFScanner().scan(path, file_name="sample.pdf", sha256="0" * 64)
        self.assertEqual(scan_result.result["verdict"], "Review PDF")
        message = render_result_message(scan_result)
        self.assertIn("Next: verify the sender before opening this PDF.", message)
        self.assertIn("🔒 File deleted from SecurePDF after this scan.", message)

    def test_lexical_crosscheck_decodes_names_and_ignores_stream_bytes(self) -> None:
        content = (
            b"1 0 obj << /Length 24 >> stream\n/S /Launch /F (x.exe)\nendstream endobj\n"
            b"2 0 obj << /S /J#61vaScript /JS (app.alert('x')) >> endobj"
        )
        self.assertEqual(_lexical_action_types(content), {"JavaScript"})

    def test_hex_encoded_javascript_api_without_js_context_is_clean(self) -> None:
        encoded = "app.launchURL".encode("utf-16-be").hex().encode("ascii")
        result = self.scan(make_pdf([b"<< /Producer <" + encoded + b"> >>"]))
        self.assertEqual(result["verdict"], "Clean PDF")

    def test_asciihex_encoded_executable_payload_is_unsafe(self) -> None:
        payload = b"MZ stub".hex().encode("ascii") + b">"
        stream = (
            b"<< /Type /EmbeddedFile /Length "
            + str(len(payload)).encode("ascii")
            + b" /Filter /ASCIIHexDecode >>\nstream\n"
            + payload
            + b"\nendstream"
        )
        result = self.scan(make_pdf([stream]))
        self.assertEqual(result["verdict"], "Unsafe PDF")

    def test_archive_attachment_requests_review(self) -> None:
        result = self.scan(make_pdf([b"<< /Type /EmbeddedFile /Length 4 >>\nstream\nPK\x03\x04\nendstream"]))
        self.assertEqual(result["verdict"], "Review PDF")
        self.assertEqual(result["stats"]["malicious"], 0)

    def test_plain_embedded_text_file_is_clean(self) -> None:
        content = b"plain text attachment"
        stream = (
            b"<< /Type /EmbeddedFile /Length "
            + str(len(content)).encode("ascii")
            + b" >>\nstream\n"
            + content
            + b"\nendstream"
        )
        result = self.scan(make_pdf([stream]))
        self.assertEqual(result["verdict"], "Clean PDF")

    def test_plain_javascript_form_logic_is_clean(self) -> None:
        result = self.scan(make_pdf([b"<< /Type /Action /S /JavaScript /JS (event.value = event.value) >>"]))
        self.assertEqual(result["verdict"], "Clean PDF")

    def test_harmless_xfa_calculation_script_stays_clean(self) -> None:
        semantic = PDFSemanticAnalysis(
            available=True,
            complete=True,
            actions=(PDFAction("JavaScript", "xfa-automatic", javascript=b"event.value = 2 + 2", source="xfa"),),
            object_count=4,
            xfa_packets=1,
        )
        with mock.patch("securepdf_bot.local_scan.analyze_qpdf_structure", return_value=semantic):
            result = self.scan(make_pdf())
        self.assertEqual(result["verdict"], "Clean PDF")

    def test_xfa_auto_network_script_requests_review(self) -> None:
        semantic = PDFSemanticAnalysis(
            available=True,
            complete=True,
            actions=(
                PDFAction(
                    "JavaScript",
                    "xfa-automatic",
                    javascript=b'xfa.host.gotoURL("https://example.com")',
                    source="xfa",
                ),
            ),
            object_count=4,
            xfa_packets=1,
        )
        with mock.patch("securepdf_bot.local_scan.analyze_qpdf_structure", return_value=semantic):
            result = self.scan(make_pdf())
        self.assertEqual(result["verdict"], "Review PDF")
        self.assertTrue(any("XFA" in item for item in result["flagged"]))

    def test_embedded_script_filename_requests_review_without_claiming_malware(self) -> None:
        semantic = PDFSemanticAnalysis(
            available=True,
            complete=True,
            embedded_streams=(PDFStream("8 0 R", {}, b"alert('example')", "payload.js"),),
            object_count=4,
        )
        with mock.patch("securepdf_bot.local_scan.analyze_qpdf_structure", return_value=semantic):
            result = self.scan(make_pdf())
        self.assertEqual(result["verdict"], "Review PDF")
        self.assertEqual(result["stats"]["malicious"], 0)
        self.assertTrue(any("executable/script attachment" in item for item in result["flagged"]))

    def test_unsupported_encoded_attachment_magic_is_unverified_not_unsafe(self) -> None:
        semantic = PDFSemanticAnalysis(
            available=True,
            complete=True,
            embedded_streams=(
                PDFStream("8 0 R", {"/Filter": "/UnsupportedFilter"}, b"MZrandom-encoded-bytes"),
            ),
            object_count=4,
        )
        with mock.patch("securepdf_bot.local_scan.analyze_qpdf_structure", return_value=semantic):
            result = self.scan(make_pdf())
        self.assertEqual(result["verdict"], "Could Not Verify PDF")
        self.assertEqual(result["stats"]["malicious"], 0)

    def test_undecodable_active_content_is_orange(self) -> None:
        semantic = PDFSemanticAnalysis(
            available=True,
            complete=True,
            object_count=4,
            xfa_packets=1,
            active_content_decode_failures=("XFA packet stream",),
        )
        with mock.patch("securepdf_bot.local_scan.analyze_qpdf_structure", return_value=semantic):
            result = self.scan(make_pdf())
        self.assertEqual(result["verdict"], "Could Not Verify PDF")
        self.assertEqual(result["stats"]["malicious"], 0)

    def test_unrelated_stream_does_not_inherit_javascript_context(self) -> None:
        noisy_content = b"powershell cmd.exe shellcode util.printf unescape fromCharCode"
        result = self.scan(
            make_pdf(
                [
                    b"<< /Type /Action /S /JavaScript /JS (event.value = event.value) >>",
                    b"<< /Length "
                    + str(len(noisy_content)).encode("ascii")
                    + b" >>\nstream\n"
                    + noisy_content
                    + b"\nendstream",
                ]
            )
        )
        self.assertEqual(result["verdict"], "Clean PDF")

    def test_correlated_exploit_javascript_is_unsafe(self) -> None:
        encoded_spray = b"%u9090" * 40
        script = (
            b"var shellcode=unescape\\(" + encoded_spray + b"\\);"
            b"util.printf\\(shellcode\\);"
        )
        result = self.scan(make_pdf([b"<< /Type /Action /S /JavaScript /JS (" + script + b") >>"]))
        self.assertEqual(result["verdict"], "Unsafe PDF")
        self.assertTrue(any("Exploit-like" in item for item in result["flagged"]))

    def test_compressed_autorun_launch_url_requests_review(self) -> None:
        payload = zlib.compress(b'app.launchURL("https://evil.example")')
        stream = (
            b"<< /Length "
            + str(len(payload)).encode("ascii")
            + b" /Filter /FlateDecode >>\nstream\n"
            + payload
            + b"\nendstream"
        )
        result = self.scan(
            make_pdf(
                [b"<< /Type /Action /S /JavaScript /JS 5 0 R >>", stream],
                catalog_extra=b"/OpenAction 4 0 R",
            )
        )
        self.assertEqual(result["verdict"], "Review PDF")
        self.assertEqual(result["stats"]["malicious"], 0)

    def test_launch_action_is_unsafe(self) -> None:
        result = self.scan(make_pdf([b"<< /Type /Action /S /Launch /F (calc.exe) >>"]))
        self.assertEqual(result["verdict"], "Unsafe PDF")

    def test_dangerous_uri_scheme_is_unsafe(self) -> None:
        result = self.scan(make_pdf([b"<< /Type /Action /S /URI /URI (javascript:alert(1)) >>"]))
        self.assertEqual(result["verdict"], "Unsafe PDF")

    def test_dangerous_protocol_handler_is_unsafe(self) -> None:
        result = self.scan(make_pdf([b"<< /Type /Action /S /URI /URI (ms-msdt:/id PCWDiagnostic) >>"]))
        self.assertEqual(result["verdict"], "Unsafe PDF")

    def test_submit_form_https_is_clean_link_only(self) -> None:
        result = self.scan(make_pdf([b"<< /Type /Action /S /SubmitForm /F (https://forms.example.com/submit) >>"]))
        self.assertEqual(result["verdict"], "Clean PDF")
        self.assertEqual(result["link_safety"]["status"], "links_found")
        self.assertEqual(result["link_safety"]["domains"], ["example.com"])

    def test_indirect_open_submit_form_https_requests_review(self) -> None:
        result = self.scan(
            make_pdf(
                [b"<< /Type /Action /S /SubmitForm /F (https://forms.example.com/submit) >>"],
                catalog_extra=b"/OpenAction 4 0 R",
            )
        )
        self.assertEqual(result["verdict"], "Review PDF")

    def test_submit_form_javascript_scheme_is_unsafe(self) -> None:
        result = self.scan(make_pdf([b"<< /Type /Action /S /SubmitForm /F (javascript:alert(1)) >>"]))
        self.assertEqual(result["verdict"], "Unsafe PDF")

    def test_relative_remote_document_action_is_clean(self) -> None:
        result = self.scan(make_pdf([b"<< /Type /Action /S /GoToR /F (appendix.pdf) /D [0 /Fit] >>"]))
        self.assertEqual(result["verdict"], "Clean PDF")

    def test_unc_remote_document_action_is_unsafe(self) -> None:
        result = self.scan(
            make_pdf([b"<< /Type /Action /S /GoToR /F (\\\\\\\\evil.example\\\\share\\\\invoice.pdf) /D [0 /Fit] >>"])
        )
        self.assertEqual(result["verdict"], "Unsafe PDF")

    def test_non_pdf_is_unverified_not_unsafe(self) -> None:
        result = self.scan_with(b"this is not a PDF", LocalPDFScanner(require_qpdf=True))
        self.assertEqual(result["verdict"], "Could Not Verify PDF")
        self.assertEqual(result["stats"]["malicious"], 0)
        self.assertGreaterEqual(result["stats"]["undetected"], 1)

    def test_truncated_pdf_is_unverified_not_unsafe(self) -> None:
        result = self.scan_with(
            make_pdf().split(b"xref", 1)[0],
            LocalPDFScanner(require_qpdf=True),
        )
        self.assertEqual(result["verdict"], "Could Not Verify PDF")
        self.assertEqual(result["stats"]["malicious"], 0)

    def test_known_clamav_signature_is_unsafe(self) -> None:
        scanner = LocalPDFScanner(clamav_client=_StaticClamAV(ClamAVResult("detected", "Pdf.Exploit.Test")))
        result = self.scan_with(make_pdf(), scanner)
        self.assertEqual(result["verdict"], "Unsafe PDF")
        self.assertTrue(any("Known malware signature" in item for item in result["flagged"]))

    def test_clamav_pua_signature_requests_review(self) -> None:
        scanner = LocalPDFScanner(clamav_client=_StaticClamAV(ClamAVResult("detected", "PUA.Pdf.Tool")))
        result = self.scan_with(make_pdf(), scanner)
        self.assertEqual(result["verdict"], "Review PDF")
        self.assertEqual(result["stats"]["malicious"], 0)

    def test_clamav_generic_heuristic_signature_requests_review(self) -> None:
        scanner = LocalPDFScanner(
            clamav_client=_StaticClamAV(ClamAVResult("detected", "Heuristics.PDF.ObfuscatedNameObject")),
        )
        result = self.scan_with(make_pdf(), scanner)
        self.assertEqual(result["verdict"], "Review PDF")
        self.assertEqual(result["stats"]["malicious"], 0)

    def test_clamav_encrypted_heuristic_is_unverified(self) -> None:
        scanner = LocalPDFScanner(
            clamav_client=_StaticClamAV(ClamAVResult("detected", "Heuristics.Encrypted.PDF")),
        )
        result = self.scan_with(make_pdf(), scanner)
        self.assertEqual(result["verdict"], "Could Not Verify PDF")
        self.assertEqual(result["stats"]["malicious"], 0)

    def test_required_clamav_outage_is_unverified(self) -> None:
        scanner = LocalPDFScanner(
            clamav_client=_StaticClamAV(ClamAVResult("unavailable")),
            require_clamav=True,
        )
        result = self.scan_with(make_pdf(), scanner)
        self.assertEqual(result["verdict"], "Could Not Verify PDF")

    def test_unverified_render_is_orange_and_keeps_deletion_footer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.pdf"
            path.write_bytes(b"not a PDF")
            scan_result = LocalPDFScanner(require_qpdf=True).scan(
                path,
                file_name="sample.pdf",
                sha256="0" * 64,
            )
        message = render_result_message(scan_result)
        self.assertTrue(message.startswith("🟠 <b>Could Not Verify PDF</b>"))
        self.assertIn("PDF scan: 🟠 incomplete", message)
        self.assertIn("ask the sender for a complete, unencrypted PDF", message)
        self.assertIn("🔒 File deleted from SecurePDF after this scan.", message)

    def test_common_benign_pdf_features_are_clean(self) -> None:
        payload = base64.a85encode(b"Normal page content and https://example.com link text", adobe=True)
        pdf = make_pdf(
            [
                b"<< /Type /Metadata /Subtype /XML /Length 7 >>\nstream\n<meta/>\nendstream",
                b"<< /PieceInfo << /Producer << /Private (app data) >> >> >>",
                (
                    b"<< /Length "
                    + str(len(payload)).encode("ascii")
                    + b" /Filter /ASCII85Decode >>\nstream\n"
                    + payload
                    + b"\nendstream"
                ),
            ]
        )
        pdf = pdf + b"%PDF-1.4\n%%EOF\n"
        result = self.scan(pdf)
        self.assertEqual(result["verdict"], "Clean PDF")
        self.assertEqual(result["stats"]["malicious"], 0)
        self.assertEqual(result["stats"]["suspicious"], 0)

    def test_metadata_namespace_urls_are_not_user_links(self) -> None:
        metadata = (
            b"<rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\" "
            b"xmlns:pdf=\"http://ns.adobe.com/pdf/1.3/\" "
            b"xmlns:dc=\"http://purl.org/dc/elements/1.1/\">"
            b"<rdf:Description>ch                                              desc       .iec</rdf:Description>"
            b"</rdf:RDF>"
        )
        pdf = make_pdf(
            [
                (
                    b"<< /Type /Metadata /Subtype /XML /Length "
                    + str(len(metadata)).encode("ascii")
                    + b" >>\nstream\n"
                    + metadata
                    + b"\nendstream"
                )
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.pdf"
            path.write_bytes(pdf)
            scan_result = LocalPDFScanner().scan(path, file_name="sample.pdf", sha256="0" * 64)
        self.assertEqual(scan_result.result["link_safety"]["status"], "clean")
        self.assertEqual(scan_result.result["link_safety"]["external_link_count"], 0)
        self.assertEqual(scan_result.result["link_safety"]["domains"], [])
        self.assertIn("Links: ✅ none found", render_result_message(scan_result))

    def test_short_wallet_link_requests_review_not_pdf_suspicious(self) -> None:
        content = b"Join the airdrop: https://bit.ly/claimnow Connect wallet to claim rewards"
        result = self.scan(
            make_pdf(
                [
                    b"<< /Type /Action /S /URI /URI (https://bit.ly/claimnow) >>",
                    b"<< /Length " + str(len(content)).encode("ascii") + b" >>\nstream\n" + content + b"\nendstream",
                ]
            )
        )
        self.assertEqual(result["verdict"], "Clean PDF")
        self.assertEqual(result["stats"]["malicious"], 0)
        self.assertEqual(result["stats"]["suspicious"], 0)
        self.assertEqual(result["link_safety"]["status"], "review")
        self.assertGreaterEqual(result["link_safety"]["warnings"], 1)

    def test_review_link_result_has_deletion_footer(self) -> None:
        content = b"Join the airdrop: https://bit.ly/claimnow Connect wallet to claim rewards"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.pdf"
            path.write_bytes(
                make_pdf(
                    [
                        b"<< /Type /Action /S /URI /URI (https://bit.ly/claimnow) >>",
                        b"<< /Length " + str(len(content)).encode("ascii") + b" >>\nstream\n" + content + b"\nendstream",
                    ]
                )
            )
            scan_result = LocalPDFScanner().scan(path, file_name="sample.pdf", sha256="0" * 64)
        message = render_result_message(scan_result)
        self.assertTrue(message.startswith("🟡 <b>Review Links</b>"))
        self.assertIn("Next: verify the sender and every domain", message)
        self.assertIn("🔒 File deleted from SecurePDF after this scan.", message)

    def test_seed_phrase_request_is_unsafe_link_request(self) -> None:
        content = b"Open https://example.com and enter your seed phrase to verify wallet access"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.pdf"
            path.write_bytes(
                make_pdf(
                    [
                        b"<< /Type /Action /S /URI /URI (https://example.com) >>",
                        b"<< /Length " + str(len(content)).encode("ascii") + b" >>\nstream\n" + content + b"\nendstream",
                    ]
                )
            )
            scan_result = LocalPDFScanner().scan(path, file_name="sample.pdf", sha256="0" * 64)
        self.assertEqual(scan_result.result["verdict"], "Clean PDF")
        self.assertEqual(scan_result.result["link_safety"]["status"], "unsafe")
        message = render_result_message(scan_result)
        self.assertTrue(message.startswith("🔴 <b>Unsafe Link Request</b>"))
        self.assertIn("Next: do not click links, connect a wallet, or enter seed/private keys.", message)

    def test_seed_phrase_safety_advice_is_not_unsafe(self) -> None:
        content = b"Never share your seed phrase. Official guide: https://metamask.io"
        result = self.scan(
            make_pdf(
                [
                    b"<< /Type /Action /S /URI /URI (https://metamask.io) >>",
                    b"<< /Length " + str(len(content)).encode("ascii") + b" >>\nstream\n" + content + b"\nendstream",
                ]
            )
        )
        self.assertEqual(result["verdict"], "Clean PDF")
        self.assertEqual(result["link_safety"]["status"], "links_found")
        self.assertEqual(result["link_safety"]["critical"], 0)
        self.assertEqual(result["link_safety"]["warnings"], 0)

    def test_crypto_copy_on_official_domain_stays_green(self) -> None:
        content = b"Connect your wallet to claim rewards at https://metamask.io"
        result = self.scan(
            make_pdf(
                [
                    b"<< /Type /Action /S /URI /URI (https://metamask.io) >>",
                    b"<< /Length " + str(len(content)).encode("ascii") + b" >>\nstream\n" + content + b"\nendstream",
                ]
            )
        )
        self.assertEqual(result["verdict"], "Clean PDF")
        self.assertEqual(result["link_safety"]["status"], "links_found")
        self.assertEqual(result["link_safety"]["warnings"], 0)

    def test_brand_lookalike_domain_requests_review(self) -> None:
        content = b"Review terms at https://metamask-secure.example.com"
        result = self.scan(
            make_pdf(
                [
                    b"<< /Type /Action /S /URI /URI (https://metamask-secure.example.com) >>",
                    b"<< /Length " + str(len(content)).encode("ascii") + b" >>\nstream\n" + content + b"\nendstream",
                ]
            )
        )
        self.assertEqual(result["verdict"], "Clean PDF")
        self.assertEqual(result["link_safety"]["status"], "review")
        self.assertTrue(any("Brand-like domain" in item for item in result["link_safety"]["flagged"]))

    @unittest.skipUnless(shutil.which("qpdf"), "qpdf is not installed")
    def test_qpdf_normalized_object_stream_is_scanned(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "source.pdf"
            packed = Path(tmp) / "packed.pdf"
            source.write_bytes(
                make_pdf(
                    [],
                    catalog_extra=b"/OpenAction << /S /JavaScript /JS (app.alert('x')) >>",
                )
            )
            subprocess.run(
                ["qpdf", "--object-streams=generate", str(source), str(packed)],
                check=True,
                capture_output=True,
            )
            result = LocalPDFScanner().scan(packed, file_name="packed.pdf", sha256="0" * 64).result
            self.assertEqual(result["verdict"], "Review PDF")


if __name__ == "__main__":
    unittest.main()
