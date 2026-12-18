from __future__ import annotations

import base64
import json
import subprocess
import tempfile
import unittest
import zlib
from pathlib import Path
from unittest import mock

from securepdf_bot.pdf_structure import (
    analyze_qpdf_structure,
    decode_pdf_filter_chain,
    decode_pdf_stream,
    decode_pdf_stream_checked,
)


def _qpdf_payload(objects: dict) -> bytes:
    return json.dumps(
        {
            "version": 2,
            "qpdf": [
                {"jsonversion": 2, "pdfversion": "1.7", "maxobjectid": 20},
                {
                    **objects,
                    "trailer": {"value": {"/Root": "1 0 R", "/Size": 21}},
                },
            ],
        }
    ).encode("utf-8")


def _fixed_9bit_lzw(payload: bytes) -> bytes:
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


class PDFStructureTest(unittest.TestCase):
    def analyze(self, objects: dict, *, returncode: int = 0):
        completed = subprocess.CompletedProcess(
            args=["qpdf"],
            returncode=returncode,
            stdout=_qpdf_payload(objects),
            stderr=b"WARNING: repaired xref" if returncode == 3 else b"",
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.pdf"
            path.write_bytes(b"%PDF-1.7\n%%EOF\n")
            with (
                mock.patch("securepdf_bot.pdf_structure.shutil.which", return_value="/usr/bin/qpdf"),
                mock.patch("securepdf_bot.pdf_structure.subprocess.run", return_value=completed),
            ):
                return analyze_qpdf_structure(path)

    def test_follows_indirect_autorun_javascript_and_scopes_its_stream(self) -> None:
        script = b'app.launchURL("https://example.com/claim")'
        compressed = zlib.compress(script)
        analysis = self.analyze(
            {
                "obj:1 0 R": {"value": {"/Type": "/Catalog", "/Pages": "2 0 R", "/OpenAction": "4 0 R"}},
                "obj:2 0 R": {"value": {"/Type": "/Pages", "/Kids": [], "/Count": 0}},
                "obj:4 0 R": {"value": {"/Type": "/Action", "/S": "/JavaScript", "/JS": "5 0 R"}},
                "obj:5 0 R": {
                    "stream": {
                        "dict": {"/Filter": "/FlateDecode"},
                        "data": base64.b64encode(compressed).decode("ascii"),
                    }
                },
                "obj:6 0 R": {
                    "stream": {
                        "dict": {},
                        "data": base64.b64encode(b"powershell cmd.exe shellcode").decode("ascii"),
                    }
                },
            }
        )
        self.assertTrue(analysis.complete)
        self.assertEqual(len(analysis.actions), 1)
        self.assertEqual(analysis.actions[0].trigger, "automatic")
        self.assertEqual(analysis.actions[0].javascript, script)
        self.assertEqual(analysis.link_targets, ("https://example.com/claim",))

    def test_finds_filespec_embedded_stream_without_type_marker(self) -> None:
        payload = b"MZ\x90\x00payload"
        analysis = self.analyze(
            {
                "obj:1 0 R": {"value": {"/Type": "/Catalog", "/Pages": "2 0 R"}},
                "obj:2 0 R": {"value": {"/Type": "/Pages", "/Kids": [], "/Count": 0}},
                "obj:7 0 R": {"value": {"/Type": "/Filespec", "/F": "u:payload.bin", "/EF": {"/F": "8 0 R"}}},
                "obj:8 0 R": {
                    "stream": {
                        "dict": {},
                        "data": base64.b64encode(payload).decode("ascii"),
                    }
                },
            }
        )
        self.assertEqual(len(analysis.embedded_streams), 1)
        self.assertEqual(decode_pdf_stream(analysis.embedded_streams[0], 1024), payload)

    def test_decodes_abbreviated_flate_filter(self) -> None:
        payload = b"MZ\x90\x00payload"
        analysis = self.analyze(
            {
                "obj:1 0 R": {"value": {"/Type": "/Catalog", "/Pages": "2 0 R"}},
                "obj:2 0 R": {"value": {"/Type": "/Pages", "/Kids": [], "/Count": 0}},
                "obj:8 0 R": {
                    "stream": {
                        "dict": {"/Type": "/EmbeddedFile", "/Filter": "/Fl"},
                        "data": base64.b64encode(zlib.compress(payload)).decode("ascii"),
                    }
                },
            }
        )
        self.assertEqual(decode_pdf_stream(analysis.embedded_streams[0], 1024), payload)

    def test_decodes_lzw_and_multi_filter_chain(self) -> None:
        payload = b"MZ\x90\x00payload"
        encoded = _fixed_9bit_lzw(payload)
        decoded, complete = decode_pdf_filter_chain(encoded, ["LZWDecode"], 1024)
        self.assertTrue(complete)
        self.assertEqual(decoded, payload)

        chained, complete = decode_pdf_filter_chain(
            encoded.hex().encode("ascii") + b">",
            ["ASCIIHexDecode", "LZWDecode"],
            1024,
        )
        self.assertTrue(complete)
        self.assertEqual(chained, payload)

    def test_decodes_tiff_and_png_predictors(self) -> None:
        tiff_encoded = bytes([65, 1, 1, 68, 1, 1])
        decoded, complete = decode_pdf_filter_chain(
            zlib.compress(tiff_encoded),
            ["FlateDecode"],
            1024,
            [{"/Predictor": 2, "/Colors": 1, "/BitsPerComponent": 8, "/Columns": 3}],
        )
        self.assertTrue(complete)
        self.assertEqual(decoded, b"ABCDEF")

        png_up_encoded = bytes([2, 65, 66, 67, 2, 3, 3, 3])
        decoded, complete = decode_pdf_filter_chain(
            zlib.compress(png_up_encoded),
            ["FlateDecode"],
            1024,
            [{"/Predictor": 12, "/Colors": 1, "/BitsPerComponent": 8, "/Columns": 3}],
        )
        self.assertTrue(complete)
        self.assertEqual(decoded, b"ABCDEF")

    def test_xfa_scripts_and_submissions_are_scoped_as_actions(self) -> None:
        packet = (
            b'<template xmlns="http://www.xfa.org/schema/xfa-template/3.3/">'
            b'<subform><event activity="docReady">'
            b'<script contentType="application/x-javascript">'
            b'xfa.host.gotoURL("https://wallet.example/connect")'
            b'</script><submit target="https://forms.example/submit"/>'
            b'</event></subform></template>'
        )
        analysis = self.analyze(
            {
                "obj:1 0 R": {"value": {"/Type": "/Catalog", "/Pages": "2 0 R", "/AcroForm": "3 0 R"}},
                "obj:2 0 R": {"value": {"/Type": "/Pages", "/Kids": [], "/Count": 0}},
                "obj:3 0 R": {"value": {"/XFA": ["u:template", "4 0 R"]}},
                "obj:4 0 R": {
                    "stream": {
                        "dict": {"/Filter": "/FlateDecode"},
                        "data": base64.b64encode(zlib.compress(packet)).decode("ascii"),
                    }
                },
            }
        )
        self.assertEqual(analysis.xfa_packets, 1)
        self.assertEqual({action.action_type for action in analysis.actions}, {"JavaScript", "SubmitForm"})
        self.assertTrue(all(action.source == "xfa" for action in analysis.actions))
        self.assertTrue(all(action.trigger == "xfa-automatic" for action in analysis.actions))
        self.assertIn("https://wallet.example/connect", analysis.link_targets)
        self.assertIn("https://forms.example/submit", analysis.link_targets)
        self.assertEqual(analysis.active_content_decode_failures, ())

    def test_undecodable_xfa_packet_is_reported_as_incomplete(self) -> None:
        analysis = self.analyze(
            {
                "obj:1 0 R": {"value": {"/Type": "/Catalog", "/Pages": "2 0 R", "/AcroForm": "3 0 R"}},
                "obj:2 0 R": {"value": {"/Type": "/Pages", "/Kids": [], "/Count": 0}},
                "obj:3 0 R": {"value": {"/XFA": "4 0 R"}},
                "obj:4 0 R": {
                    "stream": {
                        "dict": {"/Filter": "/UnsupportedFilter"},
                        "data": base64.b64encode(b"opaque").decode("ascii"),
                    }
                },
            }
        )
        self.assertEqual(analysis.xfa_packets, 1)
        self.assertIn("XFA packet stream", analysis.active_content_decode_failures)

    def test_richmedia_activation_script_is_inspected(self) -> None:
        analysis = self.analyze(
            {
                "obj:1 0 R": {"value": {"/Type": "/Catalog", "/Pages": "2 0 R"}},
                "obj:2 0 R": {"value": {"/Type": "/Pages", "/Kids": [], "/Count": 0}},
                "obj:4 0 R": {
                    "value": {
                        "/Type": "/Annot",
                        "/Subtype": "/RichMedia",
                        "/RichMediaSettings": "5 0 R",
                    }
                },
                "obj:5 0 R": {"value": {"/Activation": "6 0 R"}},
                "obj:6 0 R": {
                    "value": {
                        "/Type": "/RichMediaActivation",
                        "/Condition": "/PV",
                        "/Script": "u:app.alert('ready')",
                    }
                },
            }
        )
        self.assertEqual(analysis.richmedia_annotations, 1)
        richmedia = [action for action in analysis.actions if action.source == "richmedia"]
        self.assertEqual(len(richmedia), 1)
        self.assertEqual(richmedia[0].trigger, "automatic")

    def test_embedded_filespec_name_is_preserved_for_type_checks(self) -> None:
        analysis = self.analyze(
            {
                "obj:1 0 R": {"value": {"/Type": "/Catalog", "/Pages": "2 0 R"}},
                "obj:2 0 R": {"value": {"/Type": "/Pages", "/Kids": [], "/Count": 0}},
                "obj:7 0 R": {"value": {"/Type": "/Filespec", "/F": "u:payload.js", "/EF": {"/F": "8 0 R"}}},
                "obj:8 0 R": {
                    "stream": {
                        "dict": {"/Type": "/EmbeddedFile"},
                        "data": base64.b64encode(b"alert('example')").decode("ascii"),
                    }
                },
            }
        )
        self.assertEqual(analysis.embedded_streams[0].file_name, "payload.js")
        decoded, complete = decode_pdf_stream_checked(analysis.embedded_streams[0], 1024)
        self.assertTrue(complete)
        self.assertEqual(decoded, b"alert('example')")

    def test_qpdf_repair_warning_is_still_complete(self) -> None:
        analysis = self.analyze(
            {
                "obj:1 0 R": {"value": {"/Type": "/Catalog", "/Pages": "2 0 R"}},
                "obj:2 0 R": {"value": {"/Type": "/Pages", "/Kids": [], "/Count": 0}},
            },
            returncode=3,
        )
        self.assertTrue(analysis.complete)

    def test_qpdf_error_is_incomplete_even_with_partial_json(self) -> None:
        analysis = self.analyze(
            {
                "obj:1 0 R": {"value": {"/Type": "/Catalog", "/Pages": "2 0 R"}},
            },
            returncode=2,
        )
        self.assertFalse(analysis.complete)


if __name__ == "__main__":
    unittest.main()
