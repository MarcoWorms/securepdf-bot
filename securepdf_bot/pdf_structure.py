from __future__ import annotations

import base64
import binascii
import json
import re
import shutil
import subprocess
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable
from xml.parsers import expat


_REF_RE = re.compile(r"^\d+\s+\d+\s+R$")


@dataclass(frozen=True)
class PDFAction:
    action_type: str
    trigger: str
    javascript: bytes = b""
    target: str = ""
    source: str = "pdf"


@dataclass(frozen=True)
class PDFStream:
    ref: str
    dictionary: dict[str, Any]
    data: bytes
    file_name: str = ""


@dataclass(frozen=True)
class PDFSemanticAnalysis:
    available: bool
    complete: bool
    actions: tuple[PDFAction, ...] = ()
    embedded_streams: tuple[PDFStream, ...] = ()
    link_targets: tuple[str, ...] = ()
    encrypted: bool = False
    object_count: int = 0
    xfa_packets: int = 0
    richmedia_annotations: int = 0
    active_content_decode_failures: tuple[str, ...] = ()
    error: str = ""


def decode_pdf_stream(stream: PDFStream, limit: int) -> bytes:
    return _decode_stream_checked(stream.data, stream.dictionary, limit)[0]


def decode_pdf_stream_checked(stream: PDFStream, limit: int) -> tuple[bytes, bool]:
    return _decode_stream_checked(stream.data, stream.dictionary, limit)


@dataclass(frozen=True)
class _QObject:
    ref: str
    value: Any = None
    stream_dictionary: dict[str, Any] | None = None
    stream_data: bytes = b""


def analyze_qpdf_structure(path: Path, *, timeout_seconds: int = 12) -> PDFSemanticAnalysis:
    qpdf = shutil.which("qpdf")
    if not qpdf:
        return PDFSemanticAnalysis(available=False, complete=False, error="qpdf is unavailable")
    try:
        proc = subprocess.run(
            [
                qpdf,
                "--json",
                "--json-key=qpdf",
                "--json-stream-data=inline",
                str(path),
            ],
            capture_output=True,
            timeout=timeout_seconds,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return PDFSemanticAnalysis(available=True, complete=False, error=type(exc).__name__)

    try:
        payload = json.loads(proc.stdout)
        qpdf_sections = payload["qpdf"]
        raw_objects = qpdf_sections[1]
    except (KeyError, IndexError, TypeError, json.JSONDecodeError):
        detail = _short_error(proc.stderr)
        return PDFSemanticAnalysis(available=True, complete=False, error=detail or "qpdf JSON parse failed")
    if proc.returncode not in {0, 3}:
        detail = _short_error(proc.stderr)
        return PDFSemanticAnalysis(available=True, complete=False, error=detail or "qpdf rejected the PDF")

    objects = _load_objects(raw_objects)
    _resolve_stream_parameters(objects)
    trailer_wrapper = raw_objects.get("trailer") or {}
    trailer = trailer_wrapper.get("value") if isinstance(trailer_wrapper, dict) else {}
    trailer = trailer if isinstance(trailer, dict) else {}
    root_ref = trailer.get("/Root") if _is_ref(trailer.get("/Root")) else ""
    encrypted = "/Encrypt" in trailer

    analyzer = _SemanticAnalyzer(objects, root_ref)
    actions = analyzer.actions()
    xfa_actions, xfa_targets, xfa_packets = analyzer.xfa_actions()
    richmedia_actions, richmedia_annotations = analyzer.richmedia_actions()
    actions = _dedupe_actions([*actions, *xfa_actions, *richmedia_actions])
    embedded_streams = analyzer.embedded_streams()
    discovered_targets: list[str] = []
    for action in actions:
        if action.target.lower().startswith(("http://", "https://", "javascript:", "file:", "data:")):
            discovered_targets.append(action.target)
        if action.javascript:
            text = action.javascript.decode("utf-8", "ignore").replace("\x00", "")
            discovered_targets.extend(
                match.group(0).rstrip(".,;:!?)]}")
                for match in re.finditer(r"(?i)https?://[^\s<>()\"'\[\]{}]+", text[: 2 * 1024 * 1024])
            )
    discovered_targets.extend(xfa_targets)
    link_targets = tuple(dict.fromkeys(discovered_targets))
    return PDFSemanticAnalysis(
        available=True,
        complete=True,
        actions=tuple(actions),
        embedded_streams=tuple(embedded_streams),
        link_targets=link_targets,
        encrypted=encrypted,
        object_count=len(objects),
        xfa_packets=xfa_packets,
        richmedia_annotations=richmedia_annotations,
        active_content_decode_failures=tuple(dict.fromkeys(analyzer.decode_failures)),
    )


class _SemanticAnalyzer:
    def __init__(self, objects: dict[str, _QObject], root_ref: str):
        self.objects = objects
        self.root_ref = root_ref
        self.decode_failures: list[str] = []

    def actions(self) -> list[PDFAction]:
        collected: dict[str, PDFAction] = {}

        root = self._dictionary(self.root_ref)
        if root:
            self._collect_action(root.get("/OpenAction"), "automatic", collected, "catalog-open")
            self._collect_additional_actions(root.get("/AA"), "automatic", collected, "catalog-aa")
            self._collect_name_tree_actions(root.get("/Names"), collected)

        for obj in self.objects.values():
            dictionary = self._object_dictionary(obj)
            if not dictionary:
                continue
            if dictionary.get("/Type") == "/Page":
                self._collect_additional_actions(dictionary.get("/AA"), "automatic", collected, f"page:{obj.ref}")

        for obj in self.objects.values():
            self._find_actions(obj.value, "user", collected, f"object:{obj.ref}", depth=0)
            if obj.stream_dictionary:
                self._find_actions(obj.stream_dictionary, "user", collected, f"stream:{obj.ref}", depth=0)

        deduped: dict[tuple[str, bytes, str], PDFAction] = {}
        for action in collected.values():
            key = (action.action_type, action.javascript, action.target)
            current = deduped.get(key)
            if current is None or (current.trigger != "automatic" and action.trigger == "automatic"):
                deduped[key] = action
        return list(deduped.values())[:128]

    def embedded_streams(self) -> list[PDFStream]:
        refs: dict[str, str] = {
            obj.ref: ""
            for obj in self.objects.values()
            if obj.stream_dictionary and obj.stream_dictionary.get("/Type") == "/EmbeddedFile"
        }
        for obj in self.objects.values():
            self._collect_embedded_refs(obj.value, refs, depth=0)

        streams: list[PDFStream] = []
        for ref in sorted(refs, key=_ref_sort_key):
            obj = self.objects.get(ref)
            if not obj or obj.stream_dictionary is None:
                continue
            streams.append(PDFStream(ref, obj.stream_dictionary, obj.stream_data, refs[ref]))
        return streams[:64]

    def xfa_actions(self) -> tuple[list[PDFAction], list[str], int]:
        root = self._dictionary(self.root_ref)
        acroform = self._dictionary(root.get("/AcroForm")) if root else None
        xfa = acroform.get("/XFA") if acroform else None
        if xfa is None:
            return [], [], 0

        candidates: list[Any]
        if isinstance(xfa, list):
            candidates = [xfa[index] for index in range(1, len(xfa), 2)]
        else:
            candidates = [xfa]

        actions: list[PDFAction] = []
        targets: list[str] = []
        packet_count = 0
        decoded_total = 0
        for candidate in candidates[:32]:
            packet = b""
            complete = True
            if _is_ref(candidate):
                obj = self.objects.get(candidate)
                if not obj:
                    self.decode_failures.append("XFA packet reference")
                    continue
                if obj.stream_dictionary is not None:
                    packet, complete = _decode_stream_checked(
                        obj.stream_data,
                        obj.stream_dictionary,
                        8 * 1024 * 1024,
                    )
                else:
                    packet = _pdf_string_bytes(obj.value)
            else:
                packet = _pdf_string_bytes(candidate)

            packet_count += 1
            decoded_total += len(packet)
            if not complete or decoded_total > 16 * 1024 * 1024:
                self.decode_failures.append("XFA packet stream")
                if decoded_total > 16 * 1024 * 1024:
                    break
            if not packet:
                self.decode_failures.append("XFA packet stream")
                continue
            packet_actions, packet_targets, parsed = _parse_xfa_packet(packet)
            actions.extend(packet_actions)
            targets.extend(packet_targets)
            if not parsed:
                self.decode_failures.append("XFA XML packet")
        return _dedupe_actions(actions), list(dict.fromkeys(targets)), packet_count

    def richmedia_actions(self) -> tuple[list[PDFAction], int]:
        actions: list[PDFAction] = []
        annotation_count = 0
        for obj in self.objects.values():
            dictionary = self._object_dictionary(obj)
            if not dictionary or dictionary.get("/Subtype") != "/RichMedia":
                continue
            annotation_count += 1
            settings = self._dictionary(dictionary.get("/RichMediaSettings"))
            activation = self._dictionary(settings.get("/Activation")) if settings else None
            if not activation:
                continue
            condition = _pdf_name(activation.get("/Condition")) or "XA"
            trigger = "automatic" if condition in {"PO", "PV"} else "user"
            script = self._javascript(activation.get("/Script"))
            if script:
                actions.append(
                    PDFAction(
                        action_type="JavaScript",
                        trigger=trigger,
                        javascript=script,
                        source="richmedia",
                    )
                )
        return _dedupe_actions(actions), annotation_count

    def _collect_action(
        self,
        value: Any,
        trigger: str,
        collected: dict[str, PDFAction],
        source: str,
        *,
        depth: int = 0,
        seen: set[str] | None = None,
    ) -> None:
        if depth > 10 or value is None:
            return
        seen = set() if seen is None else seen
        ref = value if _is_ref(value) else ""
        if ref:
            if ref in seen:
                return
            seen.add(ref)
            obj = self.objects.get(ref)
            if not obj:
                return
            value = obj.value if obj.value is not None else obj.stream_dictionary
            source = ref
        if isinstance(value, list):
            for index, item in enumerate(value[:128]):
                self._collect_action(item, trigger, collected, f"{source}:{index}", depth=depth + 1, seen=seen)
            return
        if not isinstance(value, dict):
            return

        action_type = _pdf_name(value.get("/S"))
        if action_type:
            key = ref or f"{source}:{_action_fingerprint(value)}"
            action = PDFAction(
                action_type=action_type,
                trigger=trigger,
                javascript=self._javascript(value.get("/JS")),
                target=self._target(value),
            )
            current = collected.get(key)
            if current is None or (current.trigger != "automatic" and trigger == "automatic"):
                collected[key] = action
            self._collect_action(value.get("/Next"), trigger, collected, f"{source}:next", depth=depth + 1, seen=seen)
            return

        for key in ("/A", "/OpenAction"):
            if key in value:
                self._collect_action(value[key], trigger, collected, f"{source}:{key}", depth=depth + 1, seen=seen)
        if "/AA" in value:
            self._collect_additional_actions(value["/AA"], trigger, collected, f"{source}:aa", depth=depth + 1)

    def _collect_additional_actions(
        self,
        value: Any,
        trigger: str,
        collected: dict[str, PDFAction],
        source: str,
        *,
        depth: int = 0,
    ) -> None:
        dictionary = self._dictionary(value)
        if not dictionary:
            return
        for event, action in list(dictionary.items())[:64]:
            self._collect_action(action, trigger, collected, f"{source}:{event}", depth=depth + 1)

    def _collect_name_tree_actions(self, names_value: Any, collected: dict[str, PDFAction]) -> None:
        names = self._dictionary(names_value)
        if not names or "/JavaScript" not in names:
            return
        queue = [names["/JavaScript"]]
        seen: set[str] = set()
        while queue and len(seen) < 256:
            value = queue.pop(0)
            ref = value if _is_ref(value) else ""
            if ref:
                if ref in seen:
                    continue
                seen.add(ref)
            node = self._dictionary(value)
            if not node:
                continue
            entries = node.get("/Names")
            if isinstance(entries, list):
                for index in range(1, len(entries), 2):
                    self._collect_action(entries[index], "automatic", collected, f"name-tree:{ref}:{index}")
            kids = node.get("/Kids")
            if isinstance(kids, list):
                queue.extend(kids[:128])

    def _find_actions(
        self,
        value: Any,
        trigger: str,
        collected: dict[str, PDFAction],
        source: str,
        *,
        depth: int,
    ) -> None:
        if depth > 12:
            return
        if isinstance(value, dict):
            if _pdf_name(value.get("/S")):
                self._collect_action(value, trigger, collected, source)
                return
            for key, child in list(value.items())[:256]:
                self._find_actions(child, trigger, collected, f"{source}:{key}", depth=depth + 1)
        elif isinstance(value, list):
            for index, child in enumerate(value[:256]):
                self._find_actions(child, trigger, collected, f"{source}:{index}", depth=depth + 1)

    def _collect_embedded_refs(self, value: Any, refs: dict[str, str], *, depth: int) -> None:
        if depth > 12:
            return
        if isinstance(value, dict):
            ef = self._dictionary(value.get("/EF"))
            if ef:
                file_name = ""
                for name_key in ("/UF", "/F", "/DOS", "/Unix", "/Mac"):
                    file_name = _pdf_string_text(value.get(name_key))
                    if file_name:
                        break
                for candidate in ef.values():
                    if _is_ref(candidate):
                        if candidate not in refs or (file_name and not refs[candidate]):
                            refs[candidate] = file_name
            for child in list(value.values())[:256]:
                self._collect_embedded_refs(child, refs, depth=depth + 1)
        elif isinstance(value, list):
            for child in value[:256]:
                self._collect_embedded_refs(child, refs, depth=depth + 1)

    def _javascript(self, value: Any) -> bytes:
        if _is_ref(value):
            obj = self.objects.get(value)
            if not obj:
                return b""
            if obj.stream_dictionary is not None:
                decoded, complete = _decode_stream_checked(
                    obj.stream_data,
                    obj.stream_dictionary,
                    8 * 1024 * 1024,
                )
                if not complete:
                    self.decode_failures.append("JavaScript stream")
                return decoded
            value = obj.value
        return _pdf_string_bytes(value)

    def _target(self, action: dict[str, Any]) -> str:
        for key in ("/URI", "/F"):
            if key not in action:
                continue
            value = action[key]
            if _is_ref(value):
                value = self._dictionary(value) or value
            if isinstance(value, dict):
                for file_key in ("/UF", "/F", "/DOS", "/Unix", "/Mac"):
                    text = _pdf_string_text(value.get(file_key))
                    if text:
                        return text
            text = _pdf_string_text(value)
            if text:
                return text
        return ""

    def _dictionary(self, value: Any) -> dict[str, Any] | None:
        if _is_ref(value):
            obj = self.objects.get(value)
            return self._object_dictionary(obj) if obj else None
        return value if isinstance(value, dict) else None

    @staticmethod
    def _object_dictionary(obj: _QObject | None) -> dict[str, Any] | None:
        if not obj:
            return None
        if isinstance(obj.value, dict):
            return obj.value
        return obj.stream_dictionary


def _load_objects(raw_objects: dict[str, Any]) -> dict[str, _QObject]:
    objects: dict[str, _QObject] = {}
    for key, wrapper in raw_objects.items():
        if not key.startswith("obj:") or not isinstance(wrapper, dict):
            continue
        ref = key[4:]
        if "value" in wrapper:
            objects[ref] = _QObject(ref=ref, value=wrapper["value"])
            continue
        stream = wrapper.get("stream")
        if not isinstance(stream, dict):
            continue
        dictionary = stream.get("dict") if isinstance(stream.get("dict"), dict) else {}
        data = b""
        encoded = stream.get("data")
        if isinstance(encoded, str):
            try:
                data = base64.b64decode(encoded, validate=True)
            except (binascii.Error, ValueError):
                data = b""
        objects[ref] = _QObject(ref=ref, stream_dictionary=dictionary, stream_data=data)
    return objects


def _resolve_stream_parameters(objects: dict[str, _QObject]) -> None:
    def resolve(value: Any) -> Any:
        if _is_ref(value):
            target = objects.get(value)
            return target.value if target and target.value is not None else value
        if isinstance(value, list):
            return [resolve(item) for item in value]
        return value

    for obj in objects.values():
        if obj.stream_dictionary is None:
            continue
        for key in ("/Filter", "/DecodeParms", "/DP"):
            if key in obj.stream_dictionary:
                obj.stream_dictionary[key] = resolve(obj.stream_dictionary[key])


def _decode_stream_checked(data: bytes, dictionary: dict[str, Any], limit: int) -> tuple[bytes, bool]:
    filters = _filter_names(dictionary.get("/Filter"))
    parameters = _filter_parameters(dictionary.get("/DecodeParms", dictionary.get("/DP")), len(filters))
    return decode_pdf_filter_chain(data, filters, limit, parameters)


def decode_pdf_filter_chain(
    data: bytes,
    filters: list[str],
    limit: int,
    parameters: list[dict[str, Any] | None] | None = None,
) -> tuple[bytes, bool]:
    aliases = {
        "AHx": "ASCIIHexDecode",
        "A85": "ASCII85Decode",
        "Fl": "FlateDecode",
        "LZW": "LZWDecode",
        "RL": "RunLengthDecode",
    }
    normalized = [aliases.get(item.removeprefix("/"), item.removeprefix("/")) for item in filters]
    params = parameters or [None] * len(normalized)
    if len(params) < len(normalized):
        params = [*params, *([None] * (len(normalized) - len(params)))]

    decoded = data
    if not normalized:
        return decoded[:limit], len(decoded) <= limit
    complete = True

    for index, pdf_filter in enumerate(normalized):
        current_params = params[index] if isinstance(params[index], dict) else None
        if pdf_filter == "FlateDecode":
            decoded, stage_complete = _inflate_limited(decoded, limit)
            decoded, predictor_complete = _apply_predictor(decoded, current_params, limit)
            stage_complete = stage_complete and predictor_complete
        elif pdf_filter == "LZWDecode":
            early_change = _integer_parameter(current_params, "/EarlyChange", 1)
            if early_change not in {0, 1}:
                return b"", False
            decoded, stage_complete = _lzw_decode_limited(decoded, limit, early_change)
            decoded, predictor_complete = _apply_predictor(decoded, current_params, limit)
            stage_complete = stage_complete and predictor_complete
        elif pdf_filter == "ASCIIHexDecode":
            decoded, stage_complete = _asciihex_decode_limited(decoded, limit)
        elif pdf_filter == "ASCII85Decode":
            decoded, stage_complete = _ascii85_decode_limited(decoded, limit)
        elif pdf_filter == "RunLengthDecode":
            decoded, stage_complete = _runlength_limited(decoded, limit)
        else:
            return b"", False
        complete = complete and stage_complete
        if not decoded and not stage_complete:
            return b"", False
    return decoded[:limit], complete


def _inflate_limited(data: bytes, limit: int) -> tuple[bytes, bool]:
    for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
        try:
            inflater = zlib.decompressobj(wbits)
            output = inflater.decompress(data, limit + 1)
            remaining = max(1, limit + 1 - len(output))
            output += inflater.flush(remaining)
            complete = inflater.eof and not inflater.unconsumed_tail and len(output) <= limit
            return output[:limit], complete
        except zlib.error:
            continue
    return b"", False


def _asciihex_decode_limited(data: bytes, limit: int) -> tuple[bytes, bool]:
    cleaned = re.sub(rb"\s+", b"", data.split(b">", 1)[0])
    if not re.fullmatch(rb"[0-9a-fA-F]*", cleaned):
        return b"", False
    if len(cleaned) % 2:
        cleaned += b"0"
    try:
        decoded = bytes.fromhex(cleaned.decode("ascii"))
    except ValueError:
        return b"", False
    return decoded[:limit], len(decoded) <= limit


def _ascii85_decode_limited(data: bytes, limit: int) -> tuple[bytes, bool]:
    cleaned = re.sub(rb"\s+", b"", data)
    adobe = cleaned.startswith(b"<~")
    if not adobe and cleaned.endswith(b"~>"):
        cleaned = cleaned[:-2]
    try:
        decoded = base64.a85decode(cleaned, adobe=adobe)
    except (ValueError, binascii.Error):
        return b"", False
    return decoded[:limit], len(decoded) <= limit


def _lzw_decode_limited(data: bytes, limit: int, early_change: int) -> tuple[bytes, bool]:
    bit_buffer = 0
    bit_count = 0
    index = 0

    def read_code(width: int) -> int | None:
        nonlocal bit_buffer, bit_count, index
        while bit_count < width:
            if index >= len(data):
                return None
            bit_buffer = (bit_buffer << 8) | data[index]
            bit_count += 8
            index += 1
        bit_count -= width
        code = (bit_buffer >> bit_count) & ((1 << width) - 1)
        bit_buffer &= (1 << bit_count) - 1 if bit_count else 0
        return code

    def reset() -> tuple[list[bytes | None], int, int]:
        table: list[bytes | None] = [bytes([value]) for value in range(256)]
        table.extend([None] * (4096 - len(table)))
        return table, 258, 9

    table, next_code, width = reset()
    previous = b""
    output = bytearray()
    while True:
        code = read_code(width)
        if code is None:
            return bytes(output), True
        if code == 256:
            table, next_code, width = reset()
            previous = b""
            continue
        if code == 257:
            return bytes(output), True

        if code < next_code and table[code] is not None:
            entry = table[code] or b""
        elif code == next_code and previous:
            entry = previous + previous[:1]
        else:
            return bytes(output), False

        if len(output) + len(entry) > limit:
            output.extend(entry[: max(0, limit - len(output))])
            return bytes(output), False
        output.extend(entry)

        if previous and next_code < 4096:
            table[next_code] = previous + entry[:1]
            next_code += 1
            if width < 12 and next_code + early_change == (1 << width):
                width += 1
        previous = entry


def _runlength_limited(data: bytes, limit: int) -> tuple[bytes, bool]:
    output = bytearray()
    index = 0
    while index < len(data):
        control = data[index]
        index += 1
        if control == 128:
            return bytes(output), True
        if control <= 127:
            count = control + 1
            if index + count > len(data):
                return bytes(output), False
            if len(output) + count > limit:
                output.extend(data[index : index + max(0, limit - len(output))])
                return bytes(output), False
            output.extend(data[index : index + count])
            index += count
        elif index < len(data):
            count = 257 - control
            if len(output) + count > limit:
                output.extend(data[index : index + 1] * max(0, limit - len(output)))
                return bytes(output), False
            output.extend(data[index : index + 1] * count)
            index += 1
        else:
            return bytes(output), False
    return bytes(output), True


def _apply_predictor(
    data: bytes,
    parameters: dict[str, Any] | None,
    limit: int,
) -> tuple[bytes, bool]:
    predictor = _integer_parameter(parameters, "/Predictor", 1)
    if predictor <= 1:
        return data[:limit], len(data) <= limit
    colors = _integer_parameter(parameters, "/Colors", 1)
    bits = _integer_parameter(parameters, "/BitsPerComponent", 8)
    columns = _integer_parameter(parameters, "/Columns", 1)
    if not (1 <= colors <= 32 and 1 <= bits <= 16 and 1 <= columns <= 1_000_000):
        return b"", False
    row_bytes = (colors * columns * bits + 7) // 8
    bytes_per_pixel = max(1, (colors * bits + 7) // 8)
    if row_bytes <= 0 or row_bytes > limit:
        return b"", False

    if predictor == 2:
        if bits != 8 or len(data) % row_bytes:
            return b"", False
        output = bytearray(data)
        for row_start in range(0, len(output), row_bytes):
            for offset in range(bytes_per_pixel, row_bytes):
                position = row_start + offset
                output[position] = (output[position] + output[position - bytes_per_pixel]) & 0xFF
        return bytes(output[:limit]), len(output) <= limit

    if not 10 <= predictor <= 15:
        return b"", False
    encoded_row = row_bytes + 1
    if len(data) % encoded_row:
        return b"", False
    output = bytearray()
    previous = bytearray(row_bytes)
    for row_start in range(0, len(data), encoded_row):
        filter_type = data[row_start]
        row = bytearray(data[row_start + 1 : row_start + encoded_row])
        if filter_type > 4:
            return bytes(output), False
        for offset in range(row_bytes):
            left = row[offset - bytes_per_pixel] if offset >= bytes_per_pixel else 0
            up = previous[offset]
            upper_left = previous[offset - bytes_per_pixel] if offset >= bytes_per_pixel else 0
            if filter_type == 1:
                row[offset] = (row[offset] + left) & 0xFF
            elif filter_type == 2:
                row[offset] = (row[offset] + up) & 0xFF
            elif filter_type == 3:
                row[offset] = (row[offset] + ((left + up) // 2)) & 0xFF
            elif filter_type == 4:
                row[offset] = (row[offset] + _paeth(left, up, upper_left)) & 0xFF
        if len(output) + len(row) > limit:
            output.extend(row[: max(0, limit - len(output))])
            return bytes(output), False
        output.extend(row)
        previous = row
    return bytes(output), True


def _paeth(left: int, up: int, upper_left: int) -> int:
    estimate = left + up - upper_left
    left_distance = abs(estimate - left)
    up_distance = abs(estimate - up)
    upper_left_distance = abs(estimate - upper_left)
    if left_distance <= up_distance and left_distance <= upper_left_distance:
        return left
    if up_distance <= upper_left_distance:
        return up
    return upper_left


def _integer_parameter(parameters: dict[str, Any] | None, key: str, default: int) -> int:
    value = parameters.get(key, default) if parameters else default
    return value if isinstance(value, int) and not isinstance(value, bool) else default


def _filter_parameters(value: Any, count: int) -> list[dict[str, Any] | None]:
    if count == 0:
        return []
    if isinstance(value, list):
        return [item if isinstance(item, dict) else None for item in value[:count]]
    if isinstance(value, dict):
        return [value, *([None] * (count - 1))]
    return [None] * count


def _filter_names(value: Any) -> list[str]:
    values: Iterable[Any] = value if isinstance(value, list) else [value]
    aliases = {
        "AHx": "ASCIIHexDecode",
        "A85": "ASCII85Decode",
        "Fl": "FlateDecode",
        "LZW": "LZWDecode",
        "RL": "RunLengthDecode",
    }
    names = [item[1:] for item in values if isinstance(item, str) and item.startswith("/")]
    return [aliases.get(name, name) for name in names]


def _parse_xfa_packet(data: bytes) -> tuple[list[PDFAction], list[str], bool]:
    sample = data[: 8 * 1024 * 1024]
    if re.search(rb"<!\s*(?:DOCTYPE|ENTITY)\b", sample[: 256 * 1024], re.I):
        return [], [], False

    actions: list[PDFAction] = []
    targets: list[str] = []
    stack: list[tuple[str, dict[str, str]]] = []
    script_parts: list[str] | None = None
    script_size = 0
    script_trigger = "user"
    script_depth = -1

    def local_name(value: str) -> str:
        return value.rsplit(" ", 1)[-1].rsplit(":", 1)[-1].lower()

    def nearest_trigger() -> str:
        automatic_events = {"calculate", "docclose", "docready", "initialize", "ready", "validate"}
        for element, attributes in reversed(stack):
            if element == "event":
                return "xfa-automatic" if attributes.get("activity", "").lower() in automatic_events else "user"
        return "user"

    def start_element(name: str, attributes: dict[str, str]) -> None:
        nonlocal script_parts, script_size, script_trigger, script_depth
        element = local_name(name)
        normalized = {local_name(key): value for key, value in attributes.items()}
        trigger = nearest_trigger()
        stack.append((element, normalized))

        if element == "script":
            script_parts = []
            script_size = 0
            script_trigger = trigger
            script_depth = len(stack)
        if element == "submit":
            target = normalized.get("target") or normalized.get("href") or normalized.get("url") or ""
            if target:
                actions.append(PDFAction("SubmitForm", trigger, target=target, source="xfa"))
        for key in ("href", "target", "uri", "url"):
            target = normalized.get(key, "").strip()
            if target.lower().startswith(("http://", "https://", "javascript:", "file:", "data:")):
                targets.append(target)

    def character_data(value: str) -> None:
        nonlocal script_size
        if script_parts is None or script_size >= 2 * 1024 * 1024:
            return
        remaining = 2 * 1024 * 1024 - script_size
        script_parts.append(value[:remaining])
        script_size += min(len(value), remaining)

    def end_element(name: str) -> None:
        nonlocal script_parts, script_size, script_trigger, script_depth
        element = local_name(name)
        if element == "script" and script_parts is not None and script_depth == len(stack):
            script = "".join(script_parts).encode("utf-8", "replace")[: 2 * 1024 * 1024]
            if script.strip():
                actions.append(PDFAction("JavaScript", script_trigger, javascript=script, source="xfa"))
            script_parts = None
            script_size = 0
            script_trigger = "user"
            script_depth = -1
        if stack:
            stack.pop()

    def reject_entity(*_args: Any) -> None:
        raise ValueError("XML entities are disabled")

    parser = expat.ParserCreate(namespace_separator=" ")
    parser.StartElementHandler = start_element
    parser.EndElementHandler = end_element
    parser.CharacterDataHandler = character_data
    parser.ExternalEntityRefHandler = lambda *_args: 0
    parser.EntityDeclHandler = reject_entity
    try:
        parser.Parse(sample, True)
    except (ValueError, expat.ExpatError):
        return [], [], False
    return _dedupe_actions(actions), list(dict.fromkeys(targets)), True


def _dedupe_actions(actions: list[PDFAction]) -> list[PDFAction]:
    deduped: dict[tuple[str, bytes, str, str], PDFAction] = {}
    for action in actions:
        key = (action.action_type, action.javascript, action.target, action.source)
        current = deduped.get(key)
        if current is None or (current.trigger not in {"automatic", "xfa-automatic"} and action.trigger in {"automatic", "xfa-automatic"}):
            deduped[key] = action
    return list(deduped.values())[:128]


def _pdf_string_bytes(value: Any) -> bytes:
    if not isinstance(value, str):
        return b""
    if value.startswith("u:"):
        return value[2:].encode("utf-8", "surrogatepass")
    if value.startswith("b:"):
        try:
            return bytes.fromhex(value[2:])
        except ValueError:
            return b""
    return b""


def _pdf_string_text(value: Any) -> str:
    data = _pdf_string_bytes(value)
    if not data:
        return ""
    if data.startswith(b"\xfe\xff"):
        return data[2:].decode("utf-16-be", "replace")
    if data.startswith(b"\xff\xfe"):
        return data[2:].decode("utf-16-le", "replace")
    return data.decode("utf-8", "replace").replace("\x00", "")


def _pdf_name(value: Any) -> str:
    if isinstance(value, str) and value.startswith("/"):
        return value[1:]
    return ""


def _is_ref(value: Any) -> bool:
    return isinstance(value, str) and _REF_RE.fullmatch(value) is not None


def _action_fingerprint(value: dict[str, Any]) -> str:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"))[:500]
    except (TypeError, ValueError):
        return str(id(value))


def _ref_sort_key(ref: str) -> tuple[int, int]:
    parts = ref.split()
    try:
        return int(parts[0]), int(parts[1])
    except (IndexError, ValueError):
        return (2**31, 0)


def _short_error(stderr: bytes) -> str:
    text = stderr.decode("utf-8", "replace")
    for line in text.splitlines():
        if line.strip():
            return line.strip()[:240]
    return ""
