from __future__ import annotations

import socket
import struct
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class ClamAVResult:
    status: str
    signature: str = ""
    detail: str = ""


class ClamAVClient:
    """Small clamd INSTREAM client that never exposes a host file path."""

    def __init__(self, host: str, port: int = 3310, timeout_seconds: int = 30):
        self.host = host
        self.port = port
        self.timeout_seconds = timeout_seconds

    def scan(self, path: Path) -> ClamAVResult:
        try:
            with socket.create_connection(
                (self.host, self.port),
                timeout=self.timeout_seconds,
            ) as connection:
                connection.settimeout(self.timeout_seconds)
                connection.sendall(b"zINSTREAM\0")
                with path.open("rb") as handle:
                    while chunk := handle.read(64 * 1024):
                        connection.sendall(struct.pack("!I", len(chunk)))
                        connection.sendall(chunk)
                connection.sendall(struct.pack("!I", 0))
                response = _read_response(connection)
        except (OSError, TimeoutError) as exc:
            return ClamAVResult("unavailable", detail=type(exc).__name__)

        text = response.decode("utf-8", "replace").strip("\x00\r\n ")
        if text.endswith(": OK"):
            return ClamAVResult("clean")
        if text.endswith(" FOUND"):
            signature = text.rsplit(": ", 1)[-1].removesuffix(" FOUND").strip()
            return ClamAVResult("detected", signature=signature or "Unknown signature")
        if "ERROR" in text.upper():
            return ClamAVResult("error", detail=text[-240:])
        return ClamAVResult("error", detail="Unexpected clamd response")


def _read_response(connection: socket.socket, limit: int = 4096) -> bytes:
    response = bytearray()
    while len(response) < limit:
        chunk = connection.recv(min(1024, limit - len(response)))
        if not chunk:
            break
        response.extend(chunk)
        if b"\0" in chunk or b"\n" in chunk:
            break
    return bytes(response)
