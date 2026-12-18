"""Persistent web uploads, separate from Telegram's ephemeral scan records."""
from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
from pathlib import Path

from .timeutil import iso_now


class WebStore:
    def __init__(self, root: Path):
        self.root = root
        root.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(root / 'uploads.sqlite3')
        self.conn.row_factory = sqlite3.Row
        self.conn.execute('PRAGMA journal_mode=WAL')
        self.conn.execute('PRAGMA secure_delete=ON')
        self.conn.execute('''CREATE TABLE IF NOT EXISTS uploads (
            id TEXT PRIMARY KEY, token_hash TEXT NOT NULL, name TEXT NOT NULL,
            size INTEGER NOT NULL, sha256 TEXT NOT NULL, status TEXT NOT NULL,
            report TEXT, created_at TEXT NOT NULL
        )''')
        with self.conn:
            self.conn.execute("UPDATE uploads SET status='queued' WHERE status='scanning'")

    def create(self, scan_id: str, name: str, size: int, sha256: str) -> str:
        token = secrets.token_urlsafe(32)
        with self.conn:
            self.conn.execute('INSERT INTO uploads VALUES (?, ?, ?, ?, ?, ?, NULL, ?)',
                              (scan_id, hashlib.sha256(token.encode()).hexdigest(), name,
                               size, sha256, 'queued', iso_now()))
        return token

    def get(self, scan_id: str) -> dict | None:
        row = self.conn.execute('SELECT * FROM uploads WHERE id=?', (scan_id,)).fetchone()
        if row is None:
            return None
        data = dict(row)
        data.pop('token_hash')
        data['report'] = json.loads(data['report']) if data['report'] else None
        return data

    def queued(self) -> list[str]:
        return [row[0] for row in self.conn.execute("SELECT id FROM uploads WHERE status='queued' ORDER BY created_at")]

    def usage(self) -> tuple[int, int]:
        row = self.conn.execute("SELECT COALESCE(SUM(size),0), COUNT(*) FILTER (WHERE status IN ('queued','scanning')) FROM uploads").fetchone()
        return int(row[0]), int(row[1])

    def status(self, scan_id: str, status: str, report: dict | None = None) -> None:
        if report is not None:
            report = {**report, 'scanned_at': iso_now()}
        with self.conn:
            self.conn.execute('UPDATE uploads SET status=?, report=? WHERE id=?',
                              (status, json.dumps(report) if report else None, scan_id))

    def authorized(self, scan_id: str, token: str) -> bool:
        row = self.conn.execute('SELECT token_hash FROM uploads WHERE id=?', (scan_id,)).fetchone()
        return bool(row and secrets.compare_digest(row[0], hashlib.sha256(token.encode()).hexdigest()))

    def delete(self, scan_id: str) -> None:
        self.path(scan_id).unlink(missing_ok=True)
        with self.conn:
            self.conn.execute('DELETE FROM uploads WHERE id=?', (scan_id,))
        self.conn.execute('PRAGMA wal_checkpoint(TRUNCATE)')

    def path(self, scan_id: str) -> Path:
        return self.root / f'{scan_id}.pdf'


def public_report(result: dict) -> dict:
    stats = result.get('stats') or {}
    links = result.get('link_safety') or {}
    if stats.get('malicious') or links.get('critical'):
        level, title = 'unsafe', 'Risks detected'
    elif stats.get('suspicious') or links.get('warnings'):
        level, title = 'review', 'Review recommended'
    elif stats.get('undetected') or stats.get('timeout'):
        level, title = 'incomplete', 'Scan incomplete'
    else:
        level, title = 'clean', 'No threats detected'
    return {
        'level': level, 'title': title, 'engine': result.get('engine', 'SecurePDF'),
        'findings': list(result.get('flagged') or []) + list(links.get('flagged') or []),
        'coverage': list(result.get('unverified') or []),
        'passed': list(result.get('passed') or []), 'stats': stats,
        'domains': list(links.get('domains') or []),
    }
