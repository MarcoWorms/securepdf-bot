from __future__ import annotations

import json
import sqlite3
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .timeutil import iso_now, utc_day_key, utc_month_key


@dataclass(frozen=True)
class Scan:
    id: str
    user_id: int
    chat_id: int
    message_id: int
    file_id: str
    source_url: str
    file_unique_id: str | None
    original_file_name: str
    mime_type: str | None
    file_size: int
    local_path: str
    sha256: str | None
    status: str
    payment_required: int
    price_stars: int
    invoice_payload: str
    telegram_charge_id: str | None
    queued_at: str | None
    started_at: str | None
    completed_at: str | None
    next_attempt_at: str | None
    vt_analysis_id: str | None
    vt_poll_attempts: int
    vt_permalink: str | None
    result_summary: str | None
    result_json: str | None
    error_message: str | None
    quota_notice_at: str | None
    created_at: str
    updated_at: str


class Database:
    def __init__(self, path: Path):
        self.path = path
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA foreign_keys=ON")
        self._conn.execute("PRAGMA busy_timeout=5000")
        self._conn.execute("PRAGMA secure_delete=ON")

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def init(self) -> None:
        scrubbed = False
        with self._lock, self._conn:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    user_id INTEGER PRIMARY KEY,
                    username TEXT,
                    first_name TEXT,
                    last_name TEXT,
                    first_seen_at TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS scans (
                    id TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL,
                    chat_id INTEGER NOT NULL,
                    message_id INTEGER NOT NULL,
                    file_id TEXT NOT NULL,
                    source_url TEXT NOT NULL DEFAULT '',
                    file_unique_id TEXT,
                    original_file_name TEXT NOT NULL,
                    mime_type TEXT,
                    file_size INTEGER NOT NULL,
                    local_path TEXT NOT NULL,
                    sha256 TEXT,
                    status TEXT NOT NULL,
                    payment_required INTEGER NOT NULL DEFAULT 0,
                    price_stars INTEGER NOT NULL DEFAULT 0,
                    invoice_payload TEXT NOT NULL UNIQUE,
                    telegram_charge_id TEXT,
                    queued_at TEXT,
                    started_at TEXT,
                    completed_at TEXT,
                    next_attempt_at TEXT,
                    vt_analysis_id TEXT,
                    vt_poll_attempts INTEGER NOT NULL DEFAULT 0,
                    vt_permalink TEXT,
                    result_summary TEXT,
                    result_json TEXT,
                    error_message TEXT,
                    quota_notice_at TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_scans_status_created
                    ON scans(status, created_at);
                CREATE INDEX IF NOT EXISTS idx_scans_user_created
                    ON scans(user_id, created_at);
                CREATE INDEX IF NOT EXISTS idx_scans_sha256
                    ON scans(sha256);

                CREATE TABLE IF NOT EXISTS free_scans (
                    user_id INTEGER NOT NULL,
                    year_month TEXT NOT NULL,
                    scan_id TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (user_id, year_month)
                );

                CREATE TABLE IF NOT EXISTS free_scan_uses (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL,
                    year_month TEXT NOT NULL,
                    scan_id TEXT NOT NULL UNIQUE,
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_free_scan_uses_user_month
                    ON free_scan_uses(user_id, year_month);

                CREATE TABLE IF NOT EXISTS payments (
                    telegram_charge_id TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL,
                    scan_id TEXT NOT NULL,
                    total_amount INTEGER NOT NULL,
                    currency TEXT NOT NULL,
                    raw_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS product_payments (
                    telegram_charge_id TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL,
                    product_id TEXT NOT NULL,
                    scans_granted INTEGER NOT NULL,
                    total_amount INTEGER NOT NULL,
                    currency TEXT NOT NULL,
                    raw_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS lifetime_access (
                    user_id INTEGER PRIMARY KEY,
                    payment_id TEXT NOT NULL UNIQUE,
                    granted_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS scan_credit_balances (
                    user_id INTEGER PRIMARY KEY,
                    balance INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS scan_credit_ledger (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL,
                    delta INTEGER NOT NULL,
                    reason TEXT NOT NULL,
                    scan_id TEXT,
                    payment_id TEXT,
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_scan_credit_ledger_user_created
                    ON scan_credit_ledger(user_id, created_at);

                CREATE TABLE IF NOT EXISTS bonus_scan_balances (
                    user_id INTEGER PRIMARY KEY,
                    balance INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS referrals (
                    referred_user_id INTEGER PRIMARY KEY,
                    referrer_user_id INTEGER NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_referrals_referrer_created
                    ON referrals(referrer_user_id, created_at);

                CREATE TABLE IF NOT EXISTS monthly_passes (
                    user_id INTEGER NOT NULL,
                    year_month TEXT NOT NULL,
                    remaining INTEGER NOT NULL DEFAULT 0,
                    purchased_count INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (user_id, year_month)
                );

                CREATE TABLE IF NOT EXISTS announcement_deliveries (
                    announcement_id TEXT NOT NULL,
                    user_id INTEGER NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending',
                    attempts INTEGER NOT NULL DEFAULT 0,
                    delivered_at TEXT,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (announcement_id, user_id)
                );

                CREATE TABLE IF NOT EXISTS announcement_cohorts (
                    announcement_id TEXT PRIMARY KEY,
                    seeded_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_announcement_deliveries_status
                    ON announcement_deliveries(announcement_id, status, attempts);

                CREATE TABLE IF NOT EXISTS vt_requests (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    endpoint TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_vt_requests_created
                    ON vt_requests(created_at);

                CREATE TABLE IF NOT EXISTS verification_reports (
                    scan_id TEXT PRIMARY KEY,
                    sha256 TEXT NOT NULL,
                    file_size INTEGER NOT NULL,
                    report_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )
            self._ensure_column_locked("scans", "source_url", "TEXT NOT NULL DEFAULT ''")
            self._conn.execute(
                """
                INSERT OR IGNORE INTO free_scan_uses (user_id, year_month, scan_id, created_at)
                SELECT user_id, year_month, scan_id, created_at
                FROM free_scans
                """
            )
            self._conn.execute(
                """
                INSERT OR IGNORE INTO lifetime_access (user_id, payment_id, granted_at)
                SELECT user_id, telegram_charge_id, created_at
                FROM product_payments
                WHERE product_id='lifetime'
                """
            )
            self._conn.execute(
                """
                INSERT OR IGNORE INTO announcement_cohorts (announcement_id, seeded_at)
                SELECT announcement_id, MIN(updated_at)
                FROM announcement_deliveries
                GROUP BY announcement_id
                """
            )
            scrubbed = self._scrub_legacy_file_metadata_locked()
        if scrubbed:
            self._compact_after_privacy_scrub()

    def upsert_user(self, user: dict[str, Any]) -> None:
        user_id = int(user["id"])
        now = iso_now()
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO users (user_id, username, first_name, last_name, first_seen_at, last_seen_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(user_id) DO UPDATE SET
                    username=excluded.username,
                    first_name=excluded.first_name,
                    last_name=excluded.last_name,
                    last_seen_at=excluded.last_seen_at
                """,
                (
                    user_id,
                    user.get("username"),
                    user.get("first_name"),
                    user.get("last_name"),
                    now,
                    now,
                ),
            )

    def user_exists(self, user_id: int) -> bool:
        with self._lock:
            row = self._conn.execute("SELECT 1 FROM users WHERE user_id=? LIMIT 1", (user_id,)).fetchone()
        return row is not None

    def seed_announcement(self, announcement_id: str, *, excluded_user_ids: set[int]) -> int:
        now = iso_now()
        params: list[Any] = [announcement_id, now]
        exclusion = ""
        if excluded_user_ids:
            placeholders = ",".join("?" for _ in excluded_user_ids)
            exclusion = f"WHERE user_id NOT IN ({placeholders})"
            params.extend(sorted(excluded_user_ids))
        with self._lock, self._conn:
            self._conn.execute(
                """
                UPDATE announcement_deliveries
                SET status='pending', updated_at=?
                WHERE announcement_id=? AND status='sending'
                """,
                (now, announcement_id),
            )
            cohort = self._conn.execute(
                """
                INSERT OR IGNORE INTO announcement_cohorts (announcement_id, seeded_at)
                VALUES (?, ?)
                """,
                (announcement_id, now),
            )
            if cohort.rowcount == 0:
                return 0
            inserted = self._conn.execute(
                f"""
                INSERT OR IGNORE INTO announcement_deliveries (
                    announcement_id, user_id, status, attempts, delivered_at, updated_at
                )
                SELECT ?, user_id, 'pending', 0, NULL, ?
                FROM users
                {exclusion}
                """,
                params,
            )
        return max(0, inserted.rowcount)

    def claim_next_announcement(self, announcement_id: str) -> int | None:
        now = iso_now()
        with self._lock, self._conn:
            row = self._conn.execute(
                """
                SELECT user_id
                FROM announcement_deliveries
                WHERE announcement_id=? AND status='pending' AND attempts=0
                ORDER BY user_id
                LIMIT 1
                """,
                (announcement_id,),
            ).fetchone()
            if row is None:
                return None
            user_id = int(row["user_id"])
            claimed = self._conn.execute(
                """
                UPDATE announcement_deliveries
                SET status='sending', attempts=attempts + 1, updated_at=?
                WHERE announcement_id=? AND user_id=? AND status='pending'
                """,
                (now, announcement_id, user_id),
            )
        return user_id if claimed.rowcount == 1 else None

    def claim_user_announcement(self, announcement_id: str, user_id: int) -> bool:
        now = iso_now()
        with self._lock, self._conn:
            claimed = self._conn.execute(
                """
                UPDATE announcement_deliveries
                SET status='sending', attempts=attempts + 1, updated_at=?
                WHERE announcement_id=? AND user_id=? AND status='pending'
                """,
                (now, announcement_id, user_id),
            )
        return claimed.rowcount == 1

    def mark_announcement_delivered(self, announcement_id: str, user_id: int) -> None:
        now = iso_now()
        with self._lock, self._conn:
            self._conn.execute(
                """
                UPDATE announcement_deliveries
                SET status='delivered', delivered_at=?, updated_at=?
                WHERE announcement_id=? AND user_id=?
                """,
                (now, now, announcement_id, user_id),
            )

    def release_announcement(self, announcement_id: str, user_id: int) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                UPDATE announcement_deliveries
                SET status='pending', updated_at=?
                WHERE announcement_id=? AND user_id=? AND status='sending'
                """,
                (iso_now(), announcement_id, user_id),
            )

    def announcement_delivery_counts(self, announcement_id: str) -> dict[str, int]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT status, COUNT(*) AS count
                FROM announcement_deliveries
                WHERE announcement_id=?
                GROUP BY status
                """,
                (announcement_id,),
            ).fetchall()
        counts = {"pending": 0, "sending": 0, "delivered": 0}
        counts.update({str(row["status"]): int(row["count"]) for row in rows})
        return counts

    def record_referral_start(self, *, referrer_user_id: int, referred_user_id: int) -> bool:
        if referrer_user_id <= 0 or referred_user_id <= 0 or referrer_user_id == referred_user_id:
            return False
        now = iso_now()
        with self._lock, self._conn:
            referrer = self._conn.execute(
                "SELECT 1 FROM users WHERE user_id=? LIMIT 1",
                (referrer_user_id,),
            ).fetchone()
            if referrer is None:
                return False
            try:
                self._conn.execute(
                    """
                    INSERT INTO referrals (referred_user_id, referrer_user_id, created_at)
                    VALUES (?, ?, ?)
                    """,
                    (referred_user_id, referrer_user_id, now),
                )
            except sqlite3.IntegrityError:
                return False
            return True

    def create_scan(
        self,
        *,
        scan_id: str,
        user_id: int,
        chat_id: int,
        message_id: int,
        file_id: str,
        source_url: str = "",
        file_size: int,
        local_path: str,
        price_stars: int,
    ) -> Scan:
        now = iso_now()
        payload = f"scan:{scan_id}"
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO scans (
                    id, user_id, chat_id, message_id, file_id, source_url, file_unique_id,
                    original_file_name, mime_type, file_size, local_path, status,
                    payment_required, price_stars, invoice_payload, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'created', 0, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    user_id,
                    chat_id,
                    message_id,
                    file_id,
                    source_url,
                    None,
                    "",
                    None,
                    file_size,
                    local_path,
                    price_stars,
                    payload,
                    now,
                    now,
                ),
            )
        scan = self.get_scan(scan_id)
        if scan is None:
            raise RuntimeError("created scan could not be loaded")
        return scan

    def get_scan(self, scan_id: str) -> Scan | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        return self._row_to_scan(row)

    def get_scan_by_payload(self, payload: str) -> Scan | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM scans WHERE invoice_payload = ?", (payload,)).fetchone()
        return self._row_to_scan(row)

    def mark_awaiting_payment(self, scan_id: str) -> None:
        self._update_scan(scan_id, status="awaiting_payment", payment_required=1)

    def mark_queued(self, scan_id: str) -> None:
        now = iso_now()
        self._update_scan(scan_id, status="queued", queued_at=now, next_attempt_at=now, error_message=None)

    def mark_waiting_vt(self, scan_id: str, *, analysis_id: str, next_attempt_at: str) -> None:
        self._update_scan(
            scan_id,
            status="waiting_vt",
            vt_analysis_id=analysis_id,
            next_attempt_at=next_attempt_at,
            error_message=None,
        )

    def increment_poll_and_wait(self, scan_id: str, *, next_attempt_at: str) -> int:
        now = iso_now()
        with self._lock, self._conn:
            self._conn.execute(
                """
                UPDATE scans
                SET status='waiting_vt',
                    vt_poll_attempts=vt_poll_attempts + 1,
                    next_attempt_at=?,
                    updated_at=?
                WHERE id=?
                """,
                (next_attempt_at, now, scan_id),
            )
            row = self._conn.execute("SELECT vt_poll_attempts FROM scans WHERE id=?", (scan_id,)).fetchone()
        return int(row["vt_poll_attempts"]) if row else 0

    def mark_complete(
        self,
        scan_id: str,
        *,
        summary: str,
        result: dict[str, Any],
        permalink: str | None,
    ) -> None:
        now = iso_now()
        self._update_scan(
            scan_id,
            status="complete",
            completed_at=now,
            result_summary=summary,
            result_json=None,
            vt_permalink=permalink,
            file_id="",
            source_url="",
            file_unique_id=None,
            original_file_name="",
            mime_type=None,
            local_path="",
            next_attempt_at=None,
            error_message=None,
        )
        self._checkpoint_wal()

    def mark_failed(self, scan_id: str, error: str) -> None:
        self._update_scan(
            scan_id,
            status="failed",
            file_id="",
            source_url="",
            file_unique_id=None,
            original_file_name="",
            mime_type=None,
            local_path="",
            result_json=None,
            error_message=error,
            completed_at=iso_now(),
        )
        self._checkpoint_wal()

    def mark_expired(self, scan_id: str) -> None:
        self._update_scan(
            scan_id,
            status="expired",
            file_id="",
            source_url="",
            file_unique_id=None,
            original_file_name="",
            mime_type=None,
            local_path="",
            result_json=None,
            completed_at=iso_now(),
        )
        self._checkpoint_wal()

    def set_hash(self, scan_id: str, sha256: str) -> None:
        self._update_scan(scan_id, sha256=sha256)

    def set_file_size(self, scan_id: str, file_size: int) -> None:
        self._update_scan(scan_id, file_size=file_size)

    def record_quota_notice(self, scan_id: str) -> None:
        self._update_scan(scan_id, quota_notice_at=iso_now())

    def should_send_quota_notice(self, scan_id: str) -> bool:
        scan = self.get_scan(scan_id)
        return scan is not None and scan.quota_notice_at is None

    def record_payment(
        self,
        *,
        telegram_charge_id: str,
        user_id: int,
        scan_id: str,
        total_amount: int,
        currency: str,
        raw: dict[str, Any],
    ) -> bool:
        now = iso_now()
        with self._lock, self._conn:
            try:
                self._conn.execute(
                    """
                    INSERT INTO payments (
                        telegram_charge_id, user_id, scan_id, total_amount,
                        currency, raw_json, created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        telegram_charge_id,
                        user_id,
                        scan_id,
                        total_amount,
                        currency,
                        json.dumps(raw, sort_keys=True),
                        now,
                    ),
                )
            except sqlite3.IntegrityError:
                return False
            self._conn.execute(
                """
                UPDATE scans
                SET telegram_charge_id=?,
                    payment_required=1,
                    updated_at=?
                WHERE id=?
                """,
                (telegram_charge_id, now, scan_id),
            )
            return True

    def record_product_payment(
        self,
        *,
        telegram_charge_id: str,
        user_id: int,
        product_id: str,
        scans_granted: int,
        total_amount: int,
        currency: str,
        raw: dict[str, Any],
    ) -> bool:
        now = iso_now()
        with self._lock, self._conn:
            try:
                self._conn.execute(
                    """
                    INSERT INTO product_payments (
                        telegram_charge_id, user_id, product_id, scans_granted,
                        total_amount, currency, raw_json, created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        telegram_charge_id,
                        user_id,
                        product_id,
                        scans_granted,
                        total_amount,
                        currency,
                        json.dumps(raw, sort_keys=True),
                        now,
                    ),
                )
            except sqlite3.IntegrityError:
                return False
            return True

    def grant_lifetime_access(self, user_id: int, *, payment_id: str) -> bool:
        now = iso_now()
        with self._lock, self._conn:
            payment = self._conn.execute(
                """
                SELECT 1
                FROM product_payments
                WHERE telegram_charge_id=? AND user_id=? AND product_id='lifetime'
                """,
                (payment_id, user_id),
            ).fetchone()
            if payment is None:
                return False
            self._conn.execute(
                """
                INSERT INTO lifetime_access (user_id, payment_id, granted_at)
                VALUES (?, ?, ?)
                ON CONFLICT(user_id) DO NOTHING
                """,
                (user_id, payment_id, now),
            )
            access = self._conn.execute(
                "SELECT 1 FROM lifetime_access WHERE user_id=?",
                (user_id,),
            ).fetchone()
        return access is not None

    def has_lifetime_access(self, user_id: int) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM lifetime_access WHERE user_id=? LIMIT 1",
                (user_id,),
            ).fetchone()
        return row is not None

    def try_claim_lifetime_scan(self, user_id: int, scan_id: str) -> bool:
        now = iso_now()
        with self._lock, self._conn:
            scan = self._conn.execute(
                "SELECT 1 FROM scans WHERE id=? AND user_id=? LIMIT 1",
                (scan_id, user_id),
            ).fetchone()
            if scan is None:
                return False
            access = self._conn.execute(
                "SELECT 1 FROM lifetime_access WHERE user_id=? LIMIT 1",
                (user_id,),
            ).fetchone()
            if access is None:
                return False
            already_claimed = self._conn.execute(
                """
                SELECT 1 FROM scan_credit_ledger
                WHERE user_id=? AND scan_id=? AND reason='lifetime_scan'
                LIMIT 1
                """,
                (user_id, scan_id),
            ).fetchone()
            if already_claimed is None:
                self._conn.execute(
                    """
                    INSERT INTO scan_credit_ledger (user_id, delta, reason, scan_id, created_at)
                    VALUES (?, 0, 'lifetime_scan', ?, ?)
                    """,
                    (user_id, scan_id, now),
                )
            self._conn.execute(
                """
                UPDATE scans
                SET payment_required=1, price_stars=0, updated_at=?
                WHERE id=? AND user_id=?
                """,
                (now, scan_id, user_id),
            )
        return True

    def grant_scan_credits(self, user_id: int, credits: int, *, payment_id: str, reason: str) -> None:
        if credits <= 0:
            return
        now = iso_now()
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO scan_credit_balances (user_id, balance, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(user_id) DO UPDATE SET
                    balance=balance + excluded.balance,
                    updated_at=excluded.updated_at
                """,
                (user_id, credits, now),
            )
            self._conn.execute(
                """
                INSERT INTO scan_credit_ledger (user_id, delta, reason, payment_id, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (user_id, credits, reason, payment_id, now),
            )

    def grant_monthly_pass(self, user_id: int, credits: int, *, payment_id: str) -> None:
        if credits <= 0:
            return
        now = iso_now()
        month = utc_month_key()
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO monthly_passes (user_id, year_month, remaining, purchased_count, updated_at)
                VALUES (?, ?, ?, 1, ?)
                ON CONFLICT(user_id, year_month) DO UPDATE SET
                    remaining=remaining + excluded.remaining,
                    purchased_count=purchased_count + 1,
                    updated_at=excluded.updated_at
                """,
                (user_id, month, credits, now),
            )
            self._conn.execute(
                """
                INSERT INTO scan_credit_ledger (user_id, delta, reason, payment_id, created_at)
                VALUES (?, ?, 'monthly_pass', ?, ?)
                """,
                (user_id, credits, payment_id, now),
            )

    def try_claim_free_scan(self, user_id: int, scan_id: str, limit: int) -> bool:
        if limit <= 0:
            return False
        day = utc_day_key()
        now = iso_now()
        with self._lock, self._conn:
            used = self._conn.execute(
                "SELECT COUNT(*) AS count FROM free_scan_uses WHERE user_id=? AND year_month=?",
                (user_id, day),
            ).fetchone()["count"]
            if used >= limit:
                return False
            self._conn.execute(
                """
                INSERT INTO free_scan_uses (user_id, year_month, scan_id, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (user_id, day, scan_id, now),
            )
            self._conn.execute(
                """
                UPDATE scans
                SET payment_required=0, price_stars=0, updated_at=?
                WHERE id=?
                """,
                (now, scan_id),
            )
            return True

    def try_consume_paid_scan(self, user_id: int, scan_id: str) -> str | None:
        now = iso_now()
        month = utc_month_key()
        with self._lock, self._conn:
            row = self._conn.execute(
                """
                SELECT remaining
                FROM monthly_passes
                WHERE user_id=? AND year_month=? AND remaining > 0
                """,
                (user_id, month),
            ).fetchone()
            if row is not None:
                self._conn.execute(
                    """
                    UPDATE monthly_passes
                    SET remaining=remaining - 1, updated_at=?
                    WHERE user_id=? AND year_month=? AND remaining > 0
                    """,
                    (now, user_id, month),
                )
                self._conn.execute(
                    """
                    INSERT INTO scan_credit_ledger (user_id, delta, reason, scan_id, created_at)
                    VALUES (?, -1, 'monthly_scan', ?, ?)
                    """,
                    (user_id, scan_id, now),
                )
                self._conn.execute(
                    """
                    UPDATE scans
                    SET payment_required=1, price_stars=0, updated_at=?
                    WHERE id=?
                    """,
                    (now, scan_id),
                )
                return "monthly"

            row = self._conn.execute(
                "SELECT balance FROM bonus_scan_balances WHERE user_id=? AND balance > 0",
                (user_id,),
            ).fetchone()
            if row is not None:
                self._conn.execute(
                    """
                    UPDATE bonus_scan_balances
                    SET balance=balance - 1, updated_at=?
                    WHERE user_id=? AND balance > 0
                    """,
                    (now, user_id),
                )
                self._conn.execute(
                    """
                    INSERT INTO scan_credit_ledger (user_id, delta, reason, scan_id, created_at)
                    VALUES (?, -1, 'bonus_scan', ?, ?)
                    """,
                    (user_id, scan_id, now),
                )
                self._conn.execute(
                    """
                    UPDATE scans
                    SET payment_required=0, price_stars=0, updated_at=?
                    WHERE id=?
                    """,
                    (now, scan_id),
                )
                return "bonus"

            row = self._conn.execute(
                "SELECT balance FROM scan_credit_balances WHERE user_id=? AND balance > 0",
                (user_id,),
            ).fetchone()
            if row is None:
                return None
            self._conn.execute(
                """
                UPDATE scan_credit_balances
                SET balance=balance - 1, updated_at=?
                WHERE user_id=? AND balance > 0
                """,
                (now, user_id),
            )
            self._conn.execute(
                """
                INSERT INTO scan_credit_ledger (user_id, delta, reason, scan_id, created_at)
                VALUES (?, -1, 'prepaid_scan', ?, ?)
                """,
                (user_id, scan_id, now),
            )
            self._conn.execute(
                """
                UPDATE scans
                SET payment_required=1, price_stars=0, updated_at=?
                WHERE id=?
                """,
                (now, scan_id),
            )
            return "credit"

    def user_balance(self, user_id: int, *, free_limit: int) -> dict[str, int | str | bool]:
        day = utc_day_key()
        month = utc_month_key()
        with self._lock:
            free_used = self._conn.execute(
                "SELECT COUNT(*) AS count FROM free_scan_uses WHERE user_id=? AND year_month=?",
                (user_id, day),
            ).fetchone()["count"]
            credits = self._conn.execute(
                "SELECT COALESCE(balance, 0) AS balance FROM scan_credit_balances WHERE user_id=?",
                (user_id,),
            ).fetchone()
            bonus = self._conn.execute(
                "SELECT COALESCE(balance, 0) AS balance FROM bonus_scan_balances WHERE user_id=?",
                (user_id,),
            ).fetchone()
            monthly = self._conn.execute(
                """
                SELECT COALESCE(remaining, 0) AS remaining
                FROM monthly_passes
                WHERE user_id=? AND year_month=?
                """,
                (user_id, month),
            ).fetchone()
        return {
            "day": day,
            "free_used": int(free_used),
            "free_remaining": max(0, free_limit - int(free_used)),
            "prepaid_credits": int(credits["balance"]) if credits else 0,
            "bonus_credits": int(bonus["balance"]) if bonus else 0,
            "monthly_remaining": int(monthly["remaining"]) if monthly else 0,
            "has_lifetime": self.has_lifetime_access(user_id),
        }

    def usage_stats(self, *, since_iso: str | None, excluded_user_ids: set[int]) -> dict[str, int]:
        filters, params = self._stats_filter("u", since_iso=since_iso, time_column="s.created_at", excluded_user_ids=excluded_user_ids)
        with self._lock:
            unique_users = self._conn.execute(
                f"""
                SELECT COUNT(DISTINCT s.user_id) AS count
                FROM scans s
                JOIN users u ON u.user_id = s.user_id
                WHERE {filters}
                """,
                params,
            ).fetchone()["count"]

            filters, params = self._stats_filter("u", since_iso=since_iso, time_column="f.created_at", excluded_user_ids=excluded_user_ids)
            free_scans = self._conn.execute(
                f"""
                SELECT COUNT(*) AS count
                FROM free_scan_uses f
                JOIN users u ON u.user_id = f.user_id
                WHERE {filters}
                """,
                params,
            ).fetchone()["count"]

            filters, params = self._stats_filter("u", since_iso=since_iso, time_column="l.created_at", excluded_user_ids=excluded_user_ids)
            bonus_free_scans = self._conn.execute(
                f"""
                SELECT COUNT(*) AS count
                FROM scan_credit_ledger l
                JOIN users u ON u.user_id = l.user_id
                WHERE {filters}
                  AND l.delta = -1
                  AND l.reason = 'bonus_scan'
                """,
                params,
            ).fetchone()["count"]

            filters, params = self._stats_filter("u", since_iso=since_iso, time_column="p.created_at", excluded_user_ids=excluded_user_ids)
            single_paid_scans = self._conn.execute(
                f"""
                SELECT COUNT(*) AS count
                FROM payments p
                JOIN users u ON u.user_id = p.user_id
                WHERE {filters}
                """,
                params,
            ).fetchone()["count"]

            filters, params = self._stats_filter("u", since_iso=since_iso, time_column="l.created_at", excluded_user_ids=excluded_user_ids)
            credit_paid_scans = self._conn.execute(
                f"""
                SELECT COUNT(*) AS count
                FROM scan_credit_ledger l
                JOIN users u ON u.user_id = l.user_id
                WHERE {filters}
                  AND (
                      (l.delta = -1 AND l.reason IN ('prepaid_scan', 'monthly_scan'))
                      OR (l.delta = 0 AND l.reason = 'lifetime_scan')
                  )
                """,
                params,
            ).fetchone()["count"]

        return {
            "unique_users": int(unique_users),
            "free_scans": int(free_scans) + int(bonus_free_scans),
            "paid_scans": int(single_paid_scans) + int(credit_paid_scans),
        }

    def pending_awaiting_payment_scans(self, user_id: int) -> list[Scan]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT *
                FROM scans
                WHERE user_id=? AND status='awaiting_payment'
                ORDER BY created_at
                """,
                (user_id,),
            ).fetchall()
        return [scan for scan in (self._row_to_scan(row) for row in rows) if scan is not None]

    def claim_next_ready_scan(self) -> Scan | None:
        now = iso_now()
        with self._lock, self._conn:
            row = self._conn.execute(
                """
                SELECT *
                FROM scans
                WHERE (status='queued' AND (next_attempt_at IS NULL OR next_attempt_at <= ?))
                   OR (status='waiting_vt' AND next_attempt_at IS NOT NULL AND next_attempt_at <= ?)
                ORDER BY
                    CASE status WHEN 'waiting_vt' THEN 0 ELSE 1 END,
                    COALESCE(next_attempt_at, queued_at, created_at),
                    created_at
                LIMIT 1
                """,
                (now, now),
            ).fetchone()
            if row is None:
                return None
            self._conn.execute(
                """
                UPDATE scans
                SET status='scanning', started_at=COALESCE(started_at, ?), updated_at=?
                WHERE id=? AND status IN ('queued', 'waiting_vt')
                """,
                (now, now, row["id"]),
            )
            updated = self._conn.execute("SELECT * FROM scans WHERE id=?", (row["id"],)).fetchone()
        return self._row_to_scan(updated)

    def release_to_queue(self, scan_id: str, *, next_attempt_at: str | None = None) -> None:
        values: dict[str, Any] = {"status": "queued"}
        if next_attempt_at is not None:
            values["next_attempt_at"] = next_attempt_at
        self._update_scan(scan_id, **values)

    def next_ready_at(self) -> str | None:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT MIN(next_attempt_at) AS next_at
                FROM scans
                WHERE status IN ('queued', 'waiting_vt')
                  AND next_attempt_at IS NOT NULL
                """
            ).fetchone()
        return row["next_at"] if row and row["next_at"] else None

    def count_waiting_before(self, scan_id: str) -> int:
        scan = self.get_scan(scan_id)
        if scan is None:
            return 0
        with self._lock:
            row = self._conn.execute(
                """
                SELECT COUNT(*) AS count
                FROM scans
                WHERE status IN ('queued', 'scanning', 'waiting_vt')
                  AND created_at < ?
                """,
                (scan.created_at,),
            ).fetchone()
        return int(row["count"])

    def stale_unpaid_scans(self, cutoff_iso: str) -> list[Scan]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT *
                FROM scans
                WHERE status='awaiting_payment'
                  AND created_at < ?
                """,
                (cutoff_iso,),
            ).fetchall()
        return [scan for scan in (self._row_to_scan(row) for row in rows) if scan is not None]

    def record_vt_request(self, endpoint: str) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO vt_requests (endpoint, created_at) VALUES (?, ?)",
                (endpoint, iso_now()),
            )

    def count_vt_requests_since(self, since_iso: str) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS count FROM vt_requests WHERE created_at >= ?",
                (since_iso,),
            ).fetchone()
        return int(row["count"])

    def oldest_vt_request_since(self, since_iso: str) -> str | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT MIN(created_at) AS created_at FROM vt_requests WHERE created_at >= ?",
                (since_iso,),
            ).fetchone()
        return row["created_at"] if row and row["created_at"] else None

    def prune_old_vt_requests(self, cutoff_iso: str) -> None:
        with self._lock, self._conn:
            self._conn.execute("DELETE FROM vt_requests WHERE created_at < ?", (cutoff_iso,))

    def _scrub_legacy_file_metadata_locked(self) -> bool:
        updates = [
            self._conn.execute(
                """
                UPDATE scans
                SET original_file_name='',
                    mime_type=NULL,
                    file_unique_id=NULL,
                    result_json=NULL,
                    vt_permalink=NULL
                WHERE original_file_name <> ''
                   OR mime_type IS NOT NULL
                   OR file_unique_id IS NOT NULL
                   OR result_json IS NOT NULL
                   OR vt_permalink IS NOT NULL
                """
            ),
            self._conn.execute(
                """
                UPDATE scans
                SET file_id='',
                    source_url='',
                    local_path=''
                WHERE status IN ('complete', 'expired', 'failed')
                  AND (file_id <> '' OR source_url <> '' OR local_path <> '')
                """
            ),
        ]
        return any(update.rowcount > 0 for update in updates)

    def _checkpoint_wal(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")

    def _compact_after_privacy_scrub(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            self._conn.execute("VACUUM")

    @staticmethod
    def _stats_filter(
        user_alias: str,
        *,
        since_iso: str | None,
        time_column: str,
        excluded_user_ids: set[int],
    ) -> tuple[str, list[Any]]:
        clauses = ["1=1"]
        params: list[Any] = []
        if since_iso is not None:
            clauses.append(f"{time_column} >= ?")
            params.append(since_iso)
        if excluded_user_ids:
            placeholders = ",".join("?" for _ in excluded_user_ids)
            clauses.append(f"{user_alias}.user_id NOT IN ({placeholders})")
            params.extend(sorted(excluded_user_ids))
        return " AND ".join(clauses), params

    def _update_scan(self, scan_id: str, **values: Any) -> None:
        if not values:
            return
        values["updated_at"] = iso_now()
        assignments = ", ".join(f"{key}=?" for key in values)
        params = [*values.values(), scan_id]
        with self._lock, self._conn:
            self._conn.execute(f"UPDATE scans SET {assignments} WHERE id=?", params)

    def create_verification_report(self, scan: Scan, result: dict[str, Any]) -> None:
        sha256 = str(result.get("sha256") or scan.sha256 or "").lower()
        if len(sha256) != 64 or any(char not in "0123456789abcdef" for char in sha256):
            raise ValueError("verification reports require a SHA-256 hash")
        stats = result.get("stats") or {}
        link_safety = result.get("link_safety") or {}
        report = {
            "engine": str(result.get("engine") or "SecurePDF local scanner"),
            "verdict": str(result.get("verdict") or "Scan complete"),
            "summary": str(scan.result_summary or "Scan complete"),
            "stats": {
                "malicious": int(stats.get("malicious") or 0),
                "suspicious": int(stats.get("suspicious") or 0),
                "unverified": int(stats.get("undetected") or 0),
                "link_critical": int(link_safety.get("critical") or 0),
                "link_warnings": int(link_safety.get("warnings") or 0),
            },
            "findings": [str(item)[:220] for item in (result.get("flagged") or [])[:8]],
            "coverage": [str(item)[:220] for item in (result.get("unverified") or [])[:6]],
        }
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO verification_reports (scan_id, sha256, file_size, report_json, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (scan.id, sha256, scan.file_size, json.dumps(report, separators=(",", ":")), iso_now()),
            )

    def get_verification_report(self, scan_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT scan_id, sha256, file_size, report_json, created_at FROM verification_reports WHERE scan_id=?",
                (scan_id,),
            ).fetchone()
        if row is None:
            return None
        try:
            report = json.loads(str(row["report_json"]))
        except json.JSONDecodeError:
            return None
        report.update(
            {
                "scan_id": str(row["scan_id"]),
                "sha256": str(row["sha256"]),
                "file_size": int(row["file_size"]),
                "created_at": str(row["created_at"]),
            }
        )
        return report

    def _ensure_column_locked(self, table: str, column: str, declaration: str) -> None:
        columns = {str(row["name"]) for row in self._conn.execute(f"PRAGMA table_info({table})")}
        if column not in columns:
            self._conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {declaration}")

    @staticmethod
    def _row_to_scan(row: sqlite3.Row | None) -> Scan | None:
        if row is None:
            return None
        return Scan(**dict(row))
