from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from securepdf_bot.db import Database


class EntitlementsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Database(Path(self.tmp.name) / "test.sqlite3")
        self.db.init()

    def tearDown(self) -> None:
        self.db.close()
        self.tmp.cleanup()

    def create_scan(self, scan_id: str, user_id: int = 42) -> None:
        self.db.create_scan(
            scan_id=scan_id,
            user_id=user_id,
            chat_id=1,
            message_id=1,
            file_id="file",
            file_size=100,
            local_path=f"/tmp/{scan_id}.pdf",
            price_stars=25,
        )

    def upsert_user(self, user_id: int, username: str) -> None:
        self.db.upsert_user({"id": user_id, "username": username, "first_name": username, "last_name": None})

    def test_three_free_scans_reset_each_utc_day(self) -> None:
        with patch("securepdf_bot.db.utc_day_key", return_value="2026-08-06"):
            for index in range(3):
                scan_id = f"free{index}"
                self.create_scan(scan_id)
                self.assertTrue(self.db.try_claim_free_scan(42, scan_id, 3))
            self.create_scan("free3")
            self.assertFalse(self.db.try_claim_free_scan(42, "free3", 3))
            self.assertEqual(self.db.user_balance(42, free_limit=3)["free_remaining"], 0)

        with patch("securepdf_bot.db.utc_day_key", return_value="2026-08-07"):
            self.create_scan("next-day")
            self.assertTrue(self.db.try_claim_free_scan(42, "next-day", 3))
            self.assertEqual(self.db.user_balance(42, free_limit=3)["free_remaining"], 2)

    def test_lifetime_payment_grants_permanent_access_and_tracks_paid_scans(self) -> None:
        self.upsert_user(42, "customer")
        self.assertTrue(
            self.db.record_product_payment(
                telegram_charge_id="lifetime-charge",
                user_id=42,
                product_id="lifetime",
                scans_granted=0,
                total_amount=1000,
                currency="XTR",
                raw={},
            )
        )
        self.assertTrue(self.db.grant_lifetime_access(42, payment_id="lifetime-charge"))
        self.assertTrue(self.db.has_lifetime_access(42))

        self.create_scan("lifetime")
        self.assertTrue(self.db.try_claim_lifetime_scan(42, "lifetime"))
        self.assertTrue(self.db.try_claim_lifetime_scan(42, "lifetime"))
        balance = self.db.user_balance(42, free_limit=3)
        self.assertTrue(balance["has_lifetime"])
        self.assertEqual(balance["free_remaining"], 3)
        stats = self.db.usage_stats(since_iso=None, excluded_user_ids=set())
        self.assertEqual(stats["paid_scans"], 1)

    def test_lifetime_access_requires_matching_recorded_payment(self) -> None:
        self.assertFalse(self.db.grant_lifetime_access(42, payment_id="missing"))
        self.assertFalse(self.db.has_lifetime_access(42))

    def test_announcement_delivery_is_seeded_claimed_and_delivered_once(self) -> None:
        self.upsert_user(42, "customer")
        self.upsert_user(43, "other")
        self.upsert_user(9001, "test_admin")
        announcement_id = "pricing-test"
        self.assertEqual(
            self.db.seed_announcement(announcement_id, excluded_user_ids={9001}),
            2,
        )
        first = self.db.claim_next_announcement(announcement_id)
        self.assertIn(first, {42, 43})
        assert first is not None
        self.db.mark_announcement_delivered(announcement_id, first)
        self.assertFalse(self.db.claim_user_announcement(announcement_id, first))
        second = ({42, 43} - {first}).pop()
        self.assertTrue(self.db.claim_user_announcement(announcement_id, second))
        self.db.release_announcement(announcement_id, second)
        self.assertTrue(self.db.claim_user_announcement(announcement_id, second))
        self.db.mark_announcement_delivered(announcement_id, second)
        self.assertEqual(
            self.db.announcement_delivery_counts(announcement_id),
            {"pending": 0, "sending": 0, "delivered": 2},
        )
        self.upsert_user(44, "joined-later")
        self.assertEqual(self.db.seed_announcement(announcement_id, excluded_user_ids={9001}), 0)
        self.assertEqual(
            self.db.announcement_delivery_counts(announcement_id),
            {"pending": 0, "sending": 0, "delivered": 2},
        )

    def test_prepaid_credits_are_consumed(self) -> None:
        self.create_scan("paid")
        self.db.grant_scan_credits(42, 5, payment_id="charge", reason="pack5")
        self.assertEqual(self.db.try_consume_paid_scan(42, "paid"), "credit")
        balance = self.db.user_balance(42, free_limit=3)
        self.assertEqual(balance["prepaid_credits"], 4)

    def test_referral_is_recorded_once_without_granting_a_scan(self) -> None:
        referrer_id = 42
        referred_id = 99
        self.upsert_user(referrer_id, "referrer")
        self.upsert_user(referred_id, "referred")

        self.assertTrue(
            self.db.record_referral_start(
                referrer_user_id=referrer_id,
                referred_user_id=referred_id,
            )
        )
        self.assertFalse(
            self.db.record_referral_start(
                referrer_user_id=referrer_id,
                referred_user_id=referred_id,
            )
        )
        self.assertFalse(
            self.db.record_referral_start(
                referrer_user_id=referrer_id,
                referred_user_id=referrer_id,
            )
        )

        balance = self.db.user_balance(referrer_id, free_limit=3)
        self.assertEqual(balance["bonus_credits"], 0)
        self.assertEqual(balance["prepaid_credits"], 0)

    def test_referral_requires_existing_referrer(self) -> None:
        self.upsert_user(99, "referred")
        self.assertFalse(
            self.db.record_referral_start(
                referrer_user_id=42,
                referred_user_id=99,
            )
        )

    def test_monthly_pass_is_used_before_prepaid_credits(self) -> None:
        self.create_scan("monthly")
        self.db.grant_scan_credits(42, 5, payment_id="charge1", reason="pack5")
        self.db.grant_monthly_pass(42, 100, payment_id="charge2")
        self.assertEqual(self.db.try_consume_paid_scan(42, "monthly"), "monthly")
        balance = self.db.user_balance(42, free_limit=3)
        self.assertEqual(balance["monthly_remaining"], 99)
        self.assertEqual(balance["prepaid_credits"], 5)

    def test_scan_creation_does_not_store_file_name_or_mime_metadata(self) -> None:
        self.create_scan("privacy")
        scan = self.db.get_scan("privacy")
        self.assertIsNotNone(scan)
        assert scan is not None
        self.assertEqual(scan.original_file_name, "")
        self.assertIsNone(scan.mime_type)
        self.assertIsNone(scan.file_unique_id)
        self.assertEqual(scan.file_size, 100)

    def test_completed_scan_scrubs_file_identifiers_and_result_json(self) -> None:
        self.create_scan("done")
        self.db.set_hash("done", "a" * 64)
        self.db.mark_complete(
            "done",
            summary="Clean PDF. 0 critical, 0 warning.",
            result={"file_name": "secret.pdf", "sha256": "a" * 64},
            permalink=None,
        )
        scan = self.db.get_scan("done")
        self.assertIsNotNone(scan)
        assert scan is not None
        self.assertEqual(scan.file_id, "")
        self.assertEqual(scan.local_path, "")
        self.assertEqual(scan.original_file_name, "")
        self.assertIsNone(scan.mime_type)
        self.assertIsNone(scan.file_unique_id)
        self.assertIsNone(scan.result_json)
        self.assertEqual(scan.sha256, "a" * 64)

    def test_init_scrubs_legacy_file_metadata(self) -> None:
        self.create_scan("legacy")
        with self.db._lock, self.db._conn:  # noqa: SLF001
            self.db._conn.execute(  # noqa: SLF001
                """
                UPDATE scans
                SET original_file_name='secret.pdf',
                    mime_type='application/pdf',
                    file_unique_id='unique',
                    result_json='{"file_name":"secret.pdf"}',
                    status='complete'
                WHERE id='legacy'
                """
            )
        self.db.close()
        self.db = Database(Path(self.tmp.name) / "test.sqlite3")
        self.db.init()
        scan = self.db.get_scan("legacy")
        self.assertIsNotNone(scan)
        assert scan is not None
        self.assertEqual(scan.original_file_name, "")
        self.assertIsNone(scan.mime_type)
        self.assertIsNone(scan.file_unique_id)
        self.assertIsNone(scan.result_json)
        self.assertEqual(scan.file_id, "")
        self.assertEqual(scan.local_path, "")

    def test_usage_stats_exclude_admins_and_count_free_and_paid_scans(self) -> None:
        customer_id = 123
        admin_id = 9001
        self.upsert_user(customer_id, "customer")
        self.upsert_user(admin_id, "test_admin")

        self.create_scan("customer_free", user_id=customer_id)
        self.assertTrue(self.db.try_claim_free_scan(customer_id, "customer_free", 3))

        self.create_scan("customer_credit", user_id=customer_id)
        self.db.grant_scan_credits(customer_id, 1, payment_id="pack", reason="pack5")
        self.assertEqual(self.db.try_consume_paid_scan(customer_id, "customer_credit"), "credit")

        self.create_scan("customer_single", user_id=customer_id)
        self.assertTrue(
            self.db.record_payment(
                telegram_charge_id="single",
                user_id=customer_id,
                scan_id="customer_single",
                total_amount=25,
                currency="XTR",
                raw={},
            )
        )

        self.assertTrue(
            self.db.record_referral_start(
                referrer_user_id=customer_id,
                referred_user_id=456,
            )
        )

        self.create_scan("admin_free", user_id=admin_id)
        self.assertTrue(self.db.try_claim_free_scan(admin_id, "admin_free", 3))

        stats = self.db.usage_stats(since_iso=None, excluded_user_ids={admin_id, 9002})
        self.assertEqual(stats["unique_users"], 1)
        self.assertEqual(stats["free_scans"], 1)
        self.assertEqual(stats["paid_scans"], 2)


if __name__ == "__main__":
    unittest.main()
