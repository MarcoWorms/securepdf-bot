from __future__ import annotations

import os
import tempfile
from unittest.mock import patch
import unittest
from pathlib import Path

from securepdf_bot.config import Config
from securepdf_bot.db import Database
from securepdf_bot.pricing import active_products, products

try:
    from securepdf_bot.bot import SecurePDFBot
except ModuleNotFoundError:
    SecurePDFBot = None  # type: ignore[assignment]


def make_config(tmp: str) -> Config:
    data_dir = Path(tmp)
    return Config(
        telegram_bot_token="token",
        admin_user_ids=frozenset({9001, 9002}),
        data_dir=data_dir,
        database_path=data_dir / "db.sqlite3",
        spool_dir=data_dir / "spool",
        lifetime_price_stars=1000,
        free_scans_per_day=3,
        scan_price_stars=25,
        free_scans_per_month=3,
        small_pack_price_stars=100,
        small_pack_scan_credits=5,
        power_pack_price_stars=300,
        power_pack_scan_credits=20,
        monthly_pass_price_stars=999,
        monthly_pass_scan_credits=100,
        max_telegram_file_bytes=20 * 1024 * 1024,
        max_scan_file_bytes=32 * 1024 * 1024,
        unpaid_scan_ttl_hours=24,
        log_level=20,
    )


class PricingTest(unittest.TestCase):
    def test_only_active_product_is_lifetime_unlimited(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            product_map = active_products(make_config(tmp))
        self.assertEqual(set(product_map), {"lifetime"})
        self.assertEqual(product_map["lifetime"].price_stars, 1000)
        self.assertEqual(product_map["lifetime"].kind, "lifetime")
        self.assertEqual(product_map["lifetime"].scan_credits, 0)

    def test_legacy_products_remain_decodable_for_paid_invoice_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            product_map = products(make_config(tmp))
        self.assertIn("scan1", product_map)
        self.assertIn("pack5", product_map)
        self.assertIn("pack20", product_map)
        self.assertIn("month100", product_map)

    def test_plans_menu_only_sells_lifetime_unlimited(self) -> None:
        if SecurePDFBot is None:
            self.skipTest("aiohttp is not installed in this Python environment")
        with tempfile.TemporaryDirectory() as tmp:
            bot = SecurePDFBot(config=make_config(tmp), db=None, telegram=None, scanner=None)  # type: ignore[arg-type]
            markup = bot._plans_markup()
        buttons = [row[0]["text"] for row in markup["inline_keyboard"]]
        self.assertEqual(buttons[0], "♾️ Unlimited forever - 1000⭐")
        self.assertFalse(any("scan -" in button for button in buttons))
        self.assertFalse(any("Monthly" in button for button in buttons))
        admin_markup = bot._plans_markup(user_id=9001)
        self.assertNotIn("buy:lifetime", [
            button.get("callback_data")
            for row in admin_markup["inline_keyboard"]
            for button in row
        ])

    def test_onboarding_mentions_server_file_deletion(self) -> None:
        if SecurePDFBot is None:
            self.skipTest("aiohttp is not installed in this Python environment")
        with tempfile.TemporaryDirectory() as tmp:
            bot = SecurePDFBot(config=make_config(tmp), db=None, telegram=None, scanner=None)  # type: ignore[arg-type]
            text = bot._help_text()
        self.assertIn("🔒 PDFs are deleted from our server right after the scan result is sent.", text)

    def test_payment_needed_mentions_unpaid_file_deletion(self) -> None:
        if SecurePDFBot is None:
            self.skipTest("aiohttp is not installed in this Python environment")
        with tempfile.TemporaryDirectory() as tmp:
            bot = SecurePDFBot(config=make_config(tmp), db=None, telegram=None, scanner=None)  # type: ignore[arg-type]
            text = bot._payment_needed_text()
        self.assertIn("🔒 Unpaid PDFs expire and are deleted automatically.", text)
        self.assertIn("Unlimited scans forever: <b>1000 Stars</b>", text)
        self.assertIn("Free scans reset tomorrow.", text)

    def test_pricing_announcement_is_short_and_clear(self) -> None:
        if SecurePDFBot is None:
            self.skipTest("aiohttp is not installed in this Python environment")
        with tempfile.TemporaryDirectory() as tmp:
            bot = SecurePDFBot(config=make_config(tmp), db=None, telegram=None, scanner=None)  # type: ignore[arg-type]
            text = bot._price_announcement_text()
        self.assertIn("3 free scans every day", text)
        self.assertIn("Unlimited forever: 1000 Stars", text)
        self.assertIn("No subscription", text)

    def test_admins_are_opt_in(self) -> None:
        with patch.dict(os.environ, {"TELEGRAM_BOT_TOKEN": "test"}, clear=True):
            self.assertEqual(Config.from_env().admin_user_ids, frozenset())
            os.environ["ADMIN_USER_IDS"] = "9001, 9002,9001"
            self.assertEqual(Config.from_env().admin_user_ids, frozenset({9001, 9002}))
            for invalid in ["0", "-1", "alias", "9001,", "1_23"]:
                os.environ["ADMIN_USER_IDS"] = invalid
                with self.assertRaises(RuntimeError):
                    Config.from_env()

    def test_admin_identity_gate(self) -> None:
        if SecurePDFBot is None:
            self.skipTest("aiohttp is not installed in this Python environment")
        bot = SecurePDFBot(config=make_config("."), db=None, telegram=None, scanner=None)
        self.assertTrue(bot._is_admin_user({"id": 9001, "username": "test_admin"}))
        self.assertTrue(bot._is_admin_user({"id": 9002, "username": "other_admin"}))
        self.assertFalse(bot._is_admin_user({"id": 111, "username": "test_admin"}))

    def test_stats_text_is_short_and_excludes_admins(self) -> None:
        if SecurePDFBot is None:
            self.skipTest("aiohttp is not installed in this Python environment")
        with tempfile.TemporaryDirectory() as tmp:
            config = make_config(tmp)
            db = Database(config.database_path)
            db.init()
            db.upsert_user({"id": 123, "username": "customer", "first_name": "Customer", "last_name": None})
            db.upsert_user({"id": 9001, "username": "test_admin", "first_name": "Admin", "last_name": None})
            db.create_scan(
                scan_id="customer",
                user_id=123,
                chat_id=1,
                message_id=1,
                file_id="file",
                file_size=100,
                local_path="/tmp/customer.pdf",
                price_stars=25,
            )
            self.assertTrue(db.try_claim_free_scan(123, "customer", 3))
            db.create_scan(
                scan_id="admin",
                user_id=9001,
                chat_id=1,
                message_id=1,
                file_id="file",
                file_size=100,
                local_path="/tmp/admin.pdf",
                price_stars=25,
            )
            self.assertTrue(db.try_claim_free_scan(9001, "admin", 3))
            bot = SecurePDFBot(config=config, db=db, telegram=None, scanner=None)  # type: ignore[arg-type]
            text = bot._stats_text()
            db.close()
        self.assertLess(len(text), 600)
        self.assertIn("24h: users <b>1</b> | free <b>1</b> | paid <b>0</b>", text)
        self.assertIn("Life: users <b>1</b> | free <b>1</b> | paid <b>0</b>", text)


@unittest.skipIf(SecurePDFBot is None, "aiohttp is not installed in this Python environment")
class PaymentFlowTest(unittest.IsolatedAsyncioTestCase):
    class FakeTelegram:
        def __init__(self) -> None:
            self.messages: list[dict] = []
            self.invoices: list[dict] = []
            self.checkout_answers: list[dict] = []

        async def send_message(self, chat_id: int, text: str, **kwargs: object) -> None:
            self.messages.append({"chat_id": chat_id, "text": text, **kwargs})

        async def send_invoice(self, chat_id: int, **kwargs: object) -> None:
            self.invoices.append({"chat_id": chat_id, **kwargs})

        async def answer_pre_checkout_query(self, query_id: str, *, ok: bool, error_message: str | None = None) -> None:
            self.checkout_answers.append({"query_id": query_id, "ok": ok, "error_message": error_message})

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.config = make_config(self.tmp.name)
        self.db = Database(self.config.database_path)
        self.db.init()
        self.telegram = self.FakeTelegram()
        self.bot = SecurePDFBot(  # type: ignore[misc]
            config=self.config,
            db=self.db,
            telegram=self.telegram,
            scanner=None,
        )
        self.db.upsert_user({"id": 123, "username": "customer", "first_name": "Customer"})

    def tearDown(self) -> None:
        self.db.close()
        self.tmp.cleanup()

    def create_waiting_scan(self, scan_id: str) -> None:
        self.db.create_scan(
            scan_id=scan_id,
            user_id=123,
            chat_id=123,
            message_id=1,
            file_id="file",
            file_size=100,
            local_path=f"/tmp/{scan_id}.pdf",
            price_stars=0,
        )
        self.db.mark_awaiting_payment(scan_id)

    async def test_pre_checkout_only_accepts_exact_lifetime_invoice(self) -> None:
        await self.bot._handle_pre_checkout({
            "id": "valid",
            "from": {"id": 123},
            "invoice_payload": "product:lifetime:123:nonce",
            "currency": "XTR",
            "total_amount": 1000,
        })
        await self.bot._handle_pre_checkout({
            "id": "legacy",
            "from": {"id": 123},
            "invoice_payload": "product:pack5:123:nonce",
            "currency": "XTR",
            "total_amount": 100,
        })
        await self.bot._handle_pre_checkout({
            "id": "wrong-amount",
            "from": {"id": 123},
            "invoice_payload": "product:lifetime:123:nonce",
            "currency": "XTR",
            "total_amount": 999,
        })
        self.assertEqual([answer["ok"] for answer in self.telegram.checkout_answers], [True, False, False])

    async def test_successful_lifetime_payment_queues_every_pending_scan(self) -> None:
        self.create_waiting_scan("first")
        self.create_waiting_scan("second")
        payment = {
            "invoice_payload": "product:lifetime:123:nonce",
            "telegram_payment_charge_id": "charge",
            "currency": "XTR",
            "total_amount": 1000,
        }
        await self.bot._handle_product_payment(
            {"from": {"id": 123}, "chat": {"id": 123}, "message_id": 10},
            payment,
        )
        self.assertTrue(self.db.has_lifetime_access(123))
        self.assertEqual(self.db.get_scan("first").status, "queued")  # type: ignore[union-attr]
        self.assertEqual(self.db.get_scan("second").status, "queued")  # type: ignore[union-attr]
        stats = self.db.usage_stats(since_iso=None, excluded_user_ids=set())
        self.assertEqual(stats["paid_scans"], 2)
        self.assertIn("Started 2 pending scan(s)", self.telegram.messages[-1]["text"])

    async def test_mismatched_successful_payment_does_not_grant_access(self) -> None:
        await self.bot._handle_product_payment(
            {"from": {"id": 123}, "chat": {"id": 123}, "message_id": 10},
            {
                "invoice_payload": "product:lifetime:123:nonce",
                "telegram_payment_charge_id": "bad-charge",
                "currency": "XTR",
                "total_amount": 999,
            },
        )
        self.assertFalse(self.db.has_lifetime_access(123))
        self.assertIn("did not match", self.telegram.messages[-1]["text"])

    async def test_announcement_worker_delivers_once(self) -> None:
        self.assertEqual(
            self.db.seed_announcement("daily-free-lifetime-2026-08", excluded_user_ids=set()),
            1,
        )
        await self.bot._announcement_worker()
        await self.bot._announcement_worker()
        pricing_messages = [
            message for message in self.telegram.messages if "New SecurePDF pricing" in message["text"]
        ]
        self.assertEqual(len(pricing_messages), 1)
        self.assertEqual(
            self.db.announcement_delivery_counts("daily-free-lifetime-2026-08")["delivered"],
            1,
        )


if __name__ == "__main__":
    unittest.main()
