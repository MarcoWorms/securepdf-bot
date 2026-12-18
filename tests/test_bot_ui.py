from __future__ import annotations

import unittest
from importlib.util import find_spec
from pathlib import Path
from urllib.parse import parse_qs, urlsplit


def make_bot() -> SecurePDFBot:
    from securepdf_bot.bot import SecurePDFBot
    from securepdf_bot.config import Config

    data_dir = Path("/tmp/securepdf-test-ui")
    config = Config(
        telegram_bot_token="token",
        data_dir=data_dir,
        database_path=data_dir / "securepdf.sqlite3",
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
    bot = SecurePDFBot(config=config, db=None, telegram=None, scanner=None)  # type: ignore[arg-type]
    return bot


def callback_data(markup: dict) -> list[str]:
    return [
        button["callback_data"]
        for row in markup["inline_keyboard"]
        for button in row
        if "callback_data" in button
    ]


@unittest.skipUnless(find_spec("aiohttp"), "aiohttp is not installed")
class BotUITest(unittest.TestCase):
    def test_scan_info_text_explains_scan_and_limits(self) -> None:
        text = make_bot()._scan_info_text()
        self.assertLess(len(text), 4096)
        self.assertIn("PDF object graph with qpdf", text)
        self.assertIn("<code>/OpenAction</code>", text)
        self.assertIn("current local ClamAV signatures", text)
        self.assertIn("Incomplete inspection", text)
        self.assertIn("lookalike domains", text)
        self.assertIn("XFA form scripts", text)
        self.assertIn("RichMedia activation scripts", text)
        self.assertIn("LZW", text)
        self.assertIn("canonical-name pass", text)
        self.assertIn("Crypto, airdrop, claim, reward, and urgency language do not trigger a warning by themselves", text)
        self.assertIn("do not trigger a malware verdict by themselves", text)
        self.assertIn("deletes its copy after returning the result", text)
        self.assertIn("No scanner can guarantee", text)

    def test_help_text_has_no_referral_reward_copy(self) -> None:
        text = make_bot()._help_text()
        self.assertNotIn("Referral", text)
        self.assertNotIn("referral", text)
        self.assertNotIn("+1 scan", text)

    def test_info_button_is_in_user_menus(self) -> None:
        bot = make_bot()
        self.assertIn("info", callback_data(bot._main_menu_markup()))
        self.assertIn("info", callback_data(bot._plans_markup()))
        self.assertIn("info", callback_data(bot._payment_options_markup("scan-id")))

    def test_scan_result_markup_has_share_button(self) -> None:
        bot = make_bot()
        bot._username = "sample_test_bot"
        markup = bot._scan_result_markup(123)
        share_button = markup["inline_keyboard"][0][0]
        self.assertEqual(share_button["text"], "📤 Share SecurePDF")
        parsed = urlsplit(share_button["url"])
        self.assertEqual(f"{parsed.scheme}://{parsed.netloc}{parsed.path}", "https://t.me/share/url")
        query = parse_qs(parsed.query)
        self.assertEqual(query["url"], ["https://t.me/sample_test_bot?start=r3f"])
        self.assertEqual(bot._referrer_id_from_start_arg(urlsplit(query["url"][0]).query.split("=", 1)[1]), 123)
        self.assertEqual(query["text"], ["Check PDFs for risks before opening them."])

    def test_balance_copy_separates_bonus_and_paid_credits(self) -> None:
        class FakeDB:
            def user_balance(self, user_id: int, *, free_limit: int) -> dict:
                return {
                    "free_remaining": 2,
                    "bonus_credits": 1,
                    "prepaid_credits": 3,
                    "monthly_remaining": 4,
                    "has_lifetime": False,
                }

        bot = make_bot()
        bot.db = FakeDB()  # type: ignore[assignment]
        text = bot._balance_text(123)
        self.assertIn("Free today: <b>2</b>", text)
        self.assertIn("Previous bonus scans: <b>1</b>", text)
        self.assertIn("Previous scan credits: <b>3</b>", text)

    def test_lifetime_balance_is_unambiguous(self) -> None:
        class FakeDB:
            def user_balance(self, user_id: int, *, free_limit: int) -> dict:
                return {
                    "free_remaining": 0,
                    "bonus_credits": 0,
                    "prepaid_credits": 0,
                    "monthly_remaining": 0,
                    "has_lifetime": True,
                }

        bot = make_bot()
        bot.db = FakeDB()  # type: ignore[assignment]
        self.assertIn("Unlimited access: <b>Active forever</b>", bot._balance_text(123))


if __name__ == "__main__":
    unittest.main()
