from __future__ import annotations

import asyncio
import logging
import os
import re
import signal
import uuid
from datetime import timedelta
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlencode, urlsplit

import aiohttp

from .config import Config
from .clamav import ClamAVClient
from .db import Database, Scan
from .local_scan import LocalPDFScanner, ScanResult, render_result_message, sha256_file
from .pricing import Product, active_product_for_id, active_products, product_for_id
from .remote_pdf import RemotePDFError, download_pdf_url, probe_pdf_url
from .telegram import TelegramAPIError, TelegramClient
from .timeutil import parse_iso, seconds_until, utc_now
from .web import VerificationSite, run_site

LOG = logging.getLogger(__name__)
REFERRAL_ALPHABET = "0123456789abcdefghijklmnopqrstuvwxyz"
PRICING_ANNOUNCEMENT_ID = "daily-free-lifetime-2026-08"


class SecurePDFBot:
    def __init__(
        self,
        *,
        config: Config,
        db: Database,
        telegram: TelegramClient,
        scanner: LocalPDFScanner,
    ):
        self.config = config
        self._username = ""
        self.db = db
        self.telegram = telegram
        self.scanner = scanner
        self._stop = asyncio.Event()
        self._offset: int | None = None
        self._display_names: dict[str, str] = {}

    def stop(self) -> None:
        self._stop.set()

    async def run(self) -> None:
        await self.telegram.delete_webhook(drop_pending_updates=False)
        me = await self.telegram.get_me()
        self._username = me["username"]
        await self._set_bot_commands()
        seeded = self.db.seed_announcement(
            PRICING_ANNOUNCEMENT_ID,
            excluded_user_ids=set(self.config.admin_user_ids),
        )
        LOG.info("Seeded pricing announcement for %s existing users", seeded)
        LOG.info("SecurePDF bot started as @%s", me.get("username"))
        await asyncio.gather(
            self._poll_updates(),
            self._scan_worker(),
            self._cleanup_worker(),
            self._announcement_worker(),
        )

    async def _set_bot_commands(self) -> None:
        try:
            await self.telegram.set_my_commands(
                [
                    {"command": "start", "description": "Scan a PDF"},
                    {"command": "info", "description": "How the scan works"},
                    {"command": "plans", "description": "View pricing"},
                    {"command": "balance", "description": "Check scan balance"},
                ]
            )
        except TelegramAPIError:
            LOG.warning("Failed to set bot commands", exc_info=True)

    async def _poll_updates(self) -> None:
        while not self._stop.is_set():
            try:
                updates = await self.telegram.get_updates(offset=self._offset, timeout=50)
                for update in updates:
                    self._offset = int(update["update_id"]) + 1
                    await self._handle_update(update)
            except asyncio.CancelledError:
                raise
            except Exception:
                LOG.exception("Update polling failed")
                await asyncio.sleep(5)

    async def _handle_update(self, update: dict[str, Any]) -> None:
        if "callback_query" in update:
            query = update["callback_query"]
            user = query.get("from") or {}
            message = query.get("message") or {}
            chat_id = int((message.get("chat") or {}).get("id") or user.get("id") or 0)
            await self._maybe_send_price_announcement(user, chat_id)
            await self._handle_callback(query)
            return
        if "pre_checkout_query" in update:
            query = update["pre_checkout_query"]
            user = query.get("from") or {}
            await self._maybe_send_price_announcement(user, int(user.get("id") or 0))
            await self._handle_pre_checkout(query)
            return
        message = update.get("message")
        if not message:
            return
        user = message.get("from") or {}
        await self._maybe_send_price_announcement(user, int((message.get("chat") or {}).get("id") or 0))
        if "successful_payment" in message:
            await self._handle_successful_payment(message)
            return
        if "document" in message:
            await self._handle_document(message)
            return
        text = (message.get("text") or "").strip()
        if not text.startswith("/") and self._extract_single_url(text):
            await self._handle_remote_url(message)
            return
        text_parts = text.split(maxsplit=1)
        command = text_parts[0].split("@", 1)[0].lower() if text.startswith("/") else ""
        command_arg = text_parts[1].strip() if text.startswith("/") and len(text_parts) > 1 else ""
        if command in {"/start", "/help"}:
            user = message.get("from") or {}
            if user.get("id"):
                user_id = int(user["id"])
                is_new_user = not self.db.user_exists(user_id)
                self.db.upsert_user(user)
                referrer_id = self._referrer_id_from_start_arg(command_arg)
                if command == "/start" and is_new_user and referrer_id:
                    self.db.record_referral_start(
                        referrer_user_id=referrer_id,
                        referred_user_id=user_id,
                    )
            await self.telegram.send_message(
                message["chat"]["id"],
                self._help_text(),
                reply_to_message_id=message["message_id"],
                parse_mode="HTML",
                reply_markup=self._main_menu_markup(),
            )
        elif command == "/info":
            await self.telegram.send_message(
                message["chat"]["id"],
                self._scan_info_text(),
                reply_to_message_id=message["message_id"],
                parse_mode="HTML",
                reply_markup=self._main_menu_markup(),
            )
        elif command in {"/plans", "/buy"}:
            user = message.get("from") or {}
            if user.get("id"):
                self.db.upsert_user(user)
            await self._send_plan_menu(int(message["chat"]["id"]), int(user.get("id") or 0))
        elif command == "/balance":
            user = message.get("from") or {}
            if user.get("id"):
                self.db.upsert_user(user)
                await self._send_balance(int(message["chat"]["id"]), int(user["id"]))
        elif command == "/stats":
            user = message.get("from") or {}
            if not user.get("id"):
                return
            self.db.upsert_user(user)
            if not self._is_admin_user(user):
                await self.telegram.send_message(
                    message["chat"]["id"],
                    "Stats are admin-only.",
                    reply_to_message_id=message["message_id"],
                )
                return
            await self.telegram.send_message(
                message["chat"]["id"],
                self._stats_text(),
                reply_to_message_id=message["message_id"],
                parse_mode="HTML",
            )

    async def _handle_callback(self, query: dict[str, Any]) -> None:
        user = query.get("from") or {}
        if not user.get("id"):
            return
        user_id = int(user["id"])
        self.db.upsert_user(user)
        message = query.get("message") or {}
        chat_id = int((message.get("chat") or {}).get("id") or user_id)
        data = query.get("data") or ""

        await self.telegram.answer_callback_query(query["id"])
        if data == "plans":
            await self._send_plan_menu(chat_id, user_id)
            return
        if data == "balance":
            await self._send_balance(chat_id, user_id)
            return
        if data == "info":
            await self.telegram.send_message(
                chat_id,
                self._scan_info_text(),
                parse_mode="HTML",
                reply_markup=self._main_menu_markup(),
            )
            return
        if data.startswith("buy:single:"):
            await self.telegram.send_message(chat_id, "That option ended. Open /plans for the new pricing.")
            return
        if data.startswith("buy:"):
            product_id = data.split(":", 1)[1]
            product = active_product_for_id(self.config, product_id)
            if product is None:
                await self.telegram.send_message(chat_id, "That option ended. Open /plans for the new pricing.")
                return
            await self._send_product_invoice(chat_id, user_id, product)

    async def _handle_document(self, message: dict[str, Any]) -> None:
        user = message.get("from") or {}
        if not user.get("id"):
            return
        self.db.upsert_user(user)

        chat_id = int(message["chat"]["id"])
        message_id = int(message["message_id"])
        document = message["document"]
        file_name = document.get("file_name") or "document.pdf"
        mime_type = document.get("mime_type")
        file_size = int(document.get("file_size") or 0)

        if not self._looks_like_pdf(file_name, mime_type):
            await self.telegram.send_message(
                chat_id,
                "Send a PDF file.",
                reply_to_message_id=message_id,
            )
            return
        if file_size > self.config.max_telegram_file_bytes:
            await self.telegram.send_message(
                chat_id,
                (
                    "PDF too large.\n"
                    f"Limit: {self.config.max_telegram_file_bytes // (1024 * 1024)} MB"
                ),
                reply_to_message_id=message_id,
            )
            return
        if file_size > self.config.max_scan_file_bytes:
            await self.telegram.send_message(
                chat_id,
                (
                    "PDF too large for scanning.\n"
                    f"Limit: {self.config.max_scan_file_bytes // (1024 * 1024)} MB"
                ),
                reply_to_message_id=message_id,
            )
            return

        scan_id = uuid.uuid4().hex
        safe_name = f"{scan_id}.pdf"
        local_path = self.config.spool_dir / safe_name

        scan = self.db.create_scan(
            scan_id=scan_id,
            user_id=int(user["id"]),
            chat_id=chat_id,
            message_id=message_id,
            file_id=document["file_id"],
            file_size=file_size,
            local_path=str(local_path),
            price_stars=0,
        )
        self._display_names[scan.id] = self._safe_display_name(file_name)
        await self._authorize_scan(scan.id, user, chat_id, message_id)

    async def _handle_remote_url(self, message: dict[str, Any]) -> None:
        user = message.get("from") or {}
        if not user.get("id"):
            return
        self.db.upsert_user(user)
        chat_id = int(message["chat"]["id"])
        message_id = int(message["message_id"])
        url = self._extract_single_url(str(message.get("text") or ""))
        if not url:
            return
        try:
            probe = await probe_pdf_url(
                self.telegram.session,
                url,
                max_bytes=self.config.max_scan_file_bytes,
            )
        except RemotePDFError as exc:
            await self.telegram.send_message(chat_id, str(exc), reply_to_message_id=message_id)
            return
        scan_id = uuid.uuid4().hex
        self.db.create_scan(
            scan_id=scan_id,
            user_id=int(user["id"]),
            chat_id=chat_id,
            message_id=message_id,
            file_id="",
            source_url=probe.url,
            file_size=probe.file_size,
            local_path=str(self.config.spool_dir / f"{scan_id}.pdf"),
            price_stars=0,
        )
        self._display_names[scan_id] = self._safe_display_name(Path(urlsplit(probe.url).path).name or "PDF link")
        await self._authorize_scan(scan_id, user, chat_id, message_id)

    async def _authorize_scan(
        self,
        scan_id: str,
        user: dict[str, Any],
        chat_id: int,
        message_id: int,
    ) -> None:

        if self._is_admin_user(user):
            self.db.mark_queued(scan_id)
            await self._send_queue_message(scan_id, chat_id, message_id, source="admin")
            return

        if self.db.try_claim_lifetime_scan(int(user["id"]), scan_id):
            self.db.mark_queued(scan_id)
            await self._send_queue_message(scan_id, chat_id, message_id, source="lifetime")
            return

        if self.db.try_claim_free_scan(int(user["id"]), scan_id, self.config.free_scans_per_day):
            self.db.mark_queued(scan_id)
            await self._send_queue_message(scan_id, chat_id, message_id, source="free")
            return

        paid_source = self.db.try_consume_paid_scan(int(user["id"]), scan_id)
        if paid_source:
            self.db.mark_queued(scan_id)
            await self._send_queue_message(scan_id, chat_id, message_id, source=paid_source)
            return

        self.db.mark_awaiting_payment(scan_id)
        await self.telegram.send_message(
            chat_id,
            self._payment_needed_text(),
            reply_to_message_id=message_id,
            parse_mode="HTML",
            reply_markup=self._payment_options_markup(scan_id),
        )

    async def _handle_pre_checkout(self, query: dict[str, Any]) -> None:
        payload = query.get("invoice_payload") or ""
        ok = False
        error = "This invoice is no longer valid."
        if payload.startswith("scan:"):
            error = "Single scans are no longer sold. Open /plans for the new pricing."
        else:
            product = self._product_from_payload(payload, active_only=True)
            payer_id = int((query.get("from") or {}).get("id") or 0)
            payload_user_id = self._user_id_from_product_payload(payload)
            if (
                product
                and payload_user_id == payer_id
                and payer_id not in self.config.admin_user_ids
                and not self.db.has_lifetime_access(payer_id)
            ):
                if query.get("currency") == "XTR" and int(query.get("total_amount") or 0) == product.price_stars:
                    ok = True
                    error = None
                else:
                    error = "Unexpected payment amount."
            else:
                error = "This invoice expired or unlimited access is already active."
        try:
            await self.telegram.answer_pre_checkout_query(query["id"], ok=ok, error_message=error)
        except TelegramAPIError:
            LOG.exception("Failed to answer pre-checkout query")

    async def _handle_successful_payment(self, message: dict[str, Any]) -> None:
        payment = message["successful_payment"]
        payload = payment.get("invoice_payload") or ""
        chat_id = int(message["chat"]["id"])
        message_id = int(message["message_id"])
        if payload.startswith("product:"):
            await self._handle_product_payment(message, payment)
            return

        scan = self.db.get_scan_by_payload(payload)
        if scan is None:
            await self.telegram.send_message(
                chat_id,
                "Payment received, but the scan was not found. Send the PDF again.",
                reply_to_message_id=message_id,
            )
            return
        charge_id = payment.get("telegram_payment_charge_id")
        if not charge_id:
            await self.telegram.send_message(chat_id, "Payment received, but no charge id was provided.")
            return
        is_new = self.db.record_payment(
            telegram_charge_id=charge_id,
            user_id=scan.user_id,
            scan_id=scan.id,
            total_amount=int(payment.get("total_amount") or 0),
            currency=payment.get("currency") or "",
            raw=payment,
        )
        if is_new and scan.status == "awaiting_payment":
            self.db.mark_queued(scan.id)
        await self._send_queue_message(scan.id, chat_id, message_id, source="single")

    async def _handle_product_payment(self, message: dict[str, Any], payment: dict[str, Any]) -> None:
        payload = payment.get("invoice_payload") or ""
        product = self._product_from_payload(payload, active_only=False)
        payload_user_id = self._user_id_from_product_payload(payload)
        user_id = int(((message.get("from") or {}).get("id")) or payload_user_id or 0)
        chat_id = int(message["chat"]["id"])
        message_id = int(message["message_id"])
        charge_id = payment.get("telegram_payment_charge_id")
        if product is None or not charge_id or not user_id:
            await self.telegram.send_message(chat_id, "Payment received, but the plan was not found.")
            return
        if (
            payload_user_id != user_id
            or payment.get("currency") != "XTR"
            or int(payment.get("total_amount") or 0) != product.price_stars
        ):
            LOG.error("Rejected mismatched successful payment payload")
            await self.telegram.send_message(
                chat_id,
                "Payment details did not match the invoice. Contact payment support.",
                reply_to_message_id=message_id,
            )
            return

        is_new = self.db.record_product_payment(
            telegram_charge_id=charge_id,
            user_id=user_id,
            product_id=product.id,
            scans_granted=product.scan_credits,
            total_amount=int(payment.get("total_amount") or 0),
            currency=payment.get("currency") or "",
            raw=payment,
        )
        if product.kind == "lifetime":
            if not self.db.grant_lifetime_access(user_id, payment_id=charge_id):
                LOG.error("Could not grant lifetime access for payment %s", charge_id)
                await self.telegram.send_message(
                    chat_id,
                    "Payment received, but access could not be activated. Contact payment support.",
                    reply_to_message_id=message_id,
                )
                return
        elif is_new:
            if product.kind == "monthly":
                self.db.grant_monthly_pass(user_id, product.scan_credits, payment_id=charge_id)
            else:
                self.db.grant_scan_credits(user_id, product.scan_credits, payment_id=charge_id, reason=product.id)

        queued = await self._queue_pending_paid_scans(user_id, unlimited=product.kind == "lifetime")
        await self.telegram.send_message(
            chat_id,
            self._product_payment_success_text(product, queued),
            reply_to_message_id=message_id,
            reply_markup=self._main_menu_markup(),
        )

    async def _queue_pending_paid_scans(self, user_id: int, *, unlimited: bool = False) -> int:
        queued = 0
        for pending in self.db.pending_awaiting_payment_scans(user_id):
            source = "lifetime" if unlimited and self.db.try_claim_lifetime_scan(user_id, pending.id) else None
            if not source:
                source = self.db.try_consume_paid_scan(user_id, pending.id)
            if not source:
                break
            self.db.mark_queued(pending.id)
            queued += 1
            await self._send_queue_message(pending.id, pending.chat_id, pending.message_id, source=source)
        return queued

    async def _send_queue_message(self, scan_id: str, chat_id: int, message_id: int, *, source: str) -> None:
        ahead = self.db.count_waiting_before(scan_id)
        prefix = {
            "admin": "🛠 Admin scan.",
            "lifetime": "♾️ Unlimited access.",
            "free": "🎁 Free scan used.",
            "bonus": "🎁 Bonus scan used.",
            "single": "✅ Paid.",
            "credit": "⭐ Scan credit used.",
            "monthly": "🌙 Monthly pass used.",
        }.get(source, "✅ Scan accepted.")
        if ahead <= 0:
            detail = "Scanning now."
        else:
            detail = f"Queued: {ahead} scan(s) ahead."
        await self.telegram.send_message(chat_id, f"{prefix} {detail}", reply_to_message_id=message_id)

    async def _scan_worker(self) -> None:
        while not self._stop.is_set():
            scan = self.db.claim_next_ready_scan()
            if scan is None:
                next_at = self.db.next_ready_at()
                if next_at:
                    target = parse_iso(next_at)
                    wait_seconds = seconds_until(target) if target else 3
                    await asyncio.sleep(min(15, max(1, wait_seconds)))
                else:
                    await asyncio.sleep(3)
                continue
            try:
                await self._process_scan(scan)
            except Exception as exc:  # noqa: BLE001
                LOG.exception("Scan %s failed", scan.id)
                self.db.mark_failed(scan.id, str(exc)[:500])
                await self.telegram.send_message(
                    scan.chat_id,
                    "Scan failed. Try again.",
                )
                self._delete_local(scan.local_path)

    async def _process_scan(self, scan: Scan) -> None:
        path = Path(scan.local_path)
        if not path.exists():
            if scan.source_url:
                try:
                    size = await download_pdf_url(
                        self.telegram.session,
                        scan.source_url,
                        path,
                        max_bytes=self.config.max_scan_file_bytes,
                    )
                    self.db.set_file_size(scan.id, size)
                    scan = self.db.get_scan(scan.id) or scan
                except RemotePDFError as exc:
                    self.db.mark_failed(scan.id, f"remote_download_failed: {exc}")
                    await self.telegram.send_message(scan.chat_id, f"Link scan failed: {exc}")
                    self._delete_local(scan.local_path)
                    return
            elif not scan.file_id:
                self.db.mark_failed(scan.id, "telegram_file_id_missing")
                await self.telegram.send_message(scan.chat_id, "PDF expired. Send it again.")
                return
            else:
                try:
                    path.parent.mkdir(parents=True, exist_ok=True)
                    file_info = await self.telegram.get_file(scan.file_id)
                    await self.telegram.download_file(file_info["file_path"], path)
                except Exception:
                    LOG.exception("Failed to download Telegram file for scan %s", scan.id)
                    self.db.mark_failed(scan.id, "download_failed")
                    await self.telegram.send_message(scan.chat_id, "Download failed. Send the PDF again.")
                    self._delete_local(scan.local_path)
                    return

        sha256 = scan.sha256
        if not sha256:
            sha256 = await sha256_file(path)
            self.db.set_hash(scan.id, sha256)

        await self.telegram.send_message(scan.chat_id, "Scanning...")
        display_name = self._display_names.get(scan.id, "PDF file")
        result = await asyncio.to_thread(
            self.scanner.scan,
            path,
            file_name=display_name,
            sha256=sha256,
        )
        await self._complete_scan(scan, result, display_name)

    async def _complete_scan(self, scan: Scan, result: ScanResult, display_name: str) -> None:
        self.db.mark_complete(scan.id, summary=result.summary, result=result.result, permalink=result.permalink)
        completed_scan = self.db.get_scan(scan.id)
        if completed_scan is not None:
            self.db.create_verification_report(completed_scan, result.result)
        await self.telegram.send_message(
            scan.chat_id,
            render_result_message(result),
            parse_mode="HTML",
            reply_markup=self._scan_result_markup(scan.user_id, scan.id, display_name),
        )
        self._delete_local(scan.local_path)
        self._display_names.pop(scan.id, None)

    async def _cleanup_worker(self) -> None:
        while not self._stop.is_set():
            try:
                cutoff = (utc_now() - timedelta(hours=self.config.unpaid_scan_ttl_hours)).isoformat(timespec="seconds")
                for scan in self.db.stale_unpaid_scans(cutoff):
                    self.db.mark_expired(scan.id)
                    self._delete_local(scan.local_path)
                    await self.telegram.send_message(
                        scan.chat_id,
                        "Payment expired. PDF deleted from SecurePDF.",
                        parse_mode="HTML",
                    )
            except Exception:
                LOG.exception("Cleanup failed")
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=15 * 60)
            except asyncio.TimeoutError:
                pass

    async def _announcement_worker(self) -> None:
        while not self._stop.is_set():
            user_id = self.db.claim_next_announcement(PRICING_ANNOUNCEMENT_ID)
            if user_id is None:
                counts = self.db.announcement_delivery_counts(PRICING_ANNOUNCEMENT_ID)
                LOG.info("Pricing announcement delivery: %s", counts)
                return
            await self._deliver_price_announcement(user_id, user_id)
            await asyncio.sleep(0.2)

    async def _maybe_send_price_announcement(self, user: dict[str, Any], chat_id: int) -> None:
        try:
            user_id = int(user.get("id") or 0)
        except (TypeError, ValueError):
            return
        if not user_id or not chat_id or user_id in self.config.admin_user_ids:
            return
        if self.db.claim_user_announcement(PRICING_ANNOUNCEMENT_ID, user_id):
            await self._deliver_price_announcement(user_id, chat_id)

    async def _deliver_price_announcement(self, user_id: int, chat_id: int) -> None:
        try:
            await self.telegram.send_message(
                chat_id,
                self._price_announcement_text(),
                parse_mode="HTML",
                reply_markup=self._plans_markup(user_id=user_id),
            )
        except Exception:  # noqa: BLE001
            self.db.release_announcement(PRICING_ANNOUNCEMENT_ID, user_id)
            LOG.info("Could not deliver pricing announcement to user %s", user_id)
            return
        self.db.mark_announcement_delivered(PRICING_ANNOUNCEMENT_ID, user_id)

    @staticmethod
    def _looks_like_pdf(file_name: str, mime_type: str | None) -> bool:
        return file_name.lower().endswith(".pdf") or mime_type == "application/pdf"

    def _help_text(self) -> str:
        return (
            "🛡️ <b>SecurePDF</b>\n"
            "Send a PDF or a direct public PDF link before opening it.\n\n"
            "I check the PDF object graph, active behavior, embedded payloads, current malware signatures, and risky links.\n\n"
            "🔒 PDFs are deleted from our server right after the scan result is sent.\n\n"
            "🟢 Clean PDF\n"
            "🟡 Review PDF or links\n"
            "🟠 Could not fully verify\n"
            "🔴 Unsafe PDF or unsafe link request\n\n"
            f"🎁 {self.config.free_scans_per_day} free scans every day\n"
            f"♾️ Unlimited forever: {self.config.lifetime_price_stars} Stars, one time"
        )

    def _scan_info_text(self) -> str:
        return (
            "🔍 <b>What every SecurePDF scan checks</b>\n\n"
            "🧩 <b>PDF structure</b>\n"
            "The PDF object graph with qpdf, including object streams, indirect references, the catalog, page events, "
            "name trees, attachments, and chained actions. A separate canonical-name pass checks for parser evasions "
            "such as <code>/J#61vaScript</code> without treating keyword counts as malware.\n\n"
            "⚙️ <b>Active behavior</b>\n"
            "<code>/OpenAction</code>, <code>/AA</code>, JavaScript, <code>/Launch</code>, form submission, imported data, "
            "and remote-file actions. Automatic behavior is separated from normal user clicks. XFA form scripts, XFA "
            "submissions, RichMedia activation scripts, and their indirect payloads are inspected too.\n\n"
            "📦 <b>Embedded payloads</b>\n"
            "Attachments and RichMedia assets are decoded through bounded Flate, LZW, ASCIIHex, ASCII85, RunLength, "
            "predictor, and multi-filter chains. The scanner also checks hex, Base64, percent-encoded, and nul-padded "
            "variants for executables, scripts, Flash, shortcuts, archives, Office files, RTF, WebAssembly, and other "
            "active file types. An active stream that cannot be decoded produces orange, not a guessed malware label.\n\n"
            "🛡 <b>Local malware signatures</b>\n"
            "The complete PDF passes through current local ClamAV signatures. Known malware is red; heuristic or PUA "
            "matches are yellow; an unavailable or incomplete engine is orange.\n\n"
            "🔗 <b>Links and QR codes</b>\n"
            "URI actions, form targets, remote documents, visible text, JavaScript URLs, and QR codes are checked for "
            "dangerous schemes, misleading @ links, raw IPs, Unicode lookalike domains, shorteners, link hubs, brand-like "
            "domains, and executable downloads.\n\n"
            "🔑 A direct request for a seed phrase or private key is red. Wallet-connect or transaction-signing wording "
            "only adds context when a concrete risky link is already present. Crypto, airdrop, claim, reward, and urgency "
            "language do not trigger a warning by themselves.\n\n"
            "🔴 Known malware or high-confidence compromise\n"
            "🟡 Real active content or a concrete risky link\n"
            "🟠 Incomplete inspection\n"
            "🟢 No supported compromise signal found\n\n"
            "⚠️ Parser repair warnings, metadata, ordinary forms, filters, QR codes, object streams, incremental saves, "
            "and regular HTTPS links do not trigger a malware verdict by themselves.\n\n"
            "🔒 The scan runs on SecurePDF's server without third-party scanning APIs and deletes its copy after "
            "returning the result.\n\n"
            "No scanner can guarantee protection against every future PDF reader vulnerability. Use SecurePDF as a "
            "pre-opening triage step.\n\n"
            "Send a PDF or direct public PDF link to this chat.\n\n"
            "🎁 Three scans per day are free\n"
            "♾️ Unlimited access costs 1,000 Stars once"
        )

    async def _send_plan_menu(self, chat_id: int, user_id: int) -> None:
        await self.telegram.send_message(
            chat_id,
            self._plans_text(user_id),
            parse_mode="HTML",
            reply_markup=self._plans_markup(user_id=user_id),
        )

    async def _send_balance(self, chat_id: int, user_id: int) -> None:
        await self.telegram.send_message(
            chat_id,
            self._balance_text(user_id),
            parse_mode="HTML",
            reply_markup=self._main_menu_markup(),
        )

    async def _send_product_invoice(self, chat_id: int, user_id: int, product: Product) -> None:
        if product.kind == "lifetime" and (
            user_id in self.config.admin_user_ids or self.db.has_lifetime_access(user_id)
        ):
            await self.telegram.send_message(
                chat_id,
                "✅ Unlimited scans are already active on your account.",
                reply_markup=self._main_menu_markup(),
            )
            return
        payload = f"product:{product.id}:{user_id}:{uuid.uuid4().hex}"
        await self.telegram.send_invoice(
            chat_id,
            title=product.title,
            description=product.description,
            payload=payload,
            price_stars=product.price_stars,
        )

    def _payment_needed_text(self) -> str:
        return (
            f"🎁 <b>Today's {self.config.free_scans_per_day} free scans are used.</b>\n"
            "Free scans reset tomorrow.\n\n"
            f"♾️ Unlimited scans forever: <b>{self.config.lifetime_price_stars} Stars</b>\n"
            "One payment. No subscription.\n\n"
            "🔒 Unpaid PDFs expire and are deleted automatically."
        )

    def _price_announcement_text(self) -> str:
        return (
            "⭐ <b>New SecurePDF pricing</b>\n\n"
            f"🎁 <b>{self.config.free_scans_per_day} free scans every day</b>\n"
            f"♾️ <b>Unlimited forever: {self.config.lifetime_price_stars} Stars</b>\n\n"
            "One payment. No subscription.\n"
            "Existing scan credits and active monthly scans still work."
        )

    def _stats_text(self) -> str:
        now = utc_now()
        ranges = [
            ("24h", now - timedelta(days=1)),
            ("7d", now - timedelta(days=7)),
            ("30d", now - timedelta(days=30)),
            ("Life", None),
        ]
        lines = ["📊 <b>SecurePDF Stats</b>", "<i>Excludes admins</i>", ""]
        for label, since in ranges:
            since_iso = since.isoformat(timespec="seconds") if since else None
            stats = self.db.usage_stats(since_iso=since_iso, excluded_user_ids=set(self.config.admin_user_ids))
            lines.append(
                f"{label}: users <b>{stats['unique_users']}</b> | "
                f"free <b>{stats['free_scans']}</b> | paid <b>{stats['paid_scans']}</b>"
            )
        return "\n".join(lines)

    def _plans_text(self, user_id: int = 0) -> str:
        active = bool(
            user_id
            and (user_id in self.config.admin_user_ids or self.db.has_lifetime_access(user_id))
        )
        status = "\n\n✅ Unlimited access is active." if active else ""
        return (
            "⭐ <b>SecurePDF Pricing</b>\n\n"
            f"🎁 {self.config.free_scans_per_day} free scans every day\n"
            f"♾️ Unlimited scans forever: <b>{self.config.lifetime_price_stars} Stars</b>\n"
            f"One payment. No subscription.{status}"
        )

    def _balance_text(self, user_id: int) -> str:
        if user_id in self.config.admin_user_ids:
            return "📊 <b>Your scans</b>\n\n♾️ Unlimited access: <b>Active</b>"
        balance = self.db.user_balance(user_id, free_limit=self.config.free_scans_per_day)
        lines = ["📊 <b>Your scans</b>", ""]
        if balance["has_lifetime"]:
            lines.append("♾️ Unlimited access: <b>Active forever</b>")
        else:
            lines.append(f"🎁 Free today: <b>{balance['free_remaining']}</b> left")
        if balance["bonus_credits"]:
            lines.append(f"🎁 Previous bonus scans: <b>{balance['bonus_credits']}</b>")
        if balance["prepaid_credits"]:
            lines.append(f"⭐ Previous scan credits: <b>{balance['prepaid_credits']}</b>")
        if balance["monthly_remaining"]:
            lines.append(f"🌙 Previous monthly scans: <b>{balance['monthly_remaining']}</b> left")
        return "\n".join(lines)

    def _product_payment_success_text(self, product: Product, queued: int) -> str:
        if product.kind == "lifetime":
            added = "♾️ Unlimited scans are active forever"
        elif product.kind == "monthly":
            added = f"🌙 Monthly pass active: {product.scan_credits} scans this month"
        else:
            added = f"⭐ Added {product.scan_credits} scan credits"
        if queued:
            return f"✅ {product.title} paid.\n{added}\n\nStarted {queued} pending scan(s)."
        return f"✅ {product.title} paid.\n{added}"

    def _main_menu_markup(self) -> dict[str, Any]:
        return {
            "inline_keyboard": [
                [
                    {"text": "⭐ Pricing", "callback_data": "plans"},
                    {"text": "📊 Balance", "callback_data": "balance"},
                ],
                [
                    {"text": "ℹ️ Scan info", "callback_data": "info"},
                ]
            ]
        }

    def _payment_options_markup(self, scan_id: str) -> dict[str, Any]:
        del scan_id
        product = active_products(self.config)["lifetime"]
        return {
            "inline_keyboard": [
                [{"text": f"♾️ Unlimited forever - {product.price_stars}⭐", "callback_data": "buy:lifetime"}],
                [{"text": "📊 Balance", "callback_data": "balance"}],
                [{"text": "ℹ️ Scan info", "callback_data": "info"}],
            ]
        }

    def _plans_markup(self, *, user_id: int = 0) -> dict[str, Any]:
        product = active_products(self.config)["lifetime"]
        has_lifetime = bool(
            user_id
            and (user_id in self.config.admin_user_ids or self.db.has_lifetime_access(user_id))
        )
        rows = [
            *(
                [[{"text": f"♾️ Unlimited forever - {product.price_stars}⭐", "callback_data": "buy:lifetime"}]]
                if not has_lifetime
                else []
            ),
            [{"text": "📊 Balance", "callback_data": "balance"}],
            [{"text": "ℹ️ Scan info", "callback_data": "info"}],
        ]
        return {"inline_keyboard": rows}

    def _scan_result_markup(
        self,
        user_id: int,
        scan_id: str | None = None,
        display_name: str = "PDF file",
    ) -> dict[str, Any]:
        referral_link = self._referral_link(user_id)
        share_text = "Check PDFs for risks before opening them."
        query = urlencode({"url": referral_link, "text": share_text})
        rows = [
            *(
                [[{"text": "🔎 Verify file hash", "url": f"{self.config.public_base_url}/scan/{scan_id}#name={quote(display_name)}"}]]
                if scan_id and self.config.public_base_url
                else []
            ),
                [{"text": "📤 Share SecurePDF", "url": f"https://t.me/share/url?{query}"}],
                [{"text": "ℹ️ Scan info", "callback_data": "info"}],
        ]
        return {"inline_keyboard": rows}

    @staticmethod
    def _extract_single_url(text: str) -> str | None:
        urls = re.findall(r"https?://[^\s<>()\[\]{}]+", text, flags=re.IGNORECASE)
        if len(urls) != 1:
            return None
        return urls[0].rstrip(".,!?;:)")

    @staticmethod
    def _safe_display_name(value: str) -> str:
        return Path(value).name.replace("\x00", "")[:120] or "PDF file"

    def _product_from_payload(self, payload: str, *, active_only: bool) -> Product | None:
        parts = payload.split(":")
        if len(parts) != 4 or parts[0] != "product":
            return None
        if active_only:
            return active_product_for_id(self.config, parts[1])
        return product_for_id(self.config, parts[1])

    def _is_admin_user(self, user: dict[str, Any]) -> bool:
        try:
            return int(user.get("id") or 0) in self.config.admin_user_ids
        except (TypeError, ValueError):
            return False

    @staticmethod
    def _user_id_from_product_payload(payload: str) -> int:
        parts = payload.split(":")
        if len(parts) != 4 or parts[0] != "product":
            return 0
        try:
            return int(parts[2])
        except ValueError:
            return 0

    def _referral_link(self, user_id: int) -> str:
        return f"https://t.me/{self._username}?start={self._referral_start_param(user_id)}"

    @staticmethod
    def _referral_start_param(user_id: int) -> str:
        return "r" + _to_base36(max(0, int(user_id)))

    @staticmethod
    def _referrer_id_from_start_arg(arg: str) -> int:
        value = (arg or "").strip()
        if not value.startswith("r") or len(value) < 2:
            return 0
        return _from_base36(value[1:])

    @staticmethod
    def _delete_local(path: str) -> None:
        try:
            os.remove(path)
        except FileNotFoundError:
            return
        except OSError:
            LOG.warning("Failed to delete local file %s", path, exc_info=True)


def _to_base36(value: int) -> str:
    if value <= 0:
        return "0"
    digits: list[str] = []
    while value:
        value, remainder = divmod(value, 36)
        digits.append(REFERRAL_ALPHABET[remainder])
    return "".join(reversed(digits))


def _from_base36(value: str) -> int:
    if not value or any(char not in REFERRAL_ALPHABET for char in value.lower()):
        return 0
    try:
        return int(value, 36)
    except ValueError:
        return 0


async def async_main() -> None:
    config = Config.from_env()
    config.ensure_dirs()
    config.clear_spool_dir()
    logging.basicConfig(
        level=config.log_level,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    db = Database(config.database_path)
    db.init()

    timeout = aiohttp.ClientTimeout(total=120, connect=20, sock_read=120)
    async with aiohttp.ClientSession(timeout=timeout) as session:
        telegram = TelegramClient(config.telegram_bot_token, session)
        clamav_client = (
            ClamAVClient(
                config.clamav_host,
                port=config.clamav_port,
                timeout_seconds=config.clamav_timeout_seconds,
            )
            if config.clamav_host
            else None
        )
        scanner = LocalPDFScanner(
            clamav_client=clamav_client,
            require_qpdf=True,
            require_clamav=bool(config.clamav_host),
        )
        bot = SecurePDFBot(config=config, db=db, telegram=telegram, scanner=scanner)
        site = VerificationSite(config=config, db=db, session=session)

        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(sig, bot.stop)

        try:
            await asyncio.gather(
                bot.run(),
                run_site(site, host=config.web_host, port=config.web_port, stop_event=bot._stop),
            )
        finally:
            db.close()


def main() -> None:
    asyncio.run(async_main())
