from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path
from typing import Any

import aiohttp

LOG = logging.getLogger(__name__)


class TelegramAPIError(RuntimeError):
    def __init__(self, method: str, description: str, error_code: int | None = None):
        self.method = method
        self.description = description
        self.error_code = error_code
        super().__init__(f"Telegram {method} failed: {description}")


class TelegramClient:
    def __init__(self, token: str, session: aiohttp.ClientSession):
        self.token = token
        self.session = session
        self.api_base = f"https://api.telegram.org/bot{token}"
        self.file_base = f"https://api.telegram.org/file/bot{token}"

    async def call(self, method: str, payload: dict[str, Any] | None = None) -> Any:
        url = f"{self.api_base}/{method}"
        async with self.session.post(url, json=payload or {}) as response:
            body = await response.text()
        try:
            data = json.loads(body)
        except json.JSONDecodeError as exc:
            raise TelegramAPIError(method, f"non-JSON response: HTTP {response.status}") from exc
        if not data.get("ok"):
            raise TelegramAPIError(method, data.get("description", "unknown error"), data.get("error_code"))
        return data.get("result")

    async def get_updates(self, *, offset: int | None, timeout: int = 50) -> list[dict[str, Any]]:
        payload: dict[str, Any] = {
            "timeout": timeout,
            "allowed_updates": [
                "message",
                "pre_checkout_query",
                "callback_query",
            ],
        }
        if offset is not None:
            payload["offset"] = offset
        return await self.call("getUpdates", payload)

    async def get_me(self) -> dict[str, Any]:
        return await self.call("getMe")

    async def delete_webhook(self, *, drop_pending_updates: bool = False) -> Any:
        return await self.call("deleteWebhook", {"drop_pending_updates": drop_pending_updates})

    async def set_my_commands(self, commands: list[dict[str, str]]) -> Any:
        return await self.call("setMyCommands", {"commands": commands})

    async def send_message(
        self,
        chat_id: int,
        text: str,
        *,
        reply_to_message_id: int | None = None,
        parse_mode: str | None = None,
        disable_web_page_preview: bool = True,
        reply_markup: dict[str, Any] | None = None,
    ) -> Any:
        payload: dict[str, Any] = {
            "chat_id": chat_id,
            "text": text,
            "disable_web_page_preview": disable_web_page_preview,
        }
        if reply_to_message_id is not None:
            payload["reply_parameters"] = {"message_id": reply_to_message_id, "allow_sending_without_reply": True}
        if parse_mode is not None:
            payload["parse_mode"] = parse_mode
        if reply_markup is not None:
            payload["reply_markup"] = reply_markup
        return await self.call("sendMessage", payload)

    async def send_invoice(
        self,
        chat_id: int,
        *,
        title: str,
        description: str,
        payload: str,
        price_stars: int,
        reply_to_message_id: int | None = None,
    ) -> Any:
        invoice_payload: dict[str, Any] = {
            "chat_id": chat_id,
            "title": title,
            "description": description,
            "payload": payload,
            "currency": "XTR",
            "prices": [{"label": title, "amount": price_stars}],
            "protect_content": True,
        }
        if reply_to_message_id is not None:
            invoice_payload["reply_parameters"] = {
                "message_id": reply_to_message_id,
                "allow_sending_without_reply": True,
            }
        try:
            return await self.call("sendInvoice", invoice_payload)
        except TelegramAPIError as exc:
            if "provider_token" not in exc.description:
                raise
            invoice_payload["provider_token"] = ""
            return await self.call("sendInvoice", invoice_payload)

    async def answer_pre_checkout_query(self, query_id: str, *, ok: bool, error_message: str | None = None) -> Any:
        payload: dict[str, Any] = {"pre_checkout_query_id": query_id, "ok": ok}
        if not ok and error_message:
            payload["error_message"] = error_message
        return await self.call("answerPreCheckoutQuery", payload)

    async def answer_callback_query(self, query_id: str, *, text: str | None = None) -> Any:
        payload: dict[str, Any] = {"callback_query_id": query_id}
        if text:
            payload["text"] = text
        return await self.call("answerCallbackQuery", payload)

    async def get_file(self, file_id: str) -> dict[str, Any]:
        return await self.call("getFile", {"file_id": file_id})

    async def download_file(self, file_path: str, destination: Path) -> None:
        destination.parent.mkdir(parents=True, exist_ok=True)
        url = f"{self.file_base}/{file_path}"
        last_error: Exception | None = None
        for attempt in range(3):
            try:
                async with self.session.get(url) as response:
                    response.raise_for_status()
                    with destination.open("wb") as handle:
                        async for chunk in response.content.iter_chunked(1024 * 1024):
                            handle.write(chunk)
                return
            except Exception as exc:  # noqa: BLE001
                last_error = exc
                LOG.warning("Telegram download failed on attempt %s: %s", attempt + 1, exc)
                await asyncio.sleep(2**attempt)
        if last_error:
            raise last_error
