from __future__ import annotations

import asyncio
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from securepdf_bot.bot import SecurePDFBot


class CleanupShutdownTest(unittest.IsolatedAsyncioTestCase):
    def make_bot(self):
        db = Mock()
        db.stale_unpaid_scans.return_value = []
        return SecurePDFBot(config=SimpleNamespace(unpaid_scan_ttl_hours=24), db=db,
                            telegram=None, scanner=None)

    async def test_idle_cleanup_wakes_when_stopped(self):
        bot = self.make_bot()
        task = asyncio.create_task(bot._cleanup_worker())
        await asyncio.sleep(0)
        self.assertEqual(bot.db.stale_unpaid_scans.call_count, 1)
        self.assertFalse(task.done())
        bot.stop()
        await asyncio.wait_for(task, timeout=1)

    async def test_normal_cleanup_keeps_fifteen_minute_cadence(self):
        bot = self.make_bot()
        timeouts = []

        async def controlled_wait(awaitable, timeout):
            timeouts.append(timeout)
            awaitable.close()
            if len(timeouts) == 1:
                raise asyncio.TimeoutError
            bot.stop()

        with patch('securepdf_bot.bot.asyncio.wait_for', controlled_wait):
            await bot._cleanup_worker()
        self.assertEqual(timeouts, [900, 900])
        self.assertEqual(bot.db.stale_unpaid_scans.call_count, 2)

    async def test_stop_finishes_active_cleanup_before_returning(self):
        bot = self.make_bot()
        bot.db.stale_unpaid_scans.return_value = [SimpleNamespace(id='synthetic', local_path='unused', chat_id=1)]
        started, finish = asyncio.Event(), asyncio.Event()
        delivered = []

        async def send_message(*args, **kwargs):
            started.set()
            await finish.wait()
            delivered.append(True)

        bot.telegram = SimpleNamespace(send_message=send_message)
        bot._delete_local = Mock()
        task = asyncio.create_task(bot._cleanup_worker())
        await asyncio.wait_for(started.wait(), timeout=1)
        bot.stop()
        await asyncio.sleep(0)
        self.assertFalse(task.done())
        self.assertEqual(delivered, [])
        finish.set()
        await asyncio.wait_for(task, timeout=1)
        self.assertEqual(delivered, [True])
        bot.db.mark_expired.assert_called_once_with('synthetic')

    async def test_stop_does_not_cancel_an_active_scan(self):
        bot = self.make_bot()
        scan = SimpleNamespace(id='synthetic')
        bot.db.claim_next_ready_scan.return_value = scan
        started, finish = asyncio.Event(), asyncio.Event()
        completed = []

        async def process_scan(value):
            started.set()
            await finish.wait()
            completed.append(value.id)

        bot._process_scan = process_scan
        task = asyncio.create_task(bot._scan_worker())
        await asyncio.wait_for(started.wait(), timeout=1)
        bot.stop()
        await asyncio.sleep(0)
        self.assertFalse(task.done())
        finish.set()
        await asyncio.wait_for(task, timeout=1)
        self.assertEqual(completed, ['synthetic'])
        bot.db.claim_next_ready_scan.assert_called_once()


if __name__ == '__main__':
    unittest.main()
