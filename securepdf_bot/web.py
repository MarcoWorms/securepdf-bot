from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import logging
import os
import re
import signal
import sys
import time
import uuid
from ipaddress import ip_address
from pathlib import Path

import aiohttp
from aiohttp import web

from .config import Config
from .db import Database
from .local_scan import sha256_file
from .remote_pdf import RemotePDFError, download_pdf_url
from .web_store import WebStore

ASSETS = Path(__file__).parent / 'static'
ID = re.compile(r'^[a-f0-9]{32}$')
LOG = logging.getLogger(__name__)


@web.middleware
async def headers(request: web.Request, handler):
    try:
        response = await handler(request)
    except web.HTTPException as exc:
        response = web.json_response({'message': exc.text}, status=exc.status)
    except (RemotePDFError, ValueError, aiohttp.ClientError, asyncio.TimeoutError):
        response = web.json_response({'message': 'Could not read that PDF. Upload a file or try another direct link.'}, status=400)
    response.headers.update({
        'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer',
        'X-Robots-Tag': 'noindex, nofollow, noarchive', 'Cache-Control': 'no-store',
        'Content-Security-Policy': "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' blob:; worker-src 'self' blob:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    })
    return response


class VerificationSite:
    def __init__(self, *, config: Config, db: Database, session: aiohttp.ClientSession):
        self.config, self.db, self.session = config, db, session
        self.store = WebStore(config.data_dir / 'web-uploads')
        self.requests: dict[str, list[float]] = {}
        self.inflight = 0
        self.active_id: str | None = None
        self.process: asyncio.subprocess.Process | None = None
        self.scan_lock = asyncio.Lock()

    def app(self) -> web.Application:
        app = web.Application(client_max_size=self.config.max_scan_file_bytes + 16384, middlewares=[headers])
        app.router.add_get('/', self.page)
        app.router.add_get('/scan/{scan_id}', self.page)
        app.router.add_get('/api/config', self.settings)
        app.router.add_post('/api/scans', self.upload)
        app.router.add_get('/api/scan/{scan_id}', self.report)
        app.router.add_delete('/api/scan/{scan_id}', self.delete)
        app.router.add_get('/api/scan/{scan_id}/pdf', self.pdf)
        app.router.add_post('/api/scan/{scan_id}/verify-link', self.verify_link)
        app.router.add_static('/static/', ASSETS, show_index=False)
        app.cleanup_ctx.append(self.lifecycle)
        return app

    async def lifecycle(self, app):
        task = asyncio.create_task(self.worker())
        yield
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task
        self.store.conn.close()

    def scan_id(self, request):
        value = request.match_info['scan_id']
        if not ID.fullmatch(value):
            raise web.HTTPNotFound(text='Scan not found.')
        return value

    async def page(self, request):
        return web.FileResponse(ASSETS / 'index.html')

    async def settings(self, request):
        return web.json_response({'max_bytes': self.config.max_scan_file_bytes})

    def rate_limit(self, request):
        now = time.monotonic()
        self.requests = {key: [t for t in values if t > now - 600]
                         for key, values in self.requests.items() if values[-1] > now - 600}
        if len(self.requests) > 10000:
            raise web.HTTPServiceUnavailable(text='Busy right now. Please try again shortly.')
        key = self.client_ip(request)
        values = self.requests.setdefault(key, [])
        if len(values) >= 8:
            raise web.HTTPTooManyRequests(text='Please wait a few minutes before scanning again.')
        values.append(now)

    def client_ip(self, request):
        peer = request.remote or 'unknown'
        try:
            peer = str(ip_address(peer))
        except ValueError:
            pass
        if self.config.trusted_web_proxy_ip and peer == self.config.trusted_web_proxy_ip:
            # The private backend accepts forwarded identity from one local proxy.
            # That proxy must overwrite the header, rather than append client input.
            values = request.headers.getall('X-Forwarded-For', [])
            if len(values) != 1 or '%' in values[0]:
                raise web.HTTPBadRequest(text='Invalid proxy client address.')
            try:
                return str(ip_address(values[0]))
            except ValueError:
                raise web.HTTPBadRequest(text='Invalid proxy client address.') from None
        return peer

    def origin_check(self, request):
        from urllib.parse import urlsplit
        origin = request.headers.get('Origin')
        if origin and urlsplit(origin).netloc != request.host:
            raise web.HTTPForbidden(text='Open this page directly to continue.')

    async def upload(self, request):
        self.origin_check(request)
        self.rate_limit(request)
        usage, queued = self.store.usage()
        limit = self.config.max_scan_file_bytes
        if queued + self.inflight >= 16 or self.inflight >= 3:
            raise web.HTTPServiceUnavailable(text='The scan queue is full. Please try again shortly.')
        if usage + (self.inflight + 1) * limit > 5 * 1024**3:
            raise web.HTTPInsufficientStorage(text='Shared storage is full. Please try again later.')
        scan_id = uuid.uuid4().hex
        path = self.store.path(scan_id)
        self.inflight += 1
        committed = False
        try:
            async with asyncio.timeout(90):
                if request.content_type == 'application/json':
                    if request.content_length is None or request.content_length > 4096:
                        raise web.HTTPBadRequest(text='Send a direct PDF link.')
                    body = await request.json()
                    if body.get('retain') is not True:
                        raise web.HTTPBadRequest(text='Confirm sharing before uploading.')
                    size = await download_pdf_url(self.session, str(body.get('url', '')), path, max_bytes=limit)
                    from urllib.parse import unquote, urlsplit
                    name = unquote(urlsplit(str(body['url'])).path.rsplit('/', 1)[-1]) or 'document.pdf'
                else:
                    reader = await request.multipart()
                    consent = await reader.next()
                    if consent is None or consent.name != 'retain' or await consent.text() != 'true':
                        raise web.HTTPBadRequest(text='Confirm sharing before uploading.')
                    part = await reader.next()
                    if part is None or part.name != 'file' or not part.filename:
                        raise web.HTTPBadRequest(text='Choose a PDF file.')
                    name, size = part.filename, 0
                    with path.open('wb') as handle:
                        while chunk := await part.read_chunk(65536):
                            size += len(chunk)
                            if size > limit:
                                raise web.HTTPRequestEntityTooLarge(max_size=limit, actual_size=size)
                            handle.write(chunk)
                with path.open('rb') as handle:
                    if b'%PDF-' not in handle.read(1024):
                        raise web.HTTPBadRequest(text='This file is not a PDF.')
                name = ''.join(c for c in name.replace('\\', '/').rsplit('/', 1)[-1] if c.isprintable())[:160] or 'document.pdf'
                digest = await sha256_file(path)
                token = self.store.create(scan_id, name, size, digest)
                committed = True
                return web.json_response({'id': scan_id, 'delete_token': token, 'url': f'/scan/{scan_id}'}, status=202)
        finally:
            self.inflight -= 1
            if not committed:
                path.unlink(missing_ok=True)

    async def worker(self):
        while True:
            jobs = self.store.queued()
            if not jobs:
                await asyncio.sleep(1)
                continue
            scan_id = jobs[0]
            async with self.scan_lock:
                if not self.store.get(scan_id):
                    continue
                self.active_id = scan_id
                self.store.status(scan_id, 'scanning')
                try:
                    self.process = await asyncio.create_subprocess_exec(
                        sys.executable, '-m', 'securepdf_bot.web_scan', str(self.store.path(scan_id)),
                        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
                        start_new_session=True,
                    )
                    output, _ = await asyncio.wait_for(self.process.communicate(), 180)
                    if self.process.returncode:
                        raise RuntimeError('scanner process failed')
                    report = json.loads(output)
                    self.store.status(scan_id, 'complete', report)
                except asyncio.CancelledError:
                    raise
                except Exception:
                    self.store.status(scan_id, 'failed')
                    self.store.path(scan_id).unlink(missing_ok=True)
                    LOG.warning('Web scan %s could not finish', scan_id)
                finally:
                    if self.process and self.process.returncode is None:
                        with contextlib.suppress(ProcessLookupError):
                            os.killpg(self.process.pid, signal.SIGKILL)
                        await self.process.wait()
                    self.process, self.active_id = None, None

    async def report(self, request):
        scan_id = self.scan_id(request)
        item = self.store.get(scan_id)
        if item:
            item['preview_allowed'] = item['status'] == 'complete' and item['report']['level'] == 'clean'
            return web.json_response(item)
        legacy = self.db.get_verification_report(scan_id)
        if not legacy:
            raise web.HTTPNotFound(text='This PDF was deleted or the link is invalid.')
        stats = legacy.get('stats', {})
        level = ('unsafe' if stats.get('malicious') or stats.get('link_critical') else
                 'review' if stats.get('suspicious') or stats.get('link_warnings') else
                 'incomplete' if stats.get('unverified') else 'clean')
        return web.json_response({
            'id': scan_id, 'status': 'complete', 'name': 'PDF file', 'size': legacy['file_size'],
            'sha256': legacy['sha256'], 'created_at': legacy['created_at'], 'preview_allowed': False,
            'telegram': True, 'report': {**legacy, 'level': level,
                'title': {'unsafe': 'Risks detected', 'review': 'Review recommended', 'incomplete': 'Scan incomplete', 'clean': 'No threats detected'}[level]},
        })

    async def delete(self, request):
        self.origin_check(request)
        scan_id = self.scan_id(request)
        token = request.headers.get('Authorization', '').removeprefix('Bearer ')
        if not token or not self.store.authorized(scan_id, token):
            raise web.HTTPForbidden(text='The private deletion link is required.')
        if self.active_id == scan_id and self.process and self.process.returncode is None:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(self.process.pid, signal.SIGKILL)
        async with self.scan_lock:
            self.store.delete(scan_id)
        return web.json_response({'deleted': True})

    async def pdf(self, request):
        scan_id = self.scan_id(request)
        item = self.store.get(scan_id)
        if not item:
            raise web.HTTPNotFound(text='This PDF is no longer available.')
        if item['status'] != 'complete' or item['report']['level'] != 'clean':
            raise web.HTTPForbidden(text='Preview is unavailable for this scan result.')
        return web.FileResponse(self.store.path(scan_id), headers={
            'Content-Type': 'application/pdf', 'Content-Disposition': 'attachment; filename="document.pdf"',
        })

    async def verify_link(self, request):
        self.origin_check(request)
        self.rate_limit(request)
        if self.inflight >= 3:
            raise web.HTTPServiceUnavailable(text='Busy right now. Try again shortly.')
        scan_id = self.scan_id(request)
        item = self.store.get(scan_id) or self.db.get_verification_report(scan_id)
        if not item:
            raise web.HTTPNotFound(text='Scan not found.')
        if request.content_length is None or request.content_length > 4096:
            raise web.HTTPBadRequest(text='Send one PDF link.')
        body = await request.json()
        path = self.config.spool_dir / f'verify-{uuid.uuid4().hex}.pdf'
        self.inflight += 1
        try:
            async with asyncio.timeout(60):
                size = await download_pdf_url(self.session, str(body.get('url', '')), path, max_bytes=self.config.max_scan_file_bytes)
                digest = await sha256_file(path)
                return web.json_response({'sha256': digest, 'file_size': size, 'matches': digest == item['sha256']})
        finally:
            self.inflight -= 1
            path.unlink(missing_ok=True)


async def run_site(site: VerificationSite, *, host: str, port: int, stop_event: asyncio.Event):
    runner = web.AppRunner(site.app(), access_log=None)
    await runner.setup()
    await web.TCPSite(runner, host, port).start()
    try:
        await stop_event.wait()
    finally:
        await runner.cleanup()


async def standalone():
    os.environ.setdefault('TELEGRAM_BOT_TOKEN', 'unused-web-only')
    config = Config.from_env()
    config.ensure_dirs()
    db = Database(config.database_path)
    db.init()
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop.set)
    try:
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=60)) as session:
            await run_site(VerificationSite(config=config, db=db, session=session),
                           host=config.web_host, port=config.web_port, stop_event=stop)
    finally:
        db.close()


if __name__ == '__main__':
    asyncio.run(standalone())
