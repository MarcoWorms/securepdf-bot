from __future__ import annotations

import os
from dataclasses import replace
import tempfile
import unittest
from unittest.mock import Mock, patch

import aiohttp
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer, make_mocked_request
from multidict import CIMultiDict

from securepdf_bot.config import Config
from securepdf_bot.web import VerificationSite


def config(root: str) -> Config:
    with patch.dict(os.environ, {'TELEGRAM_BOT_TOKEN': 'test-only', 'DATA_DIR': root,
                                 'TRUSTED_WEB_PROXY_IP': ''}, clear=True):
        return Config.from_env()


def request(peer: str, forwarded=()) -> web.Request:
    transport = Mock()
    transport.get_extra_info.side_effect = lambda name, default=None: (peer, 12345) if name == 'peername' else default
    return make_mocked_request('POST', '/api/scans',
                               headers=CIMultiDict(('X-Forwarded-For', value) for value in forwarded),
                               transport=transport)


class ProxyAddressTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.site = VerificationSite(config=replace(config(self.temporary.name), trusted_web_proxy_ip='172.18.0.1'),
                                     db=None, session=None)

    def tearDown(self):
        self.site.store.conn.close()
        self.temporary.cleanup()

    def test_untrusted_peer_cannot_choose_identity(self):
        for value in ['203.0.113.9', 'garbage', '203.0.113.9, 203.0.113.10']:
            self.assertEqual(self.site.client_ip(request('198.51.100.5', [value])), '198.51.100.5')

    def test_proxy_trust_is_disabled_by_default(self):
        self.site.config = replace(self.site.config, trusted_web_proxy_ip='')
        self.assertEqual(self.site.client_ip(request('172.18.0.1', ['203.0.113.9'])), '172.18.0.1')

    def test_trusted_proxy_accepts_ipv4_and_canonicalizes_ipv6(self):
        self.assertEqual(self.site.client_ip(request('172.18.0.1', ['203.0.113.9'])), '203.0.113.9')
        self.assertEqual(self.site.client_ip(request('172.18.0.1', ['2001:0db8:0:0::9'])), '2001:db8::9')

    def test_ipv6_proxy_peer_is_canonicalized(self):
        self.site.config = replace(self.site.config, trusted_web_proxy_ip='::1')
        self.assertEqual(self.site.client_ip(request('0:0:0:0:0:0:0:1', ['2001:db8::9'])), '2001:db8::9')

    def test_trusted_proxy_refuses_missing_duplicate_or_malformed_headers(self):
        for values in [[], [''], ['bad'], ['1.2.3.4:123'], ['2001:db8::9%eth0'],
                       ['1.2.3.4, 5.6.7.8'], ['1.2.3.4', '5.6.7.8'], [' 1.2.3.4'], ['1.2.3.4 ']]:
            with self.subTest(values=values), self.assertRaises(web.HTTPBadRequest):
                self.site.client_ip(request('172.18.0.1', values))

    def test_spoofed_headers_cannot_reset_an_untrusted_clients_limit(self):
        for i in range(8):
            self.site.rate_limit(request('198.51.100.5', [f'203.0.113.{i+1}']))
        with self.assertRaises(web.HTTPTooManyRequests):
            self.site.rate_limit(request('198.51.100.5', ['203.0.113.99']))

    def test_ipv6_equivalent_addresses_share_one_limit(self):
        for i in range(8):
            self.site.rate_limit(request('172.18.0.1', ['2001:db8::9' if i % 2 else '2001:0db8:0:0::9']))
        with self.assertRaises(web.HTTPTooManyRequests):
            self.site.rate_limit(request('172.18.0.1', ['2001:db8::9']))

    def test_config_refuses_networks_hostnames_scopes_and_lists(self):
        for value in ['172.18.0.0/16', 'localhost', '::1%lo', '127.0.0.1,::1', 'not-an-ip']:
            with self.subTest(value=value), patch.dict(os.environ, {'TELEGRAM_BOT_TOKEN': 'test-only',
                                                                  'TRUSTED_WEB_PROXY_IP': value}, clear=True):
                with self.assertRaises(RuntimeError):
                    Config.from_env()

    def test_config_normalizes_exact_ipv6_proxy(self):
        with patch.dict(os.environ, {'TELEGRAM_BOT_TOKEN': 'test-only', 'TRUSTED_WEB_PROXY_IP': '0:0:0:0:0:0:0:1'}, clear=True):
            self.assertEqual(Config.from_env().trusted_web_proxy_ip, '::1')


class ProxyHTTPTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.session = aiohttp.ClientSession()
        self.site = VerificationSite(config=replace(config(self.temporary.name), trusted_web_proxy_ip='127.0.0.1'),
                                     db=None, session=self.session)
        self.client = TestClient(TestServer(self.site.app()))
        await self.client.start_server()

    async def asyncTearDown(self):
        await self.client.close()
        await self.session.close()
        self.temporary.cleanup()

    async def test_two_clients_keep_separate_eight_per_ten_minute_limits(self):
        # Invalid scan input consumes the real endpoint's existing rate allowance,
        # without creating documents, scan jobs or external requests.
        for _ in range(8):
            response = await self.client.post('/api/scans', json={'retain': False}, headers={'X-Forwarded-For': '203.0.113.9'})
            self.assertEqual(response.status, 400)
            await response.read()
        response = await self.client.post('/api/scans', json={'retain': False}, headers={'X-Forwarded-For': '203.0.113.9'})
        self.assertEqual(response.status, 429)
        await response.read()
        response = await self.client.post('/api/scans', json={'retain': False}, headers={'X-Forwarded-For': '2001:db8::9'})
        self.assertEqual(response.status, 400)
        await response.read()

    async def test_duplicate_forwarded_header_is_rejected_over_http(self):
        response = await self.client.post('/api/scans', json={'retain': False},
                                          headers=CIMultiDict([('X-Forwarded-For', '203.0.113.9'),
                                                               ('X-Forwarded-For', '203.0.113.10')]))
        self.assertEqual(response.status, 400)
        self.assertIn('Invalid proxy client address', await response.text())


if __name__ == '__main__':
    unittest.main()
