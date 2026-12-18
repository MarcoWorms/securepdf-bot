from __future__ import annotations

import unittest

from securepdf_bot.link_safety import (
    LinkFinding,
    LinkItem,
    _analyze_crypto_text,
    _analyze_links,
    _links_from_text,
)


class LinkSafetyTest(unittest.TestCase):
    def test_safe_qr_link_is_not_a_warning_by_itself(self) -> None:
        link = LinkItem(
            raw="https://example.com/guide",
            url="https://example.com/guide",
            scheme="https",
            host="example.com",
            domain="example.com",
            source="qr",
        )
        self.assertEqual(_analyze_links([link]), [])

    def test_shortened_qr_link_still_requests_review(self) -> None:
        link = LinkItem(
            raw="https://bit.ly/example",
            url="https://bit.ly/example",
            scheme="https",
            host="bit.ly",
            domain="bit.ly",
            source="qr",
        )
        findings = _analyze_links([link])
        self.assertTrue(any(finding.title == "Shortened link" for finding in findings))

    def test_crypto_and_urgency_language_do_not_flag_by_themselves(self) -> None:
        findings = _analyze_crypto_text(
            "Urgent: last chance to claim the crypto airdrop reward today.",
            [LinkFinding("warning", "Shortened link", "bit.ly")],
        )
        self.assertEqual(findings, [])

    def test_wallet_action_only_adds_context_to_concrete_risky_link(self) -> None:
        text = "Connect your wallet and approve a transaction."
        self.assertEqual(_analyze_crypto_text(text, []), [])
        findings = _analyze_crypto_text(text, [LinkFinding("warning", "Shortened link", "bit.ly")])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].title, "Wallet action paired with risky link")

    def test_dangerous_non_http_scheme_does_not_require_a_hostname(self) -> None:
        links = _links_from_text("javascript:alert(1)", source="text")
        self.assertEqual(len(links), 1)
        findings = _analyze_links(links)
        self.assertTrue(any(finding.severity == "critical" for finding in findings))


if __name__ == "__main__":
    unittest.main()
