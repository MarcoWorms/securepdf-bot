from __future__ import annotations

from dataclasses import dataclass

from .config import Config


@dataclass(frozen=True)
class Product:
    id: str
    title: str
    description: str
    price_stars: int
    scan_credits: int
    kind: str


def active_products(config: Config) -> dict[str, Product]:
    return {
        "lifetime": Product(
            id="lifetime",
            title="SecurePDF Unlimited",
            description="Unlimited PDF scans forever. One-time payment.",
            price_stars=config.lifetime_price_stars,
            scan_credits=0,
            kind="lifetime",
        )
    }


def products(config: Config) -> dict[str, Product]:
    return {
        **active_products(config),
        "scan1": Product(
            id="scan1",
            title="1 PDF scan",
            description="Adds 1 prepaid SecurePDF scan.",
            price_stars=config.scan_price_stars,
            scan_credits=1,
            kind="credits",
        ),
        "pack5": Product(
            id="pack5",
            title="5 PDF scans",
            description="Adds 5 prepaid SecurePDF scans.",
            price_stars=config.small_pack_price_stars,
            scan_credits=config.small_pack_scan_credits,
            kind="credits",
        ),
        "pack20": Product(
            id="pack20",
            title="20 PDF scans",
            description="Adds 20 prepaid SecurePDF scans.",
            price_stars=config.power_pack_price_stars,
            scan_credits=config.power_pack_scan_credits,
            kind="credits",
        ),
        "month100": Product(
            id="month100",
            title="Monthly PDF pass",
            description="Adds 100 PDF scans for this month.",
            price_stars=config.monthly_pass_price_stars,
            scan_credits=config.monthly_pass_scan_credits,
            kind="monthly",
        ),
    }


def product_for_id(config: Config, product_id: str) -> Product | None:
    return products(config).get(product_id)


def active_product_for_id(config: Config, product_id: str) -> Product | None:
    return active_products(config).get(product_id)
