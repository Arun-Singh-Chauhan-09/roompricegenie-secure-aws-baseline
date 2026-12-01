"""Toy room-price recommendation — the workload this platform protects.

Not a real pricing model: it exists so the security controls have a
realistic service (input validation, auth, logging) to wrap.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class PriceInput:
    base_price: float  # hotel's base rate in EUR
    occupancy: float  # 0.0 - 1.0 forecast occupancy for the night
    competitor_median: float  # median competitor rate in EUR
    days_until_arrival: int
    min_price: float
    max_price: float


def recommend_price(p: PriceInput) -> float:
    """Return a recommended nightly rate, always inside [min_price, max_price]."""
    if not 0.0 <= p.occupancy <= 1.0:
        raise ValueError("occupancy must be between 0 and 1")
    if p.min_price <= 0 or p.max_price < p.min_price:
        raise ValueError("invalid price bounds")

    # Demand: high occupancy pushes price up, low occupancy pulls it down.
    demand_factor = 0.8 + 0.5 * p.occupancy  # 0.8 .. 1.3

    # Last-minute rooms with low occupancy get a small discount.
    if p.days_until_arrival <= 3 and p.occupancy < 0.5:
        demand_factor -= 0.1

    # Move 30% of the way toward the competitor median.
    anchored = p.base_price + 0.3 * (p.competitor_median - p.base_price)

    price = anchored * demand_factor
    return round(min(max(price, p.min_price), p.max_price), 2)
