import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from pricing_api.pricing import PriceInput, recommend_price  # noqa: E402


def make(**kw):
    base = dict(
        base_price=100,
        occupancy=0.5,
        competitor_median=100,
        days_until_arrival=30,
        min_price=60,
        max_price=200,
    )
    base.update(kw)
    return PriceInput(**base)


def test_high_occupancy_raises_price():
    assert recommend_price(make(occupancy=0.95)) > recommend_price(make(occupancy=0.2))


def test_price_stays_within_bounds():
    assert recommend_price(make(occupancy=1.0, competitor_median=1000, max_price=150)) == 150
    assert recommend_price(make(occupancy=0.0, competitor_median=10, min_price=80)) == 80


def test_last_minute_low_occupancy_discount():
    assert recommend_price(make(days_until_arrival=1, occupancy=0.3)) < recommend_price(
        make(days_until_arrival=30, occupancy=0.3)
    )


@pytest.mark.parametrize("bad", [dict(occupancy=1.5), dict(min_price=0), dict(min_price=300, max_price=200)])
def test_invalid_input_rejected(bad):
    with pytest.raises(ValueError):
        recommend_price(make(**bad))
