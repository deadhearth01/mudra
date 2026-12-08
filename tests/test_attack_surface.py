"""Every case of the attack-surface catalogue (tests/attack_surface.py) must end in its expected decision."""

import pytest

from attack_surface import CATALOG_DIR, Harness, all_cases

CASES = all_cases()


@pytest.fixture(scope="module")
def harness():
    if not CATALOG_DIR.exists():
        pytest.skip("sentinel-sandbox catalogue not present (unpack the sandbox next to this repo)")
    return Harness()


@pytest.mark.parametrize("case", CASES, ids=[c.id for c in CASES])
def test_case(harness, case):
    decision, _, signals = case.run(harness)
    assert decision in case.expect, f"{case.source} · {case.style} · {case.title}: {decision} {signals}"
