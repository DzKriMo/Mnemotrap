from pathlib import Path

import pytest

from mnemotrap.inventory import Inventory
from mnemotrap.mapper.mapper import Mapper

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"


@pytest.fixture(scope="session")
def inventory() -> Inventory:
    return Inventory.load(ROOT / "lab" / "inventory.yaml")


@pytest.fixture
def mapper(inventory: Inventory) -> Mapper:
    return Mapper(inventory)
