from unittest.mock import MagicMock

import pytest

from pwnproxy.plugins.core.chain import BudgetChain, DetectionDepth
from pwnproxy.plugins.scanners.xxe.scanner import XXEScanner
from pwnproxy.shared.scan.replayers.xxe import XxeReplayer


@pytest.mark.parametrize(
    ("depth", "expected_ms"),
    [("fast", 3000), ("standard", 15000), ("deep", 30000)],
)
def test_scanner_builds_budget_chain_tiered_by_depth(depth, expected_ms):
    """The scanner's chain is a BudgetChain whose ceiling and budget follow the depth."""
    scanner = XXEScanner(MagicMock(spec=XxeReplayer), depth=depth, evasion="none")
    assert isinstance(scanner.chain, BudgetChain)
    assert scanner.chain._max_depth == DetectionDepth(depth)
    assert scanner.chain._budget_ms == expected_ms
