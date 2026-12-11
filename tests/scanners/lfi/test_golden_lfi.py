"""Golden end-to-end tests for the LFI plugin against the in-process fixture.

Runs the REAL plugin+loader over HTTP against ``tests/golden/lfi_target.py``
(same pattern as ``TestGoldenCommandInjection``). The rule under test end to
end: the captured/proxied response reaches the stage, binary responses are
skipped without requests, and a documentation page whose signatures are page
text produces no finding.
"""

import contextlib
import importlib.util
from pathlib import Path

import pytest

from pwnproxy.shared.models import Flow

_GOLDEN_DIR = Path(__file__).resolve().parents[2] / "golden"


def _load_target_module(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, _GOLDEN_DIR / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


async def _run(url: str, flow_id: str, flow: Flow | None = None) -> list:
    from pwnproxy.plugins.core.loader import PluginLoader
    from pwnproxy.plugins.scanners.lfi.plugin import LFIScannerPlugin

    loader = PluginLoader()
    plugin = LFIScannerPlugin()
    await loader.load_builtin(plugin, config={"depth": "fast", "evasion_level": "none"})
    try:
        if flow is None:
            flow = Flow(id=flow_id, method="GET", url=url, request_headers={}, request_body=None)
        return await loader.run_scan(flow)
    finally:
        with contextlib.suppress(Exception):
            await loader.unload(plugin.metadata.name)


@pytest.mark.golden
class TestGoldenLfiTargets:
    @pytest.fixture(scope="class")
    def target(self):
        module = _load_target_module("golden_lfi_target", "lfi_target.py")
        t = module.LfiTargetServer()
        t.start()
        yield t
        t.stop()

    @pytest.mark.asyncio
    async def test_finding_on_traversal_endpoint(self, target):
        findings = await _run(f"{target.base_url}/lfi/file?page=x", "golden-lfi-file")
        # NOTE: asserted with `any`, not exact list: BudgetChain does not
        # re-filter confirmed points between stages of the same wave, so the
        # point can be confirmed twice (path-traversal + php-wrapper). That
        # duplicate is the known findings-dedup pendency, out of scope here.
        assert any(
            f.scanner == "lfi"
            and f.technique == "path-traversal"
            and f.confidence == "confirmed"
            and f.extra.get("os") == "unix"
            for f in findings
        ), f"no confirmed unix path-traversal finding: {[(f.scanner, f.technique, f.confidence) for f in findings]}"

    @pytest.mark.asyncio
    async def test_zero_findings_on_docs_page(self, target):
        """The live FP: passwd example + /bin/bash + /bin/sh prose is page text."""
        findings = await _run(f"{target.base_url}/lfi/docs?page=x", "golden-lfi-docs")
        lfi = [f for f in findings if f.scanner == "lfi"]
        assert lfi == [], (
            f"false positive on /lfi/docs: {[(f.technique, f.evidence) for f in lfi]}"
        )

    @pytest.mark.asyncio
    async def test_zero_findings_on_pdf(self, target):
        findings = await _run(f"{target.base_url}/lfi/pdf?page=x", "golden-lfi-pdf")
        lfi = [f for f in findings if f.scanner == "lfi"]
        assert lfi == [], (
            f"false positive on /lfi/pdf: {[(f.technique, f.evidence) for f in lfi]}"
        )

    @pytest.mark.asyncio
    async def test_php_wrapper_base64_source_confirms(self, target):
        findings = await _run(f"{target.base_url}/lfi/php?page=x", "golden-lfi-php")
        php = [
            f for f in findings
            if f.scanner == "lfi" and f.confidence == "confirmed"
            and f.extra.get("os") == "php" and (f.evidence or "").startswith("<?php")
        ]
        assert php, (
            f"no php-wrapper confirmation: {[(f.scanner, f.technique, f.evidence) for f in findings]}"
        )

    @pytest.mark.asyncio
    async def test_captured_pdf_flow_is_skipped_without_requests(self, target):
        """End-to-end: the response captured by the proxy reaches the stage."""
        before = target.request_count
        url = f"{target.base_url}/lfi/pdf?page=x"
        flow = Flow(
            id="golden-lfi-pdf-captured",
            method="GET",
            url=url,
            request_headers={},
            request_body=None,
            status_code=200,
            response_headers={"content-type": "application/pdf"},
            response_body=target.pdf_body,
        )
        findings = await _run(url, flow.id, flow)
        assert [f for f in findings if f.scanner == "lfi"] == []
        assert target.request_count == before, "binary captured flow must not be replayed"
