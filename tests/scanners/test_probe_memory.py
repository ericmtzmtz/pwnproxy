"""The memory of what a scanner already probed.

The expected values come from the spec, not from the code: a probe is identified by its
origin (scheme, host and port), its path and the parameter or header inside it; the
memory is bounded by a published number of keys and forgets the oldest one first.
"""

from __future__ import annotations

import pytest

from pwnproxy.shared.scan.probe_memory import (
    MAX_REMEMBERED_PROBES,
    ProbeMemory,
    origin_of,
    probe_key,
)


def test_a_probe_is_remembered_and_told_apart_from_an_unseen_one():
    memory = ProbeMemory()
    key = probe_key("https://lab.test:8443/search?q=7", "parameter", "q", "query")

    before = key in memory
    memory.add(key)
    again = key in memory

    assert (before, again, len(memory)) == (False, True, 1)


def test_the_same_probe_does_not_grow_the_memory_twice():
    memory = ProbeMemory()
    key = probe_key("https://lab.test/search?q=7", "parameter", "q", "query")

    memory.add(key)
    memory.add(key)

    assert len(memory) == 1


def test_the_memory_is_bounded_and_evicts_the_oldest_key():
    memory = ProbeMemory(limit=2)
    oldest = probe_key("https://lab.test/a?q=1", "parameter", "q", "query")
    middle = probe_key("https://lab.test/b?q=1", "parameter", "q", "query")
    newest = probe_key("https://lab.test/c?q=1", "parameter", "q", "query")

    for key in (oldest, middle, newest):
        memory.add(key)

    assert (
        len(memory),
        memory.limit,
        oldest in memory,
        middle in memory,
        newest in memory,
    ) == (2, 2, False, True, True)


def test_the_default_limit_is_the_published_one():
    assert (ProbeMemory().limit, MAX_REMEMBERED_PROBES) == (MAX_REMEMBERED_PROBES, 10_000)


def test_a_limit_below_one_is_refused():
    with pytest.raises(ValueError):
        ProbeMemory(limit=0)


def test_clearing_forgets_every_probe():
    memory = ProbeMemory()
    memory.add(probe_key("https://lab.test/a?q=1", "parameter", "q", "query"))

    memory.clear()

    assert len(memory) == 0


def test_the_key_is_the_origin_the_path_and_the_probe():
    assert probe_key("https://lab.test:8443/socket.io/?EIO=4", "parameter", "transport", "query") == (
        "https://lab.test:8443",
        "/socket.io/",
        "parameter",
        "transport",
        "query",
    )


def test_two_servers_of_the_same_path_are_two_probes():
    keys = {
        probe_key(url, "parameter", "q", "query")
        for url in ("http://lab.test/x?q=1", "https://lab.test/x?q=1", "https://lab.test:8443/x?q=1")
    }

    assert len(keys) == 3


def test_an_origin_keeps_the_scheme_the_host_and_the_port():
    assert (origin_of("https://lab.test:8443/a?b=1"), origin_of("http://lab.test/a")) == (
        "https://lab.test:8443",
        "http://lab.test",
    )
