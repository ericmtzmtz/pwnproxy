"""What a scanner already probed, remembered while the plugin stays loaded.

A navigation repeats the same endpoint dozens of times - a polling transport hits
``/socket.io/`` every few seconds, a single-page app fetches ``/api/search?q=.`` on
every keystroke - so a detector that forgets between flows burns the target's request
budget and publishes the same finding again and again. This module is the answer: one
bounded set of **probe keys** per loaded plugin.

A probe key names what was probed, not what was found: the *origin* (scheme, host and
port), the *path*, and the parameter or header (with its location) inside it. Two
servers that differ only in scheme or port are different servers, and the key says so;
the same parameter reached through two flows of one page is the same probe and the key
says that too.

The bound is a backstop, not an operating limit: a real session produces a few hundred
keys (endpoint + parameter), and :data:`MAX_REMEMBERED_PROBES` is far above that. When
it is reached the oldest key is evicted, so memory grows with what the operator browses
and never with the length of the engagement.
"""

from __future__ import annotations

from collections import OrderedDict

from pwnproxy.shared.scan.urls import netloc_of, parse, path_of

#: Probe keys one loaded plugin remembers before it starts evicting the oldest one.
MAX_REMEMBERED_PROBES = 10_000

#: One probe, as a hashable tuple: origin, path and the parts that identify the probe.
ProbeKey = tuple[str, ...]


def origin_of(url: str) -> str:
    """Return the origin of ``url`` (scheme, host and port): what makes two endpoints one server.

    The scheme and the port are part of the identity on purpose: the same host reached over a
    secure scheme on port 8443 and over a plain one on port 80 may well be two different
    services, and remembering one must never silence the other. A URL this package cannot
    parse falls back to its netloc, which is empty for garbage and therefore never collides
    with a real origin.

    Args:
        url: Absolute URL of the captured flow.

    Returns:
        The origin, written as ``<scheme>://<host>:<port>``.
    """
    parsed = parse(url)
    if parsed is None:
        return netloc_of(url)
    return f"{parsed.scheme}://{parsed.netloc.decode('ascii', 'replace')}"


def probe_key(url: str, *parts: str) -> ProbeKey:
    """Return the memory key of one probe of ``url``: its origin, its path and ``parts``.

    Args:
        url: Absolute URL of the captured flow.
        *parts: What identifies the probe inside that endpoint - for ``hpp`` the literal
            ``"parameter"``, the name and the location; for ``header-pollution`` either
            ``"header"`` and the lower-cased header name, or just ``"cache"``.

    Returns:
        A hashable key. The lead word keeps two probes of different shape from colliding
        (``(".", "/x", "header", "cache")`` is not the cache probe).
    """
    return (origin_of(url), path_of(url), *parts)


class ProbeMemory:
    """The probes of one loaded plugin: a bounded set that forgets the oldest first.

    Attributes:
        limit: Maximum number of keys kept (the constructor's, defaulting to
            :data:`MAX_REMEMBERED_PROBES`).
    """

    def __init__(self, limit: int = MAX_REMEMBERED_PROBES) -> None:
        """Create an empty memory.

        Args:
            limit: Maximum number of keys; the oldest is evicted when it is exceeded.

        Raises:
            ValueError: ``limit`` is not a positive integer.
        """
        if int(limit) < 1:
            raise ValueError(f"a probe memory needs a positive limit, got {limit!r}")
        self._limit = int(limit)
        self._keys: OrderedDict[ProbeKey, None] = OrderedDict()

    @property
    def limit(self) -> int:
        """Maximum number of keys this memory keeps."""
        return self._limit

    def __len__(self) -> int:
        """How many probes are remembered right now."""
        return len(self._keys)

    def __contains__(self, key: object) -> bool:
        """Whether ``key`` was already probed (a plain ``in``, never a lookup that records)."""
        return key in self._keys

    def add(self, key: ProbeKey) -> None:
        """Remember ``key``, evicting the oldest one when the limit is exceeded."""
        if key in self._keys:
            return
        self._keys[key] = None
        while len(self._keys) > self._limit:
            self._keys.popitem(last=False)

    def clear(self) -> None:
        """Forget every probe (a reload starts empty)."""
        self._keys.clear()
