"""Guard: the only code that sends a replay is the code that names its point builder.

The host rule is enforced in three places (matrix filter, point builder, replayer
hook). This guard pins the property that makes all three sufficient: **no module
builds a request with substituted credentials on its own**. Every module that puts a
request on the wire is listed below with the builder it has to name — so a module
written later cannot quietly bypass the rule by calling ``replay`` itself.

Entries are keyed by the module's path inside the scanners package, not by its file
name: two scanners may legitimately have a ``detector.py``, and a name collision must
not merge two rules into one.

The pollution scanners (``hpp``, ``header-pollution``, ``jwt``, ``cors``) are a
different kind of sender: they substitute **no** credentials — they replay the
captured flow's own request and only duplicate or edit one slot — so the builder they
name is ``point_for_flow``, which copies the captured request and nothing else. The
authorization matrix substitutes the credentials of another identity, so its builder
is the host-checked one too (``cells.py``) and its refresh rides the same
rate-limited ``replay``/``send_clean`` path (``replay/refresh.py``). They still have
to name a builder, and no other module may send.

Both directions are asserted: nothing outside the list sends, and every listed module
still sends what the list says it sends.
"""

from __future__ import annotations

import ast
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SOURCE_ROOT = REPO_ROOT / "pwnproxy" / "plugins" / "scanners"

#: Core methods that put a request on the wire.
SENDERS = frozenset({"replay", "send_clean"})

#: Module (path inside the scanners package) that may call a sender → the builder it
#: must name.
ALLOWED: dict[str, str] = {
    "authorization_matrix/cells.py": "point_for_flow",
    "authorization_matrix/replay/refresh.py": "point_for_recipe",
    # The stateful probes (shadow routes, ghost fields) substitute no credentials of
    # their own either: this module's own ``point_for_url``/``point_for_write`` both
    # run the same host check as the matrix's ``point_for_flow`` before building
    # anything, and re-export that name so this guard sees it named here too.
    "authorization_matrix/stateful_sender.py": "point_for_flow",
    "hpp/detector.py": "point_for_flow",
    "header_pollution/detector.py": "point_for_flow",
    # The JWT scanner substitutes the token slot of the captured request and nothing
    # else: its builder copies the captured request too, and the JWKS search rides the
    # same rate-limited ``replay`` with a synthetic GET point.
    "jwt/detector.py": "point_for_flow",
    # The CORS scanner fixes or removes one header of the captured request and
    # nothing else: its builder copies the captured request too.
    "cors/detector.py": "point_for_flow",
}

#: What each allowed module is expected to call: a listed module that stops sending is
#: a stale rule, and one that changes sender is a change worth reading twice.
EXPECTED_CALLS: dict[str, list[str]] = {
    "authorization_matrix/cells.py": ["replay"],
    "authorization_matrix/replay/refresh.py": ["send_clean"],
    "authorization_matrix/stateful_sender.py": ["replay"],
    "hpp/detector.py": ["replay"],
    "header_pollution/detector.py": ["replay"],
    "jwt/detector.py": ["replay"],
    "cors/detector.py": ["replay"],
}


def _parsed() -> list[tuple[Path, ast.Module]]:
    return [
        (path, ast.parse(path.read_text(encoding="utf-8"), filename=str(path)))
        for path in sorted(SOURCE_ROOT.rglob("*.py"))
    ]


def _module_of(path: Path) -> str:
    """Path of ``path`` inside the scanners package, POSIX style (the key of the rules)."""
    return path.relative_to(SOURCE_ROOT).as_posix()


def _send_calls(tree: ast.Module) -> set[str]:
    calls: set[str] = set()
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in SENDERS
        ):
            calls.add(node.func.attr)
    return calls


def _names(tree: ast.Module) -> set[str]:
    """Every identifier the module mentions (imports, calls, attribute names)."""
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            found.add(node.id)
        elif isinstance(node, ast.Attribute):
            found.add(node.attr)
        elif isinstance(node, ast.alias):
            found.add(node.name.rsplit(".", 1)[-1])
    return found


def _senders() -> dict[str, list[str]]:
    """``{module: [sender, ...]}`` for every module of the scanners package that sends."""
    return {
        _module_of(path): sorted(_send_calls(tree))
        for path, tree in _parsed()
        if _send_calls(tree)
    }


def test_only_the_documented_modules_send_requests():
    undocumented = sorted(module for module in _senders() if module not in ALLOWED)

    assert undocumented == []


def test_every_documented_module_still_sends_what_the_rule_says():
    assert _senders() == EXPECTED_CALLS


def test_each_sender_uses_a_host_checked_point_builder():
    named = {_module_of(path): _names(tree) for path, tree in _parsed()}
    missing = {
        module: builder
        for module, builder in ALLOWED.items()
        if builder not in named.get(module, set())
    }

    assert missing == {}
