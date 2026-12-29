"""Guard: no output sink ever receives a credential, a signature or a body.

The sensitive attributes are enumerated once, here, and the guard walks every call in
the scanners package that *shows* something to a human or persists it as evidence:
``messages_*.*``, ``*.echo``, the logging methods and the persistence helpers
(``.append``/``.save``). Passing one of the sensitive attributes to any of them is a
leak, whether the sink prints it or writes it to a file.

``body`` is here because a response body carries personal data, so it may be
*classified* (``pwnproxy.shared.scan.impact.pii``) and compared, never printed or
persisted. ``refresh_recipe``/``refresh_body``/``cookie``/``authorization`` are here
because a recipe carries a refresh token and its URL, so the whole mapping stays out
of every sink — a message reports the *name* of a recipe field that changed, never
the field.
"""

from __future__ import annotations

import ast
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SOURCE_ROOT = REPO_ROOT / "pwnproxy" / "plugins" / "scanners"

#: Attribute names whose value may never reach an operator-visible sink.
SENSITIVE_ATTRIBUTES = frozenset(
    {
        "signature",
        "signed_bytes",
        "credential_headers",
        "request_headers",
        "request_body",
        "response_body",
        "body",
        "original_body",
        "private_key",
        "refresh_recipe",
        "refresh_body",
        "cookie",
        "authorization",
    }
)
LOGGING_METHODS = frozenset({"debug", "info", "warning", "error", "exception", "critical"})
PERSISTENCE_METHODS = frozenset({"append", "save"})


def _parsed() -> list[tuple[Path, ast.AST]]:
    return [
        (path, ast.parse(path.read_text(encoding="utf-8")))
        for path in sorted(SOURCE_ROOT.rglob("*.py"))
    ]


def _sink_name(call: ast.Call) -> str | None:
    """Name the output sink of ``call``, or ``None`` when it is not one."""
    func = call.func
    if isinstance(func, ast.Attribute):
        if isinstance(func.value, ast.Name) and func.value.id.startswith("messages"):
            return f"{func.value.id}.{func.attr}"
        if func.attr == "echo":
            return "echo"
        if func.attr in LOGGING_METHODS:
            return f"log.{func.attr}"
        if func.attr in PERSISTENCE_METHODS:
            return f".{func.attr}"
    return None


def _leaked_attributes(node: ast.AST) -> list[str]:
    """Sensitive attribute names read anywhere inside ``node``."""
    return [
        child.attr
        for child in ast.walk(node)
        if isinstance(child, ast.Attribute) and child.attr in SENSITIVE_ATTRIBUTES
    ]


def test_no_sink_receives_a_sensitive_attribute():
    leaks: list[str] = []
    for path, tree in _parsed():
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            sink = _sink_name(node)
            if sink is None:
                continue
            attributes = _leaked_attributes(node)
            if attributes:
                leaks.append(
                    f"{path.relative_to(REPO_ROOT)}:{node.lineno} "
                    f"{sink}({', '.join(attributes)})"
                )

    assert leaks == []


def test_the_sink_detector_sees_every_kind_of_sink():
    """A guard that recognises no sink proves nothing: check each one is detected."""
    source = (
        "messages_identity.label('x')\n"
        "messages_matrix.summary('x')\n"
        "typer.echo('x')\n"
        "logger.info('x')\n"
        "rows.append('x')\n"
        "state.save('x')\n"
        "finding.evidence = 'x'\n"
    )
    tree = ast.parse(source)

    assert [
        _sink_name(node)
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and _sink_name(node) is not None
    ] == [
        "messages_identity.label",
        "messages_matrix.summary",
        "echo",
        "log.info",
        ".append",
        ".save",
    ]
