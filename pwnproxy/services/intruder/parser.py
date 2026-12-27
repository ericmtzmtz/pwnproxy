import re

Marker = tuple[int, str]  # (position_index, base_value)

_FIELD_RE = re.compile(r"\{\d+\}")


def fuzzes_content_length(template: str) -> bool:
    """True when a marker slot sits in a Content-Length HEADER of *template*.

    Header block only (up to the first empty line): a body may carry its own
    ``Content-Length:`` lines (multipart/batch parts) and those are payload
    text, not header fuzzing. Escaped braces (``{{``/``}}``) are skipped so a
    literal ``{0}`` in a header value does not read as a slot.
    """
    for line in template.splitlines():
        if not line.strip():
            break  # empty line ends the header block
        name, sep, value = line.partition(":")
        if sep and name.strip().lower() == "content-length" and _has_slot(value):
            return True
    return False


def _has_slot(text: str) -> bool:
    """Escape-aware scan for an unescaped ``{pos}`` field in *text*."""
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in "{}" and i + 1 < n and text[i + 1] == ch:
            i += 2  # escaped literal brace
        elif ch == "{" and _FIELD_RE.match(text, i):
            return True
        else:
            i += 1
    return False


def parse_markers(raw: str) -> tuple[str, list[Marker]]:
    """Parse raw HTTP request and extract § delimited markers.

    Returns (template_str, list_of_markers) where template_str has § removed.

    Braces in the fixed text are doubled so the generators' ``str.format``
    renders them literally: JSON/GraphQL bodies, paths and headers carry
    ``{``/``}`` of their own (e.g. ``{"user": ...}``) which used to be read
    as format fields and raise ``KeyError`` before anything was sent. The
    marker slots stay ``{pos}``, and marker values / payloads travel as
    format arguments, so they are never reinterpreted (``{0}``, ``{}``,
    ``%s`` arrive verbatim). A request without braces keeps its template
    byte for byte.
    """
    markers: list[Marker] = []
    template_parts: list[str] = []

    pattern = re.compile(r"§(.*?)§")

    cursor = 0
    for pos, match in enumerate(pattern.finditer(raw)):
        start, end = match.start(), match.end()
        template_parts.append(_escape_braces(raw[cursor:start]))
        base_value = match.group(1)
        markers.append((pos, base_value))
        template_parts.append(f"{{{pos}}}")
        cursor = end

    template_parts.append(_escape_braces(raw[cursor:]))
    template = "".join(template_parts)

    return template, markers


def _escape_braces(text: str) -> str:
    """Double literal braces so ``str.format`` leaves them alone."""
    return text.replace("{", "{{").replace("}", "}}")
