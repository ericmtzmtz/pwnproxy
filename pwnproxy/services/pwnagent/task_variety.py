"""Failure-class variety of an orchestrator run (defect F11).

In the first real run the orchestrator narrowed down to one class: 74 of
127 tasks named the same basket. The digest only shows recent tasks (old
terminal ones are trimmed to fit ``DIGEST_MAX_BYTES``), so the orchestrator
never sees how the work was spread. This module classifies **every** task
of the run, before any trimming, with a fixed, small vocabulary:

``access_control``, ``injection``, ``xss``, ``authentication``, ``ssrf``,
``file_handling``, ``business_logic``, ``information_disclosure``,
``misconfiguration`` and ``other`` (anything that fits no class).

Rules (F11):

* Pure and stateless: text in, counts out (no IO, no clock, no config).
* A task counts **once**, under the first class of
  :data:`VARIETY_CLASSES` that matches its most specific field: the
  ``title`` first, only if it fits no class the ``hypothesis``, and only
  if that fits none the ``request`` (see :func:`classify_task`). A stray
  word in a ``request`` never outweighs the title. ``other`` is not part
  of :data:`VARIETY_CLASSES`: it is where tasks that match nothing land,
  and it is never reported as "untested".
* The vocabulary names **failure classes**, never a resource or an action
  (``basket``, ``cesta``, ``login`` and the like are not a class by
  themselves): a task is only counted when it names the weakness.
* Matching is whole-word, case-insensitive and accent-insensitive, on
  lines already in memory, with a **linear** regex (no nested quantifiers,
  no backtracking): a hostile title cannot make the digest slow.
* Tasks of the bookkeeping roles (:data:`NON_TESTING_ROLES`: orchestrator,
  traffic/JS mapping, scope checker, recon, chain builder, impact
  validator, triage, reporter, taxonomy planner, surface cleaner) are not
  classified at all: a report about an IDOR finding is paperwork, not new
  IDOR testing, and must not make ``access_control`` look bigger.
* ``untested`` is a hint computed from task text (a class with zero
  classified tasks), never a claim that the target was not tested for it.

The orchestrator renders the result as the ``variety`` section of the
digest (``{"tested": {class: count}, "untested": [classes]}``); the prompt
rule that acts on it lives in the orchestrator's ``_RULES_GUIDANCE``.

Code, not just the prompt, enforces the spread: :func:`class_cap_refusal`
refuses a new task that would push one class past :data:`CLASS_CAP_SHARE`
of the run's counted tasks once the run has :data:`CLASS_CAP_MIN_TASKS` of
them (``create_task`` calls it; the action's ``focus_reason`` field is the
documented way past it).
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Mapping, Sequence
from typing import Any

__all__ = [
    "CLASS_CAP_MIN_TASKS",
    "CLASS_CAP_SHARE",
    "NON_TESTING_ROLES",
    "VARIETY_CLASSES",
    "class_cap_refusal",
    "classify_task",
    "classify_text",
    "task_variety",
]

#: Tasks of these roles are coordination, mapping or paperwork, not testing of
#: a weakness class, so they are left out of the counts entirely: ``pwnproxy``
#: only maps captured traffic and JavaScript (a title like "Mapear la
#: aplicación" names no weakness and must not be counted); the checker, recon,
#: chain, validation, triage, report, taxonomy and cleaning roles do not test
#: a class either. Keys are the native role keys (``agents/seeds.py``); a
#: custom role not listed here is classified like any specialist.
NON_TESTING_ROLES: frozenset[str] = frozenset(
    {
        "orchestrator",
        "pwnproxy",
        "pwnproxy-scope",
        "pentest-discovery",
        "chain-builder",
        "exploit-validator",
        "triage-finder",
        "pentest-report",
        "taxonomy-planner",
        "surface-cleaner",
    }
)

#: Words per class, in Spanish and English, as whole words. Each one is a
#: literal escaped inside a single ``\b(?:...)\b`` group: linear matching.
#: Each entry names a failure or a weakness, never a bare resource or action
#: ("basket", "cesta", "cart", "enumeración", "login" alone name no class).
#: A phrase that begins with a word of another class is absent on purpose
#: ("header injection" would be unreachable behind the "injection" class).
#:
#: The keys are also the antenna of the classification, in precedence order:
#: the first class that matches a field is the class of that field (a task
#: always counts once). The order is not cosmetic: the most specific class
#: goes first so a broader one never swallows it (``misconfiguration`` before
#: ``injection`` and ``authentication``, so ``"host header injection"`` is not
#: read as ``injection`` and ``"open redirect en /login"`` is not read as
#: ``authentication``; ``access_control`` before ``authentication`` because
#: ``"autorización ... con sesión B"`` is an authorization test, not a session
#: test).
_VOCABULARY: dict[str, tuple[str, ...]] = {
    "access_control": (
        "idor",
        "bola",
        "bfla",
        "broken access control",
        "access control",
        "control de acceso",
        "authorization",
        "autorizacion",
        "object level authorization",
        "authorization bypass",
        "authz bypass",
        "control de propiedad",
        "ownership",
        "horizontal privilege",
        "vertical privilege",
        "privilege escalation",
        "escalada de privilegios",
        "cross-tenant",
        "cross tenant",
        "another user",
        "other user",
        "otro usuario",
        "otra cuenta",
        "another account",
        "ajena",
        "ajeno",
        "ajenas",
        "ajenos",
    ),
    "misconfiguration": (
        "cors",
        "misconfiguration",
        "misconfig",
        "configuracion incorrecta",
        "security header",
        "security headers",
        "cabeceras de seguridad",
        "host header injection",
        "header injection",
        "host header",
        "clickjacking",
        "csp",
        "tls",
        "ssl",
        "directory listing",
        "default credentials",
        "credenciales por defecto",
        "open s3 bucket",
        "open redirect",
        "redireccion abierta",
    ),
    "injection": (
        "sqli",
        "sql injection",
        "inyeccion sql",
        "nosqli",
        "command injection",
        "inyeccion de comandos",
        "ssti",
        "template injection",
        "xxe",
        "ldap injection",
        "xpath injection",
        "injection",
        "inyeccion",
    ),
    "xss": (
        "xss",
        "cross-site scripting",
        "cross site scripting",
        "scripting",
        "dom xss",
        "reflected xss",
        "stored xss",
    ),
    "authentication": (
        "jwt",
        "login",
        "session",
        "sesion",
        "sessions",
        "sesiones",
        "cookie",
        "cookies",
        "password",
        "contrasena",
        "2fa",
        "otp",
        "mfa",
        "brute force",
        "fuerza bruta",
        "user enumeration",
        "enumeracion de usuarios",
        "auth bypass",
        "signup",
        "password reset",
        "restablecer contrasena",
    ),
    "ssrf": (
        "ssrf",
        "server-side request forgery",
        "server side request forgery",
        "request forgery",
        "metadata endpoint",
        "169.254.169.254",
        "dns rebinding",
    ),
    "file_handling": (
        "lfi",
        "rfi",
        "path traversal",
        "directory traversal",
        "traversal",
        "file upload",
        "subida de archivos",
        "subida de archivo",
        "arbitrary file",
        "file read",
        "lectura de archivos",
        "local file inclusion",
        "remote file inclusion",
        "zip slip",
    ),
    "business_logic": (
        "business logic",
        "logica de negocio",
        "race condition",
        "condicion de carrera",
        "toctou",
        "price manipulation",
        "manipulacion de precios",
        "mass assignment",
        "asignacion masiva",
        "extra fields",
        "campos extra",
        "coupon",
        "cupon",
        "discount",
        "descuento",
        "workflow bypass",
        "payment bypass",
        "cantidad negativa",
        "negative quantity",
        "rate limit",
        "limite de peticiones",
    ),
    "information_disclosure": (
        "information disclosure",
        "info disclosure",
        "divulgacion de informacion",
        "fuga de informacion",
        "data leak",
        "leak",
        "leakage",
        "source disclosure",
        "stack trace",
        "debug endpoint",
        "verbose error",
        "exposure",
        "exposed",
        "sensitive data",
        "datos sensibles",
        "api key",
        "secret key",
    ),
}


#: Fixed class vocabulary, in precedence order: the keys of
#: :data:`_VOCABULARY`, in the order they were declared (see the comment
#: there for why the order is load-bearing).
VARIETY_CLASSES: tuple[str, ...] = tuple(_VOCABULARY)

#: Share of a run's counted tasks one class may take before the next task
#: of that class is refused (exactly :data:`CLASS_CAP_SHARE` is allowed: the
#: comparison is strictly greater). The ``focus_reason`` field of
#: ``create_task`` is the documented way past it.
CLASS_CAP_SHARE = 0.40

#: Fewest counted tasks a run must have for :func:`class_cap_refusal` to
#: apply at all: a small board cannot be skewed yet, so it never gets stuck.
CLASS_CAP_MIN_TASKS = 10


def _fold(text: str) -> str:
    """Lowercase, accent-folded text for whole-word matching.

    ``unicodedata`` normalization handles every accent (Spanish, French,
    ...): once NFKD-decomposed, Latin accents are combining marks of
    category ``Mn`` and are dropped; no hand-written table to keep in sync.
    """
    decomposed = unicodedata.normalize("NFKD", text)
    return "".join(ch for ch in decomposed if not unicodedata.combining(ch)).lower()


def _compile(words: Sequence[str]) -> re.Pattern[str]:
    """One linear regex matching any of *words* as whole words."""
    alternatives = "|".join(re.escape(_fold(word)) for word in sorted(words, key=len, reverse=True))
    return re.compile(rf"\b(?:{alternatives})\b")


_PATTERNS: dict[str, re.Pattern[str]] = {
    name: _compile(words) for name, words in _VOCABULARY.items()
}

#: Fields read from a task, most specific first: a word in the title decides
#: the class; only a title that fits none falls through to the hypothesis and
#: then to the request.
_CLASSIFIABLE_FIELDS: tuple[str, ...] = ("title", "hypothesis", "request")

#: Text read from a task field; longer text is cut because every pattern is
#: linear and a huge title cannot buy anything beyond what the first part says.
_TEXT_CUT_CHARS = 2048


def classify_text(text: str) -> str | None:
    """First class of :data:`VARIETY_CLASSES` matching *text*, or ``None``.

    The single public entry point for classifying one free text in the shared
    vocabulary (a finding's technique or scanner, a task field). The same
    regexes and precedence as :func:`classify_task`.
    """
    folded = _fold(text[:_TEXT_CUT_CHARS])
    for name in VARIETY_CLASSES:
        if _PATTERNS[name].search(folded):
            return name
    return None


def classify_task(task: Mapping[str, Any]) -> str:
    """Class of one task, or ``"other"`` when it fits none.

    Fields are read from most to least specific and the first field that
    names a class decides; later fields are not consulted at all: a task
    titled ``"Probar SQLi en ..."`` whose hypothesis mentions ``"otro
    usuario"`` is ``injection``, not ``access_control``.

    Args:
        task: A service task item (or any mapping with ``title``,
            ``hypothesis`` and ``request``).

    Returns:
        One name of :data:`VARIETY_CLASSES` or ``"other"``.
    """
    for field_name in _CLASSIFIABLE_FIELDS:
        value = task.get(field_name)
        if not isinstance(value, str) or not value:
            continue
        matched = classify_text(value)
        if matched is not None:
            return matched
    return "other"


def task_variety(tasks: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Spread of every task of a run over the class vocabulary (F11).

    Never trims and never raises: tasks of :data:`NON_TESTING_ROLES` are
    skipped, the rest are counted once each under their class (``"other"``
    included).

    Args:
        tasks: Every task item of the run, in any status.

    Returns:
        ``{"tested": {class: count}, "untested": [classes]}``: ``tested``
        counts every class with at least one task (``"other"`` too) and
        ``untested`` lists the classes of :data:`VARIETY_CLASSES` with zero
        tasks, in vocabulary order.
    """
    counts: dict[str, int] = {}
    for task in tasks:
        role = task.get("role")
        if isinstance(role, str) and role in NON_TESTING_ROLES:
            continue
        name = classify_task(task)
        counts[name] = counts.get(name, 0) + 1
    return {
        "tested": counts,
        "untested": [name for name in VARIETY_CLASSES if name not in counts],
    }


def class_cap_refusal(
    tasks: Sequence[Mapping[str, Any]],
    *,
    role: str,
    title: str,
    hypothesis: str | None = None,
    request: str | None = None,
) -> str | None:
    """Refusal text when one more task would skew the run past the class cap.

    The orchestrator narrowed down to one class once (defect F11), so code
    holds the line the ``variety`` rule of the prompt describes. *tasks* is
    the run's tasks, in any status (``ctx.tasks`` in the executor: it already
    holds the ones created earlier in the same turn). Tasks of
    :data:`NON_TESTING_ROLES` are skipped, exactly as in :func:`task_variety`.

    Returns ``None`` (the new task is allowed) unless ALL hold:

    * the run has at least :data:`CLASS_CAP_MIN_TASKS` counted tasks;
    * the new task names a class (``"other"`` never fills a basket);
    * the new task's *role* is not in :data:`NON_TESTING_ROLES`;
    * some class of :data:`VARIETY_CLASSES` has zero counted tasks;
    * ``(class tasks + 1) / (counted tasks + 1) > CLASS_CAP_SHARE``.

    The text is English, names the class, how many of how many tasks already
    carry it and the untested classes, and says how to go on.
    """
    total = 0
    counts: dict[str, int] = {}
    for task in tasks:
        task_role = task.get("role")
        if isinstance(task_role, str) and task_role in NON_TESTING_ROLES:
            continue
        name = classify_task(task)
        counts[name] = counts.get(name, 0) + 1
        total += 1
    if total < CLASS_CAP_MIN_TASKS:
        return None
    if role in NON_TESTING_ROLES:
        return None
    candidate = classify_task({"title": title, "hypothesis": hypothesis, "request": request})
    if candidate == "other":
        return None
    untested = [name for name in VARIETY_CLASSES if name not in counts]
    if not untested:
        return None
    class_tasks = counts.get(candidate, 0)
    if (class_tasks + 1) / (total + 1) <= CLASS_CAP_SHARE:
        return None
    return (
        f"class cap: {class_tasks} of {total} tasks already test {candidate} "
        f"(adding one more would pass {int(CLASS_CAP_SHARE * 100)} %). "
        f"Create a task of another class first (untested: {', '.join(untested)}), "
        "or pass a non-empty focus_reason to create this task anyway."
    )
