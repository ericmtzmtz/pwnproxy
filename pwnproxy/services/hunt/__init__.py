"""Hunt session tracking: per-session run log for external agent clients.

An agent client (today: the MCP tools, token ``agent``) opens a *run* to
record what it is doing against the active pwnproxy session — progress,
candidate chains for IDOR/BOLA, and requests for a human's approval before a
sensitive action — without pwnproxy dictating its internal orchestration.

Foundation: the state machine and vocabularies (:mod:`.contracts`), SQLite
persistence in a per-session ``hunt.db`` (:mod:`.storage`), the single
mutation-point service (:mod:`.service`), best-effort redaction of untrusted
client content (:mod:`.sanitize`) and an in-process lifecycle hook registry
for same-process consumers such as pwnagent (:mod:`.hooks`).
"""
