"""pwnagent: the orchestrator/specialist harness layered on top of hunt.

An engagement is still one ``hunt_runs`` row (:mod:`pwnproxy.services.hunt`);
pwnagent adds its OWN tables in the SAME per-session ``hunt.db`` (additive
pass, D3) for the work board (``hunt_tasks``), the bilateral chat
(``hunt_messages``), the orchestrator's turns (``hunt_turns``) and the people
in the room (``hunt_participants``).

Foundation: the task/turn state machines and vocabularies (:mod:`.contracts`),
SQLite persistence (:mod:`.storage`), the single mutation-point service
(:mod:`.service`) and the hunt lifecycle hooks pwnagent registers so a run's
close/abandonment also resolves pwnagent's own open work (:mod:`.hooks`).

Everything above (the orchestrator, the specialist tool-calling loop, the
REST layer and the native role catalog) is out of scope for this module as
shipped — see ``openspec/changes/pwnagent/tasks.md`` sections 3-6.
"""
