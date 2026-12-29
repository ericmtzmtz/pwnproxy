"""Protocols for replayer type checking.

Defines structural typing protocols so DetectionStage instances can
validate at load time that they received a compatible replayer,
without being coupled to a concrete class.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol, runtime_checkable

if TYPE_CHECKING:
    import httpx

    from pwnproxy.shared.scan.params import InjectionPoint
    from pwnproxy.shared.scan.replayers.xxe import XxeEntity


@runtime_checkable
class XMLMutableReplayer(Protocol):
    """Replayer capable of mutating XML/SOAP document bodies.

    Stages that need XML mutation (XXE ErrorBasedStage, JSONMutateStage,
    OOBStage) check ``isinstance(replayer, XMLMutableReplayer)`` in
    their constructor and log a warning on mismatch.

    The base ``RequestReplayer`` does **not** implement this protocol — only
    ``XxeReplayer`` (and future ``SoapReplayer`` subclasses) do.

    Stages say *what entity* they want (an ``XxeEntity``); the replayer builds
    the well-formed XML document, encodes it as declared and sends it.
    """

    async def replay_entity(
        self,
        point: InjectionPoint,
        entity: XxeEntity,
        timeout: float = 10.0,
        evasion_level: str = "none",
    ) -> httpx.Response | None:
        """Send a request with *entity* declared (and referenced if asked)."""
        ...

    def build_entity_request(
        self,
        point: InjectionPoint,
        entity: XxeEntity,
        evasion_level: str = "none",
    ) -> httpx.Request:
        """Build (without sending) the request that ``replay_entity`` sends."""
        ...

    def build_document(
        self, point: InjectionPoint, entity: XxeEntity
    ) -> str | None:
        """Return the mutated document for *point*, or None when not XML."""
        ...

    def mutate_xml_body(self, body: str, entity: XxeEntity) -> str | None:
        """Return *body* with *entity* declared, or None if *body* is not XML."""
        ...
