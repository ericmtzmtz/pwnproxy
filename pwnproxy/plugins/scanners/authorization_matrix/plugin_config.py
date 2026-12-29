"""The configuration methods the core calls on ``authorization-matrix``.

The core owns no plugin configuration: it validates a request against the schema the
plugin publishes (:mod:`pwnproxy.plugins.scanners.authorization_matrix.config`), calls
one of these methods and renders whatever comes back
(``pwnproxy/plugins/core/config_service.py``). This module is that half of the contract -
seven of the eight methods of the contract; the eighth, ``config_schema``, is the
module-level declaration and needs no store.

Four rules are visible here and must stay visible:

* **Items are flat**: ``{"id": "ana", "label": "ana", "cookie__set": True}``, not wrapped
  in ``values``; a secret is only ever ``"<key>__set"`` and the item id **is** the label.
* **The anonymous identity is not an item**: :meth:`collection_list` publishes the
  authenticated identities only, because the core counts the capacity with that very list
  (``create_item``); with the row inside, the ``409`` would come on the *fourth* identity.
* **Writing does not reload the plugin; it reaches the live session**: the matrix
  rereads the store on every flow, so a new identity is used by the next flow; a new
  ``environment`` replaces ``session.settings``, and a reviving write revives the identity.
* **Nothing opens a store in ``__init__``**: the core builds a *disposable* instance with
  the catalog factory - without ``on_load`` and without a ``PluginContext`` - to answer
  these methods on a plugin that is not loaded (``config_service._instance``). The store
  is opened per call, or borrowed from the open session; nothing here touches the network.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import replace
from typing import TYPE_CHECKING, Any

from pwnproxy.plugins.core.config_schema import PluginItemNotFound, PluginValidationError
from pwnproxy.plugins.scanners.authorization_matrix import ENVIRONMENTS, messages_identity
from pwnproxy.plugins.scanners.authorization_matrix.config import (
    ACTIONS,
    IDENTITIES_COLLECTION,
    PLUGIN_SCHEMA,
)
from pwnproxy.plugins.scanners.authorization_matrix.errors import IdentityConfigurationError
from pwnproxy.plugins.scanners.authorization_matrix.identities.models import (
    ANONYMOUS_LABEL,
    TestIdentity,
)
from pwnproxy.plugins.scanners.authorization_matrix.identities.store import IdentityStore
from pwnproxy.plugins.scanners.authorization_matrix.plugin_config_actions import (
    identities_import,
    validate_identities,
)
from pwnproxy.plugins.scanners.authorization_matrix.plugin_config_items import (
    identity_from_values,
    item_of,
    refusal,
)

if TYPE_CHECKING:  # pragma: no cover - typing only, the seam stays a thin import
    from pwnproxy.plugins.scanners.authorization_matrix.liveness import IdentityLiveness
    from pwnproxy.plugins.scanners.authorization_matrix.session import MatrixSession

#: Settings key of the environment factor.
ENVIRONMENT = "environment"

#: Value reported when neither the store nor the live session has one.
DEFAULT_ENVIRONMENT = next(
    str(spec.default) for spec in PLUGIN_SCHEMA.settings if spec.key == ENVIRONMENT
)

#: Names of the actions this version implements.
DECLARED_ACTIONS = tuple(spec.name for spec in ACTIONS)


class PluginConfiguration:
    """Read and write the plugin's configuration through the core's contract.

    Args:
        session: The open plugin session, or ``None`` when the plugin is not loaded. With
            a session the store is the live one and a write is applied to the matrix; on
            the disposable instance every call opens the store, and the write is only
            persisted.
        liveness: Health of the live session, so a write that puts a credential right
            also brings an expired identity back for the matrix.
    """

    def __init__(
        self,
        *,
        session: MatrixSession | None = None,
        liveness: IdentityLiveness | None = None,
    ) -> None:
        self._session = session
        self._liveness = liveness

    def config_read(self) -> dict[str, Any]:
        """Return the settings flat: the environment and the fixed anonymous identity.

        Returns:
            ``{"environment": "prod", "anonymous_identity": "anonymous"}``: the value the
            operator last wrote, else the live session's, else the schema's default.
        """
        with self._store() as store:
            return {
                ENVIRONMENT: self._environment_of(store),
                "anonymous_identity": ANONYMOUS_LABEL,
            }

    def config_write(self, values: Mapping[str, Any]) -> None:
        """Persist the settings sent and apply them to the live session.

        Args:
            values: Settings to write, by key; the core validated the keys and the
                choices already, and the store refuses a key the plugin does not declare.

        Raises:
            PluginValidationError: The store refused a key or could not write.
        """
        try:
            with self._store() as store:
                store.write_settings({str(key): str(value) for key, value in values.items()})
                environment = self._environment_of(store)
        except IdentityConfigurationError as exc:
            raise refusal(exc, "") from None
        self._apply_environment(environment)

    def collection_list(self, collection: str) -> list[dict[str, Any]]:
        """Return the items of ``collection`` as flat mappings.

        Args:
            collection: Collection name; only ``identities`` is published.

        Returns:
            The **authenticated** identities, anonymous one excluded, so the core
            counts the capacity with the rule the client sees.

        Raises:
            PluginValidationError: The collection is not declared by this plugin.
        """
        self._check(collection)
        with self._store() as store:
            identities = store.list()
        return [item_of(identity) for identity in identities if not identity.is_anonymous]

    def collection_create(self, collection: str, values: Mapping[str, Any]) -> dict[str, Any]:
        """Store one new authenticated identity and return its item.

        Args:
            collection: Collection name; only ``identities`` is published.
            values: Flat mapping with the required fields (``label`` and ``hosts``).

        Returns:
            The created item, with its id and ``{"set": ...}`` per secret.

        Raises:
            PluginValidationError: The store refused the identity (no host, no credential,
                a reserved or repeated label, a limit, half a recipe, a recipe towards a
                host the identity does not declare).
        """
        self._check(collection)
        try:
            with self._store() as store:
                identity = identity_from_values(values)
                store.add(identity)
        except IdentityConfigurationError as exc:
            raise refusal(exc, str(values.get("label") or "")) from None
        return item_of(identity)

    def collection_update(
        self, collection: str, item_id: str, values: Mapping[str, Any]
    ) -> dict[str, Any]:
        """Write the fields sent onto ``item_id`` and return the item.

        Args:
            collection: Collection name; only ``identities`` is published.
            item_id: Label of the identity, which is also the item id.
            values: Fields to write, by schema key; only the keys sent are changed.

        Returns:
            The item as it is stored after the write.

        Raises:
            PluginItemNotFound: There is no authenticated identity with that id (the
                anonymous one has no item either).
            PluginValidationError: The store refused the write and left the row as it was.
        """
        self._check(collection)
        with self._store() as store:
            previous = self._existing(store, item_id)
            try:
                identity = store.update(item_id, values)
            except IdentityConfigurationError as exc:
                raise refusal(exc, item_id) from None
        self._revive(previous, identity)
        return item_of(identity)

    def collection_delete(self, collection: str, item_id: str) -> None:
        """Delete ``item_id``; the anonymous identity cannot be addressed.

        Raises:
            PluginItemNotFound: There is no authenticated identity with that id.
        """
        self._check(collection)
        with self._store() as store:
            self._existing(store, item_id)
            store.remove(item_id)

    def run_action(self, action: str, parameters: Mapping[str, Any]) -> dict[str, Any]:
        """Run one declared action; none of them returns a credential.

        Args:
            action: Action name, as declared by the schema.
            parameters: Validated parameters of the call (only ``identities_import``
                takes any, and neither of them carries a secret).

        Returns:
            The action's result: labels, counts, states, hosts, variable names and field
            names only.

        Raises:
            PluginValidationError: The action is unknown, or ``identities_import``
                refused the file (nothing was written).
        """
        if action == "validate_identities":
            with self._store() as store:
                identities = store.list()
            return validate_identities(identities)
        if action == "identities_import":
            with self._store() as store:
                return identities_import(store, parameters, self._liveness)
        raise PluginValidationError(
            IDENTITIES_COLLECTION, messages_identity.action_unknown(action, DECLARED_ACTIONS)
        )

    # ---------------------------------------------------------------- internals

    @contextmanager
    def _store(self) -> Iterator[IdentityStore]:
        """Use the live session's store, or open the global store for this call and close it."""
        session = self._session
        if session is not None:
            yield session.identities
            return
        store = IdentityStore()
        try:
            yield store
        finally:
            store.close()

    def _check(self, collection: str) -> None:
        """Refuse a collection this plugin does not publish (the core asks only its own).

        Raises:
            PluginValidationError: ``collection`` is not ``identities``.
        """
        if collection != IDENTITIES_COLLECTION:
            raise PluginValidationError(
                collection,
                messages_identity.collection_unknown(collection, (IDENTITIES_COLLECTION,)),
            )

    def _existing(self, store: IdentityStore, item_id: str) -> TestIdentity:
        """Return the stored authenticated identity, or the ``404`` of the contract.

        Raises:
            PluginItemNotFound: No such item - the anonymous row is not an item, so
                editing or deleting it is a ``404`` like any other id that has no item.
        """
        identity = store.get(item_id)
        if identity is None or identity.is_anonymous:
            raise PluginItemNotFound(IDENTITIES_COLLECTION, item_id)
        return identity

    def _environment_of(self, store: IdentityStore) -> str:
        """The environment saved in the store, else the live session's, else the default."""
        session = self._session
        fallback = session.settings.environment if session is not None else DEFAULT_ENVIRONMENT
        stored = store.read_settings().get(ENVIRONMENT) or fallback
        return stored if stored in ENVIRONMENTS else DEFAULT_ENVIRONMENT

    def _apply_environment(self, environment: str) -> None:
        """Replace the live session's settings so the next finding scores with it."""
        session = self._session
        if session is not None and session.settings.environment != environment:
            session.settings = replace(session.settings, environment=environment)

    def _revive(self, previous: TestIdentity, identity: TestIdentity) -> None:
        """Tell the live session an expired identity is back."""
        liveness = self._liveness
        if liveness is None or previous.state != "expired" or identity.state != "active":
            return
        liveness.revive(identity.label)
