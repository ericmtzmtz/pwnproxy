"""Exceptions of the ``authorization-matrix`` scanner.

Two refusals the operator has to act on:

* :class:`IdentityConfigurationError`: the identity store, one identity or the
  versioned identity file is not acceptable. The message is always built by the
  plugin's message modules, never assembled where the error is raised, so there is one
  place that can leak a secret and one place to review;
* :class:`HostNotPermittedError`: a credential would leave the machine towards a host
  its identity never declared. Internal on purpose: the matrix catches it and records
  an **inconclusive** cell (nothing was sent), and the replayer raises it one step
  before building the request.
"""

from __future__ import annotations

from pwnproxy.plugins.scanners.authorization_matrix import messages_identity


class IdentityConfigurationError(Exception):
    """The identity store or the requested identity configuration is invalid."""


class HostNotPermittedError(Exception):
    """A credential would leave the machine towards a host its identity never declared.

    The message follows the plugin's rules: it names the identity, the host and where
    to declare it, and never a credential.
    """

    def __init__(self, label: str, host: str) -> None:
        super().__init__(messages_identity.identity_host_not_permitted(label, host))
        self.label = label
        self.host = host
