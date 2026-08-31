"""The three seams between the ceremony and the world.

Each protocol is shaped to the heti verb that will implement it, so the adapter is a translation
rather than a redesign (``this.i`` @t53nhw):

- :class:`Identifiers` mirrors ``Lockbox.add_other(oobi=…)`` for resolution and
  ``heti.anchored.consume.resolve.verify(aid=, data=, signature=, evidence=, as_of=, threshold=)``
  for signature checking. ``evidence`` and ``threshold`` do not appear here because they are the
  adapter's business: merti does not hold KELs and has no opinion about agreement thresholds.
- :class:`Mailer` is the ceremony's oracle — the one that observes whether the claimant can read
  what was sent. Every future ceremony type replaces this and nothing else.
- :class:`Issuer` mirrors ``Registry.issue`` followed by ``OwnFacet.grant``, which merti always does
  together: an issuance nobody can receive is not an outcome worth having.

Nothing here raises for control flow. A verb either does the thing or raises a ``BakoboError``,
which is the convention the whole substrate already follows.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Protocol, runtime_checkable


@dataclass(frozen=True)
class Resolved:
    """What resolving an OOBI established, in the terms the claimant is shown at step three."""

    aid: str
    witnesses: tuple[str, ...]


@runtime_checkable
class Identifiers(Protocol):
    """Key state: where it comes from, and whether a signature agrees with it."""

    def resolve(self, *, oobi: str) -> Resolved:
        """Establish key state from an OOBI, or raise."""

    def verify(self, *, aid: str, data: bytes, signature: str) -> bool:
        """Whether the signature verifies against ``aid``'s key state now.

        A predicate, not a raiser — the one deliberate departure from the substrate's convention.
        heti's ``verify`` raises ``e.proof.sig.f``, but merti is the layer that decides what a
        failed proof *means* to the person in front of it, and an adapter should not have to know
        merti's error codes to say no. An adapter that cannot even attempt the check — no key
        state, nothing reachable — still raises, because that is not a "no".
        """


@runtime_checkable
class Mailer(Protocol):
    """The oracle for this ceremony: it puts entropy somewhere only the controller can read."""

    def send(self, *, address: str, code: str) -> None:
        """Deliver ``code`` to ``address``, or raise."""


@runtime_checkable
class Issuer(Protocol):
    """Minting and handing over — always both, never just the first."""

    def issue(self, *, aid: str, address: str, expires: datetime) -> bytes:
        """Return the grant bytes conveying a credential bound to ``aid``."""
