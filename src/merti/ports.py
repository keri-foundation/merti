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
  together: an issuance nobody can receive is not an outcome worth having. It hands back an
  :class:`Issued` rather than bytes, because the credential's SAID is its only name and issuance is
  the cheapest moment to learn it (@qisa6jvt).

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


@dataclass(frozen=True)
class Issued:
    """What an issuance produced: the bytes to hand over, and the credential's only name.

    Named for heti's and imbu's own ``Issued``, per @t53nhw's rule that a port is shaped to the
    verb that will implement it. ``said`` is the sole handle for revoking this credential later
    (@ybglap6e) and the cheapest moment to learn it is now (@qisa6jvt), so every adapter names what
    it minted rather than leaving one arm unable to.
    """

    grant: bytes
    said: str


@runtime_checkable
class Issuer(Protocol):
    """Minting and handing over — always both, never just the first."""

    def issue(self, *, aid: str, address: str, expires: datetime) -> Issued:
        """Mint a credential bound to ``aid``, and return the grant conveying it with its name."""

    def revoke(self, *, said: str) -> None:
        """End the credential named by ``said``, or raise.

        Returns nothing, and that is the honest signature rather than an omission (@ybglap6e).
        Revocation publishes and does not convey: it is complete when its TEL event settles, and
        every verifier learns by replaying the TEL rather than by being told, so there is no
        message to send and no bytes for a caller to carry.
        """
