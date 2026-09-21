"""Fake adapters — the only implementations of the ports that exist this tranche.

They ship in the package rather than in ``tests/`` because the prototype server runs on them too
(``this.i`` @5ao43h): beat two is a clickable walk through the sequence, and it has to be walkable
by a person who has no keys, no witnesses, and no mail server.

The signing rule is deliberately visible rather than clever. :class:`FakeIdentifiers` accepts the
literal string ``signed:<the bytes you were asked to sign>``, so the surface can print exactly what
to paste, and a wrong paste still exercises the same refusal path a real signature would. Nothing
here is a security control, and nothing here should ever be reachable from a deployed service.
"""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass, field
from datetime import datetime

from . import errors, oobi as oobis
from .ports import Issued, Resolved


def fake_signature(data: bytes) -> str:
    """What :class:`FakeIdentifiers` will accept for ``data``. The surface shows this to the user."""
    return f"signed:{data.decode()}"


@dataclass
class FakeIdentifiers:
    """Reads the AID out of an OOBI exactly as the real adapter does. Reaches nothing.

    It reads it through :mod:`merti.oobi` rather than by its own rule, and that shared parser is
    the whole point: this fake used to take the *last* path segment, so for the
    ordinary ``/oobi/<aid>/<role>`` form it answered with the role word, and for
    ``/oobi/<aid>/<role>/<eid>`` it answered with the witness. Beat two's flow review was
    therefore walked against a fake that read a real OOBI differently from the adapter that will
    replace it, which is precisely the divergence a fake must not have.
    """

    unreachable: set[str] = field(default_factory=set)
    witnesses: tuple[str, ...] = ("BFake0Witness", "BFake1Witness")

    def resolve(self, *, oobi: str) -> Resolved:
        if oobi in self.unreachable:
            raise errors.OOBI_UNREACHABLE(oobi=oobi)
        return Resolved(aid=oobis.aid_in(oobi), witnesses=self.witnesses)

    def verify(self, *, aid: str, data: bytes, signature: str) -> bool:
        return signature == fake_signature(data)


@dataclass
class FakeMailer:
    """Delivers nowhere and remembers everything, so the surface can show the person their code."""

    sent: list[tuple[str, str]] = field(default_factory=list)

    def send(self, *, address: str, code: str) -> None:
        self.sent.append((address, code))

    def last_code(self) -> str | None:
        """The most recent code, for the prototype's visible mailbox. Never for a real deployment."""
        return self.sent[-1][1] if self.sent else None


@dataclass
class FakeIssuer:
    """Hands back bytes shaped like a grant and signifying nothing, plus a name to match.

    The SAID is fake too, and deliberately looks like one — 44 characters starting with ``E`` — so
    that a surface rendering it is exercised against the shape it will really carry. It is derived
    from the recipient rather than random, so the same ceremony names the same credential twice.
    """

    issued: list[tuple[str, str, datetime]] = field(default_factory=list)
    revoked: list[str] = field(default_factory=list)

    def issue(self, *, aid: str, address: str, expires: datetime) -> Issued:
        self.issued.append((aid, address, expires))
        return Issued(
            grant=(f"-FAKE-GRANT-{aid}-{address}-{expires.isoformat()}").encode(),
            said=_fake_said(f"{aid}|{address}|{expires.isoformat()}"),
        )

    def revoke(self, *, said: str) -> None:
        """Records the name and ends nothing. There is no TEL here to append an event to.

        Deliberately not a no-op that forgets: the fake is what the prototype server runs on, and a
        caller has to be able to see that the verb was reached.
        """
        self.revoked.append(said)


def _fake_said(of: str) -> str:
    """A string the right shape for a SAID, standing in for one. Never a real digest."""
    raw = hashlib.blake2b(of.encode(), digest_size=32).digest()
    return "E" + base64.urlsafe_b64encode(raw).decode()[:43]
