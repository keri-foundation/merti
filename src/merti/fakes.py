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

from dataclasses import dataclass, field
from datetime import datetime

from . import errors
from .ports import Resolved


def fake_signature(data: bytes) -> str:
    """What :class:`FakeIdentifiers` will accept for ``data``. The surface shows this to the user."""
    return f"signed:{data.decode()}"


@dataclass
class FakeIdentifiers:
    """Resolves an OOBI to the AID in its last path segment. Reaches nothing, verifies by string."""

    unreachable: set[str] = field(default_factory=set)
    witnesses: tuple[str, ...] = ("BFake0Witness", "BFake1Witness")

    def resolve(self, *, oobi: str) -> Resolved:
        if oobi in self.unreachable:
            raise errors.OOBI_UNREACHABLE(oobi=oobi)
        return Resolved(aid=oobi.rsplit("/", 1)[-1], witnesses=self.witnesses)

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
    """Hands back bytes shaped like a grant and signifying nothing."""

    issued: list[tuple[str, str, datetime]] = field(default_factory=list)

    def issue(self, *, aid: str, address: str, expires: datetime) -> bytes:
        self.issued.append((aid, address, expires))
        return (f"-FAKE-GRANT-{aid}-{address}-{expires.isoformat()}").encode()
