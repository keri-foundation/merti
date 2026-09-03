"""The real adapters — heti behind merti's ports. Only the identifier seam so far (``~2gqn``).

**No lockbox, and that is a decision rather than a shortcut.** heti's ``Lockbox.add_other`` would
also resolve an OOBI, and it corroborates across the identifier's own witnesses, which is stronger
than what this does. It is not used, for two reasons. It writes a permanent address-book entry —
``_contacts.set`` — and heti has no verb that removes one, so every ceremony *start*, abandoned
runs and bot traffic included, would leave a contact merti could never drop. And nothing downstream
wants it: heti's ``ipex.grant`` takes ``recipient`` as a plain AID string, so even issuance never
needs the claimant in an address book. What remains is heti's pure path, which
``resolve_key_state``'s own docstring describes as serving "the third party re-verifying from
public bytes… who has no watcher set and no provenance to offer". That is exactly merti.

Merti will still hold a lockbox for its own issuer identifier when ``~2kbv`` lands — and may not,
if ``this.i`` @qnhbnf resolves toward imbu. Neither changes this module: verifying a stranger's
signature and signing as oneself are different postures, and this one stays stateless.

**The adapter remembers where to look, never what it saw.** ``Identifiers.verify`` receives an AID
and no OOBI, so something between the two calls has to carry the address. Holding the evidence
itself was the obvious move and is the wrong one: a KEL is unbounded up to the fetch cap, the
endpoint that fills this map is unauthenticated, and that combination is a memory-exhaustion door
standing open (``~6imv``). A URL per live ceremony is bounded by construction. Re-reading also
answers against *current* key state, which is what makes the rotation case in
``CHALLENGE_SIG_MISMATCH``'s hint honest rather than aspirational.

**Two heti ``ValueError``s are ordinary input here.** heti raises them where a calling programmer
handed it the wrong thing — an unparseable AID, an unparseable signature — because in heti's world
that never crosses a wire (heti ``@cohnne``). In merti both arrive from a stranger's paste, so each
gets a named door: a malformed AID is ``OOBI_MALFORMED``, and an unreadable signature is a *no*
rather than a crash.
"""

from __future__ import annotations

import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta

import httpx
from bakobo.errors import BakoboError
from heti.anchored.consume import resolve as anchored
from heti.anchored.consume.types import Evidence, Segment

from . import errors
from .ports import Resolved

OOBI_FETCH_CAP = 32 * 1024 * 1024
"""The most merti will read from an OOBI, matching heti's own ``FETCH_CAP``.

Deliberately the same number rather than a stricter one of merti's own: these are the bytes heti
would have fetched had ``add_other`` been used, and a merti that refused what heti accepts would
turn one library's bound into two disagreeing ones.
"""

DEFAULT_TIMEOUT = 10.0
"""Seconds to wait on a stranger's witness. heti's ``add_other`` uses the same default."""


def _aid_in(oobi: str) -> str:
    """The AID an OOBI names, or ``OOBI_MALFORMED``.

    ``/oobi/<aid>/<role>`` and nothing else, which is the only form heti resolves — the bare
    ``/oobi`` self-introduction and the ``.well-known`` path do not say whose they are, and
    guessing between them is how the wrong key state gets learned. heti refuses the other shapes
    with a ``TypeError`` because to heti they are a programmer's mistake; here they are what a
    person pasted, so this is merti's door rather than a translation of heti's.
    """
    parts = [part for part in urllib.parse.urlparse(oobi).path.split("/") if part]
    if len(parts) < 2 or parts[0] != "oobi":
        raise errors.OOBI_MALFORMED()
    return parts[1]


def fetch_oobi(oobi: str, timeout: float = DEFAULT_TIMEOUT, *,
               cap: int = OOBI_FETCH_CAP, transport=None) -> bytes:
    """GET an OOBI, bounded, and translate every way it can fail into one merti code.

    The body is read in chunks and stopped at ``cap``, never checked against ``Content-Length``:
    that header is chosen by whoever sent the body, may lie, and is absent on a chunked reply, so
    testing it protects nothing while looking as though it does. Stopping mid-read is why the
    bound lives here and not in the adapter — by the time bytes are returned it is too late to
    refuse to hold them, which is what an injected fetch in a test is quietly opting out of.

    ``transport`` is a test seam, the same one ``cli.main`` gives waitress.
    """
    try:
        with httpx.Client(timeout=timeout, transport=transport) as client:
            with client.stream("GET", oobi) as answer:
                answer.raise_for_status()
                held = bytearray()
                for chunk in answer.iter_bytes():
                    held += chunk
                    if len(held) > cap:
                        raise errors.OOBI_OVERSIZE(oobi=oobi, cap=str(cap))
    except httpx.HTTPError as failure:
        raise errors.OOBI_UNREACHABLE(oobi=oobi) from failure
    return bytes(held)


@dataclass
class HetiIdentifiers:
    """Key state read from an OOBI's own bytes, and signatures checked against it."""

    fetch: Callable[[str, float], bytes] = fetch_oobi
    timeout: float = DEFAULT_TIMEOUT
    ttl: timedelta = timedelta(minutes=30)
    """How long a resolution stays usable. Matches ``Merti``'s ceremony TTL, because the two
    expire for the same reason and a shorter one here would strand a live ceremony."""
    clock: Callable[[], datetime] = field(default=lambda: datetime.now())
    _where: dict[str, tuple[str, datetime]] = field(default_factory=dict, repr=False)

    @property
    def remembered(self) -> int:
        """How many live resolutions are held. For tests and for whoever watches the process."""
        return len(self._where)

    def resolve(self, *, oobi: str) -> Resolved:
        aid = _aid_in(oobi)
        verdict = self._replay(aid, oobi)
        self._sweep()
        self._where[aid] = (oobi, self.clock() + self.ttl)
        return Resolved(aid=aid, witnesses=verdict.key_state.witnesses)

    def verify(self, *, aid: str, data: bytes, signature: str) -> bool:
        held = self._where.get(aid)
        if held is None or held[1] <= self.clock():
            self._sweep()
            raise errors.IDENTIFIER_UNRESOLVED(aid=aid)
        try:
            anchored.verify(aid=aid, data=data, signature=signature,
                            evidence=self._evidence(aid, held[0]))
        except ValueError:
            # Not a signature heti can even parse. In heti that is a programmer error; here it is
            # somebody pasting the wrong line out of a terminal, and the honest answer is no.
            return False
        except BakoboError as refusal:
            # A signature that read cleanly and did not agree with the key state. Anything else —
            # nothing reachable, no key state established — is not a "no" and travels on.
            if refusal.code != _SIG_MISMATCH:
                raise
            return False
        return True

    # -- the parts that touch heti ------------------------------------------------------------

    def _evidence(self, aid: str, oobi: str) -> Evidence:
        """One unattributed segment: bytes merti fetched itself, endorsed by nobody.

        ``source=None`` is the truthful description and it costs nothing merti was using — the
        segment counts toward no threshold, and ``resolve_key_state`` requires none by default
        precisely for a caller with no watcher set. Corroboration is what witnesses are for, and
        merti asking them is a larger design than this seam (``~5k7a``).
        """
        return Evidence(parts=(Segment(stream=anchored.genusify(self.fetch(oobi, self.timeout)),
                                       source=None),))

    def _replay(self, aid: str, oobi: str):
        """Establish key state, translating heti's unparseable-AID ``ValueError`` at the door."""
        try:
            return anchored.resolve_key_state(aid=aid, evidence=self._evidence(aid, oobi))
        except ValueError as unreadable:
            raise errors.OOBI_MALFORMED() from unreadable

    def _sweep(self) -> None:
        """Drop what has expired. On every resolution, so the map tracks live ceremonies."""
        now = self.clock()
        self._where = {aid: held for aid, held in self._where.items() if held[1] > now}


_SIG_MISMATCH = "e.proof.sig.f"
"""heti's ``DATA_SIG_MISMATCH``, matched by code rather than by class.

By code because that is the identity the substrate's error machinery guarantees, and because
catching heti's exception class would make merti's refusal depend on which module heti raises
from — a detail heti is free to move and merti has no business knowing.
"""
