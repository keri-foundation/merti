"""The real adapters — heti behind merti's ports: the identifier seam and the issuer.

**No lockbox, and that is a decision rather than a shortcut.** heti's ``Lockbox.add_other`` would
also resolve an OOBI, and it corroborates across the identifier's own witnesses, which is stronger
than what this does. It is not used, for two reasons. It writes a permanent address-book entry —
``_contacts.set`` — and heti has no verb that removes one, so every ceremony *start*, abandoned
runs and bot traffic included, would leave a contact merti could never drop. And nothing downstream
wants it: heti's ``ipex.grant`` takes ``recipient`` as a plain AID string, so even issuance never
needs the claimant in an address book. What remains is heti's pure path, which
``resolve_key_state``'s own docstring describes as serving "the third party re-verifying from
public bytes… who has no watcher set and no provenance to offer". That is exactly merti.

:class:`HetiIssuer` below DOES hold a lockbox, and that asymmetry is the point rather than an
inconsistency: verifying a stranger's signature and signing as oneself are different postures, and
only the second one needs keys. ``this.i`` @qnhbnf carries the open question of whether even that
belongs here or in imbu.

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

import asyncio
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

import httpx
from bakobo.errors import BakoboError
from heti.anchored.consume import resolve as anchored
from heti.anchored.consume.types import Evidence, Segment

from . import errors, oobi as oobis, schemas
from .ports import Issued, Resolved

OOBI_FETCH_CAP = 32 * 1024 * 1024
"""The most merti will read from an OOBI, matching heti's own ``FETCH_CAP``.

Deliberately the same number rather than a stricter one of merti's own: these are the bytes heti
would have fetched had ``add_other`` been used, and a merti that refused what heti accepts would
turn one library's bound into two disagreeing ones.
"""

DEFAULT_TIMEOUT = 10.0
"""Seconds to wait on a stranger's witness. heti's ``add_other`` uses the same default."""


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
        aid = oobis.aid_in(oobi)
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


def _run(coroutine):
    """Drive one of heti's async verbs from a synchronous WSGI handler.

    ``asyncio.run`` per call, which is heti's own convention from sync code rather than a bridge
    merti invented — heti's TUI funnels every async verb through exactly this
    (``heti/tui/commands.py``), and it is safe because heti opens its ``httpx.AsyncClient`` inside
    ``async with`` per call, so nothing loop-bound outlives the loop.

    It blocks the calling waitress worker for the duration. That is affordable because waitress is
    a thread pool and not hio's single nonblocking cycle, but the pool defaults to four, so four
    concurrent issuances saturate it (``~6imv`` should be set against that number).
    """
    return asyncio.run(coroutine)


@dataclass
class HetiIssuer:
    """Mint a proof-of-control credential and hand it over, always both (``ports.py``).

    **This is the adapter that makes merti hold key material**, and the one ``this.i`` @qnhbnf is
    about: a lockbox, a passcode, an issuer AID and the registry under it. The identifier port
    deliberately holds none of that; this one cannot avoid it, because signing as oneself is what
    issuing *is*. If @qnhbnf resolves toward imbu, this class is what an imbu-client adapter
    replaces, and nothing else in merti changes.

    Construction is deliberately not done here. Opening a lockbox, minting a facet and creating a
    registry are ceremonies with operational consequences — a passcode, a witness posture, an
    anchored registry inception — and burying them in a constructor would let a restart quietly
    mint a second issuer identity. :func:`open_issuer` does it once, explicitly.
    """

    facet: object
    """heti's ``OwnFacet`` for the issuing identity."""
    registry: object
    """The registry credentials are issued into."""
    schema: str
    """SAID of the proof-of-control schema, already in the lockbox's immutable tier."""
    rules: dict
    """The governance framework's rules section, carried verbatim into every credential."""
    entropy_bits: int
    """What the emailed code was worth, as the schema's ``be``.

    Passed in and computed from the ceremony's own code length rather than written here as a
    number, so shortening the code cannot silently leave merti asserting the old strength.
    """
    clock: Callable[[], datetime] = field(default=lambda: datetime.now(timezone.utc))

    def issue(self, *, aid: str, address: str, expires: datetime) -> Issued:
        issuance = _run(self.registry.issue(
            schema=self.schema,
            attributes=schemas.proof_of_control_attributes(
                address=address, expires=expires, entropy_bits=self.entropy_bits,
                asserted=self.clock(),
            ),
            issuee=aid,
            rules=self.rules,
        ))
        grant = self.facet.grant(
            recipient=aid, issuance=issuance,
            message="Proof that you control this email address.",
        )
        return Issued(grant=grant, said=_said_of(self.facet, issuance))

    def revoke(self, *, said: str) -> None:
        """End the credential named by ``said``. Publishes, conveys nothing (@ybglap6e).

        heti's ``Revocation`` carries the grown chain and the KEL, and merti drops both for the
        same reason the imbu arm does: a verifier learns by replaying the TEL, so there is nothing
        to deliver.

        heti reads the credential's state off the settled TEL rather than the registry's head
        (heti 56ab0a5), so any credential the registry still attests can be ended, not only its
        most recent. heti's refusals (``NOT_ISSUED``, ``ALREADY_REVOKED``) travel out untranslated,
        which is this module's standing boundary: heti owns its own failures and merti does not
        re-mint them.
        """
        _run(self.registry.revoke(said=said))


def _said_of(facet, issuance) -> str:  # ~3ugk
    """The SAID of the credential just issued, asked of heti rather than read out of its bytes.

    heti's ``Issuance`` carries acdc, chain, kel and the nonce paths, and no SAID, so the name of
    what was just minted has to be recovered. merti does NOT parse the ACDC to get it: those bytes
    are genus-pinned, and reading them would mean merti knowing heti's serialization convention and
    reaching past the boundary where heti owns keripy — the same boundary @qnhbnf keeps the grant
    itself on the far side of.

    So it asks heti, through the one public reader there is. ``credentials(role="issued")`` returns
    what the facet retained together with the SAID heti read off it, and the entry whose bytes are
    the ones just handed back IS the credential just issued — byte equality, not a heuristic, since
    both are the same pinned serialization heti kept a moment ago.

    ~3ugk — that listing reads and parses every row, so this is O(n) in everything this facet has
    ever issued, on every issuance. It is imbu's ``_said_of`` almost verbatim, which is a second
    copy of a known-bad workaround and is carried on purpose (@qisa6jvt): the alternative was an
    arm of the port that cannot name what it minted. One line in heti retires both.

    A missing entry would be heti contradicting itself — it retains what it issues before it
    returns — so the KeyError surfaces as merti's own defect rather than being dressed up as a
    refusal a claimant could act on.
    """
    kept = {entry.acdc: entry.said for entry in facet.credentials(role="issued")}
    return kept[issuance.acdc]


def open_issuer(*, home: str, passcode: str, alias: str, witnesses, schema_raw: bytes,
                rules: dict, entropy_bits: int, toad: int | None = None) -> HetiIssuer:
    """Open the issuer's lockbox, or create it the first time, and return the adapter.

    **Re-entrant on purpose.** A restart must reopen the identity it already has rather than mint a
    second one: an issuer AID is not a cache, credentials already carry it, and two of them means
    half the corpus traces to an identifier nobody designated witnesses for. So an existing home is
    opened and its facet and registry are looked up by alias; only a home that does not exist yet
    mints anything.

    ``witnesses`` has no default, mirroring heti's own refusal to supply one (``@0wrjurj0``) and
    imbu's refusal to let ``init`` proceed without a stated posture. A witnessless issuer is a
    defensible choice for a first run against Bakobo's own pool — it is not a defensible ACCIDENT.
    Pass an empty tuple to say none on purpose.
    """
    import pathlib
    from heti.anchored.produce.lockbox import Lockbox

    box = (Lockbox.open(path=home, passcode=passcode)
           if pathlib.Path(home).exists()
           else Lockbox.create(path=home, passcode=passcode))

    said = box.learn_schema(raw=schema_raw)
    existing = next((f for f in box.facets() if getattr(f, "alias", None) == alias), None)
    if existing is None:
        facet = _run(box.mint(witnesses=tuple(witnesses), toad=toad, alias=alias))
        registry = _run(facet.create_registry(alias=alias))
    else:
        facet = existing
        found = facet.registries()
        registry = found[0] if found else _run(facet.create_registry(alias=alias))

    return HetiIssuer(facet=facet, registry=registry, schema=said, rules=rules,
                      entropy_bits=entropy_bits)


SUBJECT = "Your Bakobo email proof-of-control code"

BODY = """\
Your code is:

    {code}

Paste it back into the page you left open, and sign it the same way you signed the challenge.
The code is worth nothing on its own — an unsigned paste cannot finish anybody's ceremony,
including yours.

If you did not ask for this, nothing has been issued to you and you can ignore this message.

Not in your inbox a minute from now? Check your spam folder. Mail from a new sender is the
single most common thing that goes wrong here, and it is usually this.
"""


@dataclass
class SmtpMailer:
    """The oracle: it puts entropy somewhere only the address's controller can read.

    Every other ceremony type replaces this class and nothing else (``ports.py``), which is why the
    copy lives here rather than in the state machine — a DNS ceremony has no inbox to write to.

    **The copy carries two things the walkthrough demands**, and they are requirements rather than
    politeness. The spam-folder line is there because mail from a new sender going to spam is "the
    most common failure in the whole ceremony and the one most likely to be blamed on me"
    (``docs/ceremony-email.md``). And the note that the code is worthless unsigned is what stops a
    recipient of a misdirected code from believing they have been handed something dangerous.

    ``smtp`` is the connection factory — ``smtplib.SMTP`` in a deployment, a recorder in the suite.
    It is injected for the same reason ``cli.main`` injects waitress: so every line here is drivable
    without a mail server, which is the only way this code is exercised at all before the first
    deployment.
    """

    host: str
    port: int
    sender: str
    username: str | None = None
    password: str | None = None
    starttls: bool = True
    timeout: float = 15.0
    smtp: Callable = None  # set in __post_init__ so the default is not a hard import at module load
    clock: Callable[[], datetime] = field(default=lambda: datetime.now(timezone.utc))

    def __post_init__(self) -> None:
        if self.smtp is None:
            import smtplib
            self.smtp = smtplib.SMTP

    def send(self, *, address: str, code: str) -> None:
        message = self._compose(address=address, code=code)
        try:
            with self.smtp(self.host, self.port, timeout=self.timeout) as connection:
                if self.starttls:
                    connection.starttls()
                if self.username is not None:
                    connection.login(self.username, self.password)
                connection.send_message(message)
        except OSError as failure:
            # smtplib raises SMTPException (an OSError) for a refusal and socket errors for the
            # rest; both mean the same thing to the person waiting, and both are worth retrying.
            raise errors.MAIL_UNDELIVERABLE(address=address) from failure

    def _compose(self, *, address: str, code: str):
        from email.message import EmailMessage
        from email.utils import format_datetime, make_msgid

        message = EmailMessage()
        message["From"] = self.sender
        message["To"] = address
        message["Subject"] = SUBJECT
        message["Date"] = format_datetime(self.clock())
        message["Message-ID"] = make_msgid()
        # Deliverability, not decoration: an unsubscribe-less transactional mail from a new sender
        # is what spam filters are most suspicious of, and Auto-Submitted keeps well-behaved
        # autoresponders from answering a code back to us.
        message["Auto-Submitted"] = "auto-generated"
        message.set_content(BODY.format(code=code))
        return message
