"""The issuer port over imbu's control plane, so merti holds no issuer keys.

**This is the other arm of ``this.i`` @qnhbnf.** ``adapters.HetiIssuer`` puts a lockbox, a passcode,
an issuer AID and a registry inside merti — a public, unauthenticated, self-serve site. This class
puts them in a separate loopback-bound process instead and leaves merti holding nothing that can
sign a credential. Both implement the same port, so which one a deployment wires is a configuration
choice rather than a rewrite, which is what @t53nhw's seam was for.

**Only the ISSUER port, deliberately.** imbu also serves ``/resolutions`` and ``/verifications``,
and merti does not use them. imbu's ``resolve_other`` goes through heti's ``Lockbox.add_other``,
which writes an address-book entry that heti has no verb to remove — imbu carries that as its own
tick ``73xp``, "a public consumer grows the book by a contact per ceremony start". merti's local
identifier adapter avoids it by replaying an OOBI's bytes through heti's pure path and keeping no
contact at all. Routing resolution through imbu would import a retention problem merti had already
solved, and resolution needs no keys, which is the only thing imbu is being used for here.

**What merti still decides, and what it hands over.** merti names the recipient and builds the
attribute map; imbu names the schema, the registry and the issuing facet, because
``service.issue`` takes no schema and refuses outright when an instance "was never stood up to
issue". So one imbu instance is one credential family — which lands exactly where @g3lxeo's
"distinct issuer facet per credential family" wanted to be, by configuration rather than by merti
juggling schemas.

**Authentication is a bare key, no lockbox.** merti signs as a non-transferable ``B…`` AID — an
Ed25519 key whose public half IS the identifier — registered once with imbu as a configured
controller under its derive-then-configure rule (imbu @9lsumfcm). There is nothing to rotate and
nothing for a verifier to fetch. That answers the question imbu's tick ``2cja`` opened: imbu's
control plane now verifies both signer kinds, and this is the ephemeral one.

The signing goes through ``fiki`` directly, in plain RFC 9421, and never through ``heti.ephemeral``
(``this.i`` @6vwwglyb). imbu's control plane answers two dialects and picks between them on the
wire: a request carrying ``Signify-Resource`` is verified as heti's KERI flavour, and one without
it is offered to fiki, which finds the signer's key inline in ``keyid``. The plain arm covers
``@authority`` and ``@query``, which the KERI arm structurally cannot, so it is the stronger of the
two rather than merely the lighter. This does not remove heti from merti — ``adapters.py`` still
resolves KELs — but nothing on the SIGNING path holds any KERI now.
"""

from __future__ import annotations

import base64
import binascii
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone

import httpx
from fiki import sign_request

from . import errors, schemas
from .ports import Issued

ISSUANCES_PATH = "/v1/imbu/issuances"
"""imbu's control-plane route for minting and conveying. Its fixed-segment shape is imbu's URL
standard, so merti states the path rather than composing one."""

REVOCATIONS_PATH = "/v1/imbu/revocations"  # ~2qdq
"""imbu's control-plane route for ending a credential (``this.i`` @ybglap6e).

Reachable only from ``merti revoke``, never from merti's own HTTP surface, which is public and
unauthenticated. imbu answers ``{"said", "chain", "kel"}`` and merti reads none of it: a revocation
publishes rather than conveys, so there is nobody for merti to hand the bytes to."""

SIGNED_FIELDS = ("@method", "@authority", "@path", "@query", "content-digest")
"""What every request covers.

The first four are imbu's ``VANILLA_REQUIRED_COMPONENTS``, which are also fiki's ``DEFAULT_COVERED``
— written out rather than inherited, so a fiki that changed its defaults fails a test here instead
of quietly moving what merti signs. imbu writes the same set out for the same reason.

``content-digest`` is the fifth because imbu requires it among the covered components whenever
there is a body at all, on both dialects (``control/auth.py``:
``required = claim.required + ((CONTENT_DIGEST,) if body else ())``). A signature that covered the
method and path but not the body would authenticate a message that once came from merti rather than
the instruction merti actually sent. fiki refuses outright to sign a request that carries a body
whose digest the caller excluded, so this is belt and braces on merti's side of a guarantee fiki
already enforces.
"""

DEFAULT_TIMEOUT = 30.0
"""Longer than the identifier port's ten seconds: behind this call imbu anchors a registry event
and collects witness receipts, which is slower than fetching one KEL."""


@dataclass
class ImbuIssuer:
    """Ask imbu to mint and convey. merti keeps no key that could do it alone."""

    base_url: str
    key: object
    """A ``fiki.Key`` — a bare Ed25519 key whose public half is its own AID, no lockbox, no
    passcode. Nothing to rotate and nothing for imbu to fetch, because the request carries it."""
    entropy_bits: int
    message: str = "Proof that you control this email address."
    timeout: float = DEFAULT_TIMEOUT
    clock: Callable[[], datetime] = field(default=lambda: datetime.now(timezone.utc))
    transport: object = None
    """A test seam, the same one ``fetch_oobi`` and ``cli.main`` take."""

    def issue(self, *, aid: str, address: str, expires: datetime) -> Issued:
        body = json.dumps({
            "recipient": aid,
            "attributes": schemas.proof_of_control_attributes(
                address=address, expires=expires, entropy_bits=self.entropy_bits,
                asserted=self.clock(),
            ),
            "message": self.message,
        }, separators=(",", ":")).encode()

        where = f"{self.base_url.rstrip('/')}{ISSUANCES_PATH}"
        answer = self._signed_post(where, body, unreachable=errors.ISSUER_UNREACHABLE,
                                   refused=errors.ISSUER_REFUSED,
                                   unavailable=errors.ISSUER_UNAVAILABLE)
        return _granted(answer)

    def revoke(self, *, said: str) -> None:  # ~2qdq
        """End the credential named by ``said``. Publishes, conveys nothing (@ybglap6e).

        imbu's answer carries the grown chain and the issuer's KEL, and merti reads neither. A
        verifier learns that this credential is revoked by replaying the TEL, so there is nothing
        to deliver and nobody merti could deliver it to — merti's only channel to the holder is the
        email address the credential is about, which may be the thing they lost.

        ~2qdq — heti compares the SAID against the registry's single head, so a registry that has
        issued twice refuses to revoke the first as though it were never issued. That refusal
        travels out as imbu wrote it rather than being worked around here: a revocation that
        silently ended the wrong credential would be worse than one that refuses.
        """
        body = json.dumps({"said": said}, separators=(",", ":")).encode()
        where = f"{self.base_url.rstrip('/')}{REVOCATIONS_PATH}"
        self._signed_post(where, body, unreachable=errors.REVOCATION_UNREACHABLE,
                          refused=errors.REVOCATION_REFUSED,
                          unavailable=errors.REVOCATION_UNAVAILABLE)

    def _signed_post(self, where: str, body: bytes, *, unreachable, refused, unavailable):
        """Sign and send, or raise the code this caller says fits what went wrong.

        The codes are passed in rather than chosen here because a failure means different things on
        the two verbs — "nothing was issued" and "nothing was revoked, the credential still stands"
        are different facts to the person reading them, and one code covering both would make the
        reader guess which had happened.
        """
        # The WHOLE url, not the path: ``@authority`` and ``@query`` are derived components, so
        # fiki reads them off the URL merti is about to address rather than being told them.
        headers = {"content-type": "application/json"}
        # fiki computes the Content-Digest over the body it is handed and returns it among the
        # headers, which is why merti does not compute one: the guarantee fiki sells is that the
        # body it covered is the body it was given, and a digest merti made separately would be a
        # second opinion about the same bytes.
        headers.update(sign_request(key=self.key, method="POST", url=where,
                                    headers=headers, body=body, covered=SIGNED_FIELDS))
        try:
            with httpx.Client(timeout=self.timeout, transport=self.transport) as client:
                answer = client.post(where, content=body, headers=headers)
        except httpx.HTTPError as unanswered:
            raise unreachable(where=where) from unanswered
        # Only a 2xx is success, rather than anything under 400 (Copilot, PR #5). httpx does not
        # follow redirects by default, so a 301 or 307 from imbu or from a proxy in front of it
        # arrived here as an outcome nobody had accepted — harmless on issuance, which then found
        # no grant in the body and refused, and a straight fail-open on revocation, which reads
        # nothing and would have printed "revoked" over a request that never landed.
        if 200 <= answer.status_code < 300:
            return answer
        raise _refusal(answer, unavailable if _worth_retrying(answer.status_code) else refused)


RETRYABLE_STATUSES = frozenset({408, 425, 429})
"""The 4xx statuses that are about timing rather than about the request (Copilot, PR #5).

The disposition token on an error code is a promise about whether retrying could help
(``dev/standards/error-codes.md``), so a 429 reported under a ``.f`` code tells the reader the
opposite of the truth and costs them a retry that would have worked. Every other 4xx is imbu
judging what merti sent, which repeating will not change.
"""

PERMANENT_SERVER_STATUSES = frozenset({501, 505})
"""The 5xx statuses that are settled facts rather than bad moments.

501 and 505 are statements about what the far side implements, so a caller that kept retrying them
would be wrong for as long as it ran. Everything else in the 5xx range is treated as retryable
INCLUDING statuses no RFC defines — a fronting proxy emits 520 through 527 and 599, and those are
the deployment ``refusal_envelope.why_not_below_400`` is already worried about (glm, fix review on
PR #5). Listing the retryable ones instead would have defaulted an unknown 5xx to permanent, which
is the expensive direction to be wrong in: a wasted retry costs one request, and an abandoned
revocation that would have worked costs a credential nobody ends.
"""


def _worth_retrying(status: int) -> bool:
    """Whether this status says the far side is having trouble rather than judging the request."""
    if 500 <= status <= 599:
        return status not in PERMANENT_SERVER_STATUSES
    return status in RETRYABLE_STATUSES


def _granted(answer) -> Issued:
    """The grant and the SAID out of imbu's reply, or a refusal that says the reply was not one.

    A 200 carrying neither is imbu's defect rather than the claimant's, and it must not surface as
    a successful ceremony that handed over nothing.

    The SAID is demanded, not read opportunistically. It is the credential's only name and the sole
    handle for revoking it (@ybglap6e), and a reply that omits it leaves merti holding a credential
    it can never name again — which is a worse outcome to discover later than to refuse now, and
    is the shape of failure @g3lxeo asks for. imbu has answered with one since its @qibdz63o.

    **Present is not the same as usable** (Copilot, PR #5). Checking only that the keys exist let
    ``null``, ``""`` and whitespace through, and an ``Issued`` carrying one of those satisfies the
    invariant's letter while breaking the thing it is for: ``revoke`` would go on to post a
    non-name, and imbu would refuse it for a reason that describes neither side accurately. Size
    and shape before meaning, which is the same order everything else crossing a boundary here
    takes (``dev/standards/input-handling.md``).

    **And the decode is inside the guard, which is the whole point of having one** (glm, fix review
    on PR #5). It used to sit one frame up, so the string check passed and then
    ``base64.b64decode`` did the real work unguarded — leaving two ways out that the paragraph
    above claimed were closed. A non-blank grant that is not valid base64 (``"a"``, ``"pending"``)
    raised ``binascii.Error``, which is not a ``BakoboError``, straight past every coded boundary;
    and ``b64decode`` DISCARDS characters outside the alphabet unless told not to, so ``"!!!"``
    decoded quietly to ``b""`` and produced exactly the empty grant this function exists to refuse.
    ``validate=True`` is therefore load-bearing rather than tidy — and it is also what makes a
    separate empty-bytes check unnecessary. Under it, every non-blank string either refuses or
    yields at least one byte, because base64 has no spelling for "successfully nothing": bare
    padding is "Leading padding not allowed" and anything outside the alphabet is "Only base64
    data is allowed". A ``if not grant`` guard after this decode was written and then removed,
    having no input that could reach it, which the branch-coverage gate is what surfaced.
    """
    try:
        document = answer.json()
    except Exception as unreadable:
        raise errors.ISSUER_REFUSED(
            status=str(answer.status_code), code="-",
            because="the reply was not a JSON object") from unreadable
    # The isinstance is not belt and braces; it is the check the sentence above already promises
    # (kimi, fix review on PR #5). Narrowing the try to json() alone left the membership test and
    # the subscript below unprotected, so a body of `null`, `42` or `["grant", "said"]` — all
    # valid JSON, none of them an object — raised TypeError straight past this function, which
    # exists to stop exactly that. The version before this round caught it only by having
    # everything inside one `except Exception`, which is luck rather than a guard.
    if not isinstance(document, dict):
        raise errors.ISSUER_REFUSED(status=str(answer.status_code), code="-",
                                    because="the reply was not a JSON object")
    # Named one at a time, because "no grant and said" reported BOTH missing whenever either was
    # (Copilot, PR #5) — and the one that actually goes missing is `said`, against an imbu older
    # than @qibdz63o, which is precisely the case the operator needs named accurately.
    missing = [what for what in ("grant", "said") if what not in document]
    if missing:
        raise errors.ISSUER_REFUSED(
            status=str(answer.status_code), code="-",
            because=f"the reply carried no {' and no '.join(missing)}")
    found, named = document["grant"], document["said"]
    for value, what in ((found, "grant"), (named, "said")):
        if not isinstance(value, str) or not value.strip():
            raise errors.ISSUER_REFUSED(
                status=str(answer.status_code), code="-",
                because=f"the reply's {what} was present but empty")
    try:
        grant = base64.b64decode(found, validate=True)
    except (binascii.Error, ValueError) as undecodable:
        raise errors.ISSUER_REFUSED(
            status=str(answer.status_code), code="-",
            because="the reply's grant was not base64") from undecodable
    return Issued(grant=grant, said=named)


def _refusal(answer, code):
    """imbu's problem+json, carried through rather than flattened.

    imbu answers RFC 9457 with its own coded errors, and that code is the only part worth keeping —
    it names imbu's reason, which merti cannot restate and should not guess at. A refusal whose
    body is not a problem document at all still becomes a refusal, because the status already said
    so and inventing a cheerier reading of it would be worse.
    """
    try:
        document = answer.json()
        reason = document.get("code") or document.get("type") or "-"
        because = document.get("detail") or document.get("title") or "no reason given"
    except Exception:
        reason, because = "-", "the refusal was not a problem document"
    return code(status=str(answer.status_code), code=str(reason), because=str(because))
