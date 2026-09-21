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
                                   refused=errors.ISSUER_REFUSED)
        grant, said = _granted(answer)
        return Issued(grant=base64.b64decode(grant), said=said)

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
                          refused=errors.REVOCATION_REFUSED)

    def _signed_post(self, where: str, body: bytes, *, unreachable, refused):
        """Sign and send, or raise the code this caller says fits what went wrong.

        The two codes are passed in rather than chosen here because a failure means different
        things on the two verbs — "nothing was issued" and "nothing was revoked, the credential
        still stands" are different facts to the person reading them, and one code covering both
        would make the reader guess which had happened.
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
        if answer.status_code >= 400:
            raise _refusal(answer, refused)
        return answer


def _granted(answer) -> tuple[str, str]:
    """The grant and the SAID out of imbu's reply, or a refusal that says the reply was not one.

    A 200 carrying neither is imbu's defect rather than the claimant's, and it must not surface as
    a successful ceremony that handed over nothing.

    The SAID is demanded, not read opportunistically. It is the credential's only name and the sole
    handle for revoking it (@ybglap6e), and a reply that omits it leaves merti holding a credential
    it can never name again — which is a worse outcome to discover later than to refuse now, and
    is the shape of failure @g3lxeo asks for. imbu has answered with one since its @qibdz63o.
    """
    try:
        document = answer.json()
        found, named = document["grant"], document["said"]
    except Exception as unreadable:
        raise errors.ISSUER_REFUSED(
            status=str(answer.status_code), code="-",
            because="the reply carried no grant and said") from unreadable
    return found, named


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
