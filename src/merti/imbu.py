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

The signing goes through ``heti.ephemeral``, not through ``fiki`` directly, and the reason is
narrow: imbu verifies with heti's KERI dialect, which covers ``signify-resource`` and
``signify-timestamp`` rather than plain RFC 9421. heti's ephemeral bundle is itself a translation
layer over fiki, so this is the same implementation either way — using heti's entry point is what
guarantees the dialect matches the one on the far side.
"""

from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone

import httpx
from heti.ephemeral import sign_request

from . import errors, schemas

ISSUANCES_PATH = "/v1/imbu/issuances"
"""imbu's control-plane route for minting and conveying. Its fixed-segment shape is imbu's URL
standard, so merti states the path rather than composing one."""

SIGNED_FIELDS = (
    "Signify-Resource", "@method", "@path", "Signify-Timestamp", "Content-Digest",
)
"""What every request covers.

``Content-Digest`` is beyond heti's ``DEFAULT_FIELDS`` and is not optional here: imbu requires it
among the covered components whenever there is a body at all
(``control/auth.py``: ``required = REQUIRED_COMPONENTS + ((CONTENT_DIGEST,) if body else ())``).
A signature that covered the method and path but not the body would authenticate a message that
once came from merti rather than the instruction merti actually sent.
"""

DEFAULT_TIMEOUT = 30.0
"""Longer than the identifier port's ten seconds: behind this call imbu anchors a registry event
and collects witness receipts, which is slower than fetching one KEL."""


def content_digest(body: bytes) -> str:
    """The RFC 9530 Content-Digest, in the one algorithm imbu accepts."""
    return "sha-256=:" + base64.b64encode(hashlib.sha256(body).digest()).decode() + ":"


@dataclass
class ImbuIssuer:
    """Ask imbu to mint and convey. merti keeps no key that could do it alone."""

    base_url: str
    key: object
    """A ``heti.ephemeral.EphemeralKey`` — a bare Ed25519 key, no lockbox, no passcode."""
    entropy_bits: int
    message: str = "Proof that you control this email address."
    timeout: float = DEFAULT_TIMEOUT
    clock: Callable[[], datetime] = field(default=lambda: datetime.now(timezone.utc))
    transport: object = None
    """A test seam, the same one ``fetch_oobi`` and ``cli.main`` take."""

    def issue(self, *, aid: str, address: str, expires: datetime) -> bytes:
        body = json.dumps({
            "recipient": aid,
            "attributes": schemas.proof_of_control_attributes(
                address=address, expires=expires, entropy_bits=self.entropy_bits,
                asserted=self.clock(),
            ),
            "message": self.message,
        }, separators=(",", ":")).encode()

        headers = {"content-type": "application/json", "content-digest": content_digest(body)}
        headers.update(sign_request(key=self.key, method="POST", path=ISSUANCES_PATH,
                                    headers=headers, fields=SIGNED_FIELDS))
        answer = self._post(body, headers)
        return base64.b64decode(_granted(answer))

    def _post(self, body: bytes, headers: dict):
        where = f"{self.base_url.rstrip('/')}{ISSUANCES_PATH}"
        try:
            with httpx.Client(timeout=self.timeout, transport=self.transport) as client:
                answer = client.post(where, content=body, headers=headers)
        except httpx.HTTPError as unreachable:
            raise errors.ISSUER_UNREACHABLE(where=where) from unreachable
        if answer.status_code >= 400:
            raise _refusal(answer)
        return answer


def _granted(answer) -> str:
    """The grant out of imbu's reply, or a refusal that says the reply was not one.

    A 200 carrying no grant is imbu's defect rather than the claimant's, and it must not surface as
    a successful ceremony that handed over nothing.
    """
    try:
        found = answer.json()["grant"]
    except Exception as unreadable:
        raise errors.ISSUER_REFUSED(status=str(answer.status_code), code="-",
                                    because="the reply carried no grant") from unreadable
    return found


def _refusal(answer):
    """imbu's problem+json, carried through rather than flattened.

    imbu answers RFC 9457 with its own coded errors, and that code is the only part worth keeping —
    it names imbu's reason, which merti cannot restate and should not guess at. A refusal whose
    body is not a problem document at all still becomes a refusal, because the status already said
    so and inventing a cheerier reading of it would be worse.
    """
    try:
        document = answer.json()
        code = document.get("code") or document.get("type") or "-"
        because = document.get("detail") or document.get("title") or "no reason given"
    except Exception:
        code, because = "-", "the refusal was not a problem document"
    return errors.ISSUER_REFUSED(status=str(answer.status_code), code=str(code),
                                 because=str(because))
