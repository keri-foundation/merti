"""The ceremony: one state machine, ports at its edges, nothing about email in its shape.

The steps here are the ones a person walks in ``docs/ceremony-email.md``, and the two places the
flow leaves the browser are the two places a signature is required — over the challenge, and over
the emailed code (``this.i`` @j3q3fg). Between them the caller carries a token that lives as long as
the tab and the ceremony, and resumes nothing.

Resumption is by signing, not by a link or a cookie (``this.i`` @zzlbin): submitting an OOBI for an
identifier that already has a ceremony in flight returns that ceremony at the step it reached, with
a fresh challenge to sign. In-flight state is in memory under a TTL (``this.i`` @5ao43h), so a
restart drops it, and a person who lost the tab starts the same way they started the first time.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum

from . import code as code_mod, errors, oobi as oobis
from .ports import Identifiers, Issued, Issuer, Mailer

LIMITS = {"oobi": 2048, "signature": 4096, "address": 254, "code": 64, "token": 128}
"""What each submitted value may not exceed, per ``dev/standards/input-handling.md``: size before
shape, shape before meaning. The numbers are generous — none of these is a document — and their
job is to stop an unbounded value at the door, not to be a validation rule in disguise."""

CODE_BITS = code_mod.BITS
"""Entropy in the emailed code. `proof-of-control`'s `be` field records this in the credential, so
it is a published property of the ceremony rather than an implementation detail. Read from
:mod:`merti.code` rather than restated, so the published claim cannot drift from what is minted."""


class Stage(StrEnum):
    """Where a ceremony is. The names are the ones the surface uses, so they can be shown."""

    CHALLENGE = "challenge"
    ADDRESS = "address"
    CODE = "code"
    TERMS = "terms"
    ISSUED = "issued"


@dataclass
class Ceremony:
    """One ceremony in flight. Held in memory, keyed by AID, swept by TTL."""

    aid: str
    witnesses: tuple[str, ...]
    stage: Stage
    nonce: str
    token: str
    expires: datetime
    address: str | None = None
    code: str | None = None
    grant: bytes | None = None
    said: str | None = None
    """The credential's only name, kept from the moment of issuance (``this.i`` @qisa6jvt).

    In memory with the rest of the ceremony and under the same TTL, so a restart drops it. That is
    ~3zsw's problem and this field does not solve it; what it does is make the name present to be
    persisted, rather than something later work has to go looking for.
    """


@dataclass(frozen=True)
class Challenge:
    """What step three hands back: who I resolved, and what to sign next."""

    aid: str
    witnesses: tuple[str, ...]
    stage: Stage
    nonce: str


def _valid_address(value: str) -> bool:
    """One ordinary address. Deliberately permissive — the oracle is the real test."""
    local, sep, domain = value.partition("@")
    return bool(local) and sep == "@" and "." in domain and "@" not in domain


class Merti:
    """The service. One instance holds every ceremony in flight."""

    def __init__(self, *, identifiers: Identifiers, mailer: Mailer, issuer: Issuer,
                 clock=None, entropy=None, nonce=None, ttl: timedelta = timedelta(minutes=30),
                 validity: timedelta = timedelta(days=30)) -> None:
        self._identifiers = identifiers
        self._mailer = mailer
        self._issuer = issuer
        self._clock = clock or (lambda: datetime.now())
        self._entropy = entropy or code_mod.mint
        # The challenge nonce is NOT the emailed code and must not share its entropy. A code is
        # retyped by a person, so it is eight Crockford characters; a nonce is handled by tooling
        # end to end, so there is nothing to buy by shortening it and 256 bits costs nothing.
        self._nonce = nonce or (lambda: secrets.token_urlsafe(32))
        self._ttl = ttl
        self._validity = validity
        self._by_aid: dict[str, Ceremony] = {}
        self._by_token: dict[str, str] = {}

    # -- entry ------------------------------------------------------------------------------

    def begin(self, *, oobi: str) -> Challenge:
        """Step three. Resolve an identifier, then start or resume its ceremony."""
        self._bound(oobi, field="oobi")
        if not oobis.valid(oobi):
            raise errors.OOBI_MALFORMED()
        resolved = self._identifiers.resolve(oobi=oobi)
        existing = self._live(resolved.aid)
        if existing is None:
            existing = Ceremony(aid=resolved.aid, witnesses=resolved.witnesses,
                                stage=Stage.CHALLENGE, nonce="", token="",
                                expires=self._clock() + self._ttl)
            self._by_aid[resolved.aid] = existing
        existing.witnesses = resolved.witnesses
        existing.nonce = self._nonce()
        self._touch(existing)
        return Challenge(aid=existing.aid, witnesses=existing.witnesses, stage=existing.stage,
                         nonce=existing.nonce)

    def prove(self, *, aid: str, signature: str) -> tuple[str, Stage]:
        """Step four. Check the signature over the challenge, and hand back a ceremony token."""
        self._bound(signature, field="signature")
        ceremony = self._live(aid)
        if ceremony is None:
            raise errors.CEREMONY_MISSING(aid=aid)
        self._check_signature(ceremony, data=ceremony.nonce.encode(), signature=signature)
        if ceremony.stage is Stage.CHALLENGE:
            ceremony.stage = Stage.ADDRESS
        self._retoken(ceremony)
        self._touch(ceremony)
        return ceremony.token, ceremony.stage

    # -- the ceremony proper ----------------------------------------------------------------

    def offer_address(self, *, token: str, address: str, consent: bool) -> None:
        """Step five and six. Take the address, having been told what I keep, and send a code."""
        self._bound(address, field="address")
        ceremony = self._held(token)
        self._demand(ceremony, Stage.ADDRESS)
        if not consent:
            raise errors.CONSENT_MISSING()
        if not _valid_address(address):
            raise errors.ADDRESS_MALFORMED()
        ceremony.address = address
        ceremony.code = self._entropy()
        self._mailer.send(address=address, code=ceremony.code)
        ceremony.stage = Stage.CODE
        self._touch(ceremony)

    def prove_address(self, *, token: str, code: str, signature: str) -> None:
        """Step six, answered. The code comes back signed, so it is bound to the same identifier."""
        typed = code
        self._bound(typed, field="code")
        self._bound(signature, field="signature")
        ceremony = self._held(token)
        self._demand(ceremony, Stage.CODE)
        # Verified over the bytes the claimant actually signed — the code AS TYPED — while the
        # comparison below reads both sides Crockford's way. The signature proves who typed it;
        # normalization decides whether what they typed is the code.
        self._check_signature(ceremony, data=typed.encode(), signature=signature)
        if not secrets.compare_digest(code_mod.normalize(typed),
                                      code_mod.normalize(ceremony.code or "")):
            raise errors.CODE_MISMATCH(aid=ceremony.aid)
        ceremony.stage = Stage.TERMS
        self._touch(ceremony)

    def issue(self, *, token: str) -> Issued:
        """Step eight. Mint and hand over — the claimant's admit is what accepts the terms."""
        ceremony = self._held(token)
        self._demand(ceremony, Stage.TERMS)
        issued = self._issuer.issue(aid=ceremony.aid, address=ceremony.address or "",
                                    expires=self._clock() + self._validity)
        ceremony.grant, ceremony.said = issued.grant, issued.said
        ceremony.stage = Stage.ISSUED
        self._touch(ceremony)
        return issued

    def stage(self, *, token: str) -> Stage:
        """What step the caller is on, for a tab that reloaded without losing its token."""
        return self._held(token).stage

    def identify(self, *, token: str) -> str:
        """Whose ceremony a token names, so a binding can refuse a token used against another."""
        return self._held(token).aid

    def credential(self, *, token: str) -> str | None:
        """What this ceremony issued, by name, or ``None`` if it has not issued yet.

        ``None`` rather than an empty string, because "no credential" and "a credential with an
        empty name" are different facts and only one of them is ever true here (@qisa6jvt).
        """
        return self._held(token).said

    # -- internals --------------------------------------------------------------------------

    def _bound(self, value: str, *, field: str) -> None:
        limit = LIMITS[field]
        if len(value) > limit:
            raise errors.TOO_LONG(field=field, length=len(value), limit=limit)

    def _live(self, aid: str) -> Ceremony | None:
        """The ceremony for an AID, or None — expired is indistinguishable from never-existed."""
        ceremony = self._by_aid.get(aid)
        if ceremony is None:
            return None
        if ceremony.expires <= self._clock():
            self._forget(ceremony)
            return None
        return ceremony

    def _held(self, token: str) -> Ceremony:
        """The ceremony a token names, or a refusal that says nothing about which failed."""
        self._bound(token, field="token")
        aid = self._by_token.get(token)
        if aid is None:
            raise errors.TOKEN_INVALID()
        ceremony = self._live(aid)
        if ceremony is None:
            raise errors.TOKEN_INVALID()
        return ceremony

    def _check_signature(self, ceremony: Ceremony, *, data: bytes, signature: str) -> None:
        if not self._identifiers.verify(aid=ceremony.aid, data=data, signature=signature):
            raise errors.CHALLENGE_SIG_MISMATCH(aid=ceremony.aid)

    def _demand(self, ceremony: Ceremony, stage: Stage) -> None:
        if ceremony.stage is not stage:
            raise errors.STAGE_CONFLICT(aid=ceremony.aid, stage=ceremony.stage.value)

    def _retoken(self, ceremony: Ceremony) -> None:
        self._by_token.pop(ceremony.token, None)
        ceremony.token = secrets.token_urlsafe(32)
        self._by_token[ceremony.token] = ceremony.aid

    def _touch(self, ceremony: Ceremony) -> None:
        ceremony.expires = self._clock() + self._ttl

    def _forget(self, ceremony: Ceremony) -> None:
        self._by_aid.pop(ceremony.aid, None)
        self._by_token.pop(ceremony.token, None)
