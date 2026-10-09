"""merti's error codes.

Every code is minted here as a module-scope literal, per ``dev/standards/error-codes.md``: the
sorter says whether it defeats an intention, the descriptor says what kind of obstacle it was, and
the trailing disposition says whether trying again could help.

Two boundaries worth stating, because both are places a reader would reasonably expect a code that
is not here. **heti owns its own failures.** When the identifier port is a real heti adapter, a
resolution that reaches a host but establishes no key history raises heti's ``e.state.missing.kel.r``
and a non-transferable AID raises its ``e.feature.unsupported.aid.nontrans.f``; merti surfaces those
rather than re-minting them (``docs/ceremony-email.md``). **A missing ceremony and an expired one
share one code.** Distinguishing them would tell a stranger that some AID had a ceremony here, which
is exactly the correlation the privacy posture refuses (``this.i`` @g3lxeo).
"""

from __future__ import annotations

from bakobo.errors import ErrorCode

OOBI_MALFORMED = ErrorCode(
    "e.input.format.oobi.f",
    "That does not look like an OOBI.",
    detail="The value submitted as an OOBI is not a web address that names an identifier.",
    hint="An OOBI is a URL with /oobi/ in its path, followed by your AID prefix. Your tooling "
         "prints one for you — you do not compose it by hand.",
)

OOBI_UNREACHABLE = ErrorCode(
    "e.env.oobi.unreachable.r",
    "I could not reach the address in that OOBI.",
    detail="Nothing answered at the address in the OOBI for {oobi}.",
    args=("oobi",),
    hint="The host may be down. Try again in a few minutes, and check that your witnesses are "
         "running.",
)

OOBI_OVERSIZE = ErrorCode(
    "e.input.range.oobi.f",
    "The address in that OOBI answered with far more than a key history.",
    detail="The reply from {oobi} passed {cap} bytes, which is more than any key history merti "
           "will read.",
    args=("oobi", "cap"),
    hint="Check that the OOBI points at your witness rather than at something else that happens "
         "to be a web address.",
)

ISSUER_UNREACHABLE = ErrorCode(
    "e.env.issuer.unreachable.r",
    "I could not reach the service that mints credentials.",
    detail="The issuing service at {where} did not answer.",
    args=("where",),
    hint="This is my side, not yours. Nothing was issued, so trying again costs you nothing.",
)

ISSUER_REFUSED = ErrorCode(
    "e.state.conflict.issuer.f",
    "The service that mints credentials refused to.",
    detail="The issuing service answered {status} with {code}: {because}.",
    args=("status", "code", "because"),
    hint="Nothing was issued. The reason belongs to the issuing service rather than to what you "
         "submitted, so repeating the ceremony is unlikely to change it.",
)

ISSUER_UNAVAILABLE = ErrorCode(
    "e.env.issuer.unavailable.r",
    "The service that mints credentials is having trouble just now.",
    detail="The issuing service answered {status} with {code}: {because}.",
    args=("status", "code", "because"),
    hint="Nothing was issued, and this one is worth retrying — the service answered, but with a "
         "fault on its own side rather than a judgement about what you submitted.",
)

REVOCATION_UNREACHABLE = ErrorCode(
    "e.env.revocation.unreachable.r",
    "I could not reach the service that revokes credentials.",
    detail="The issuing service at {where} did not answer.",
    args=("where",),
    hint="Nothing was revoked, so the credential still stands. Try again once the service is "
         "reachable.",
)

REVOCATION_REFUSED = ErrorCode(
    "e.state.conflict.revocation.f",
    "The service that revokes credentials refused to end it.",
    detail="The issuing service answered {status} with {code}: {because}.",
    args=("status", "code", "because"),
    hint="Nothing was revoked and the credential still stands. Two reasons are common and neither "
         "is a transient fault: this merti's controller grant may hold no destroy point, or the "
         "registry may not attest the credential named, because it never issued it or has "
         "already revoked it.",
)

REVOCATION_UNAVAILABLE = ErrorCode(
    "e.env.revocation.unavailable.r",
    "The service that revokes credentials is having trouble just now.",
    detail="The issuing service answered {status} with {code}: {because}.",
    args=("status", "code", "because"),
    hint="Nothing was revoked and the credential still stands. This one is worth retrying — the "
         "service answered, but with a fault on its own side rather than a refusal to end it.",
)

KEY_UNUSABLE = ErrorCode(
    "e.input.format.key.f",
    "That file does not hold a key I can sign with.",
    detail="Nothing usable as an Ed25519 seed could be read from {where}: {because}.",
    args=("where", "because"),
    hint="The file holds the seed as base64url text and nothing else. Check the path, and check "
         "that you pointed me at the seed rather than at the AID it derives.",
)

MAIL_UNDELIVERABLE = ErrorCode(
    "e.env.mail.undeliverable.r",
    "I could not send the code just now.",
    detail="The mail server refused or did not answer when sending to {address}.",
    args=("address",),
    hint="This is my side, not yours. Try again in a minute — and if it keeps happening, the "
         "address may be one my provider refuses to deliver to.",
)

IDENTIFIER_UNRESOLVED = ErrorCode(
    "e.state.missing.resolution.r",
    "I no longer know where to look up that identifier's key history.",
    detail="Nothing has been resolved for {aid} recently enough to check a signature against.",
    args=("aid",),
    hint="Submit your OOBI again. Nothing you did before is lost that a fresh challenge cannot "
         "recover.",
)

CHALLENGE_SIG_MISMATCH = ErrorCode(
    "e.proof.challenge.sig.f",
    "That signature does not verify against your identifier.",
    detail="The signature offered for {aid} does not verify against the key history I resolved "
           "for it.",
    args=("aid",),
    hint="Confirm you signed the exact bytes I showed you, with the identifier you gave me. If "
         "you rotated your keys since the challenge was issued, ask for a fresh challenge.",
)

CEREMONY_MISSING = ErrorCode(
    "e.state.missing.ceremony.f",
    "I have no ceremony in progress for that identifier.",
    detail="No ceremony is in flight for {aid}.",
    args=("aid",),
    hint="Ceremonies expire, and a restart clears them. Start again by submitting your OOBI — "
         "nothing you did before is lost that a fresh challenge cannot recover.",
)

TOKEN_INVALID = ErrorCode(
    "e.id.invalid.token.f",
    "That ceremony token is not one I issued.",
    detail="The token offered does not match any ceremony in flight.",
    hint="A token lives only as long as the tab and the ceremony. Sign a fresh challenge to get "
         "a new one.",
)

STAGE_CONFLICT = ErrorCode(
    "e.state.conflict.stage.f",
    "That is not the step this ceremony is on.",
    detail="The ceremony for {aid} is at the {stage} step, and that request belongs to another.",
    args=("aid", "stage"),
    hint="Reload the page — I will show you the step you are actually on.",
)

CONSENT_MISSING = ErrorCode(
    "e.input.missing.consent.f",
    "I will not take your address without your agreement to what I do with it.",
    detail="The request supplied an address without agreeing to the processing terms shown "
           "beside it.",
    hint="The terms say what I keep and for how long. Agreeing to them is what lets me send you "
         "a code.",
)

ADDRESS_MALFORMED = ErrorCode(
    "e.input.format.address.f",
    "That does not look like an email address.",
    detail="The value submitted as an email address does not have the shape of one.",
    hint="I need one ordinary address, like you@example.com.",
)

CODE_MISMATCH = ErrorCode(
    "e.proof.code.mismatch.f",
    "That is not the code I sent.",
    detail="The code offered for {aid} is not the one I emailed.",
    args=("aid",),
    hint="Check the message I sent, including your spam folder. If it never arrived, ask me to "
         "send it again.",
)

TOO_LONG = ErrorCode(
    "e.input.range.length.f",
    "That value is longer than I accept.",
    detail="The {field} submitted is {length} characters, and I accept at most {limit}.",
    args=("field", "length", "limit"),
    hint="Nothing this ceremony asks for is long. If you pasted a whole file, paste just the "
         "value instead.",
)

BODY_MALFORMED = ErrorCode(
    "e.input.format.body.f",
    "I could not read that request body.",
    detail="The request body is not a JSON object.",
    hint="Send a JSON object, with the content type application/json.",
)

FIELD_MISSING = ErrorCode(
    "e.input.missing.field.f",
    "That request is missing something I need.",
    detail="The request body has no text value for {field}.",
    args=("field",),
    hint="Check the field name and that its value is a string.",
)
