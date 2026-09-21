"""The ceremony state machine, walked forwards and pushed at every edge.

The happy path is one test, because it is one story; everything else is a refusal, and each refusal
gets its own, because a refusal that fires for the wrong reason is indistinguishable from one that
works until somebody depends on it.
"""

from __future__ import annotations

from datetime import datetime, timedelta

import pytest
from bakobo.errors import BakoboError

from merti import errors
from merti.ceremony import LIMITS, Merti, Stage, _valid_address
from merti.fakes import FakeIdentifiers, FakeIssuer, FakeMailer, fake_signature

OOBI = "http://witness.example/oobi/EAlice0000000000000000000000000000000000000"
AID = "EAlice0000000000000000000000000000000000000"


class Clock:
    """A clock the test moves by hand, so a TTL can expire without anybody sleeping."""

    def __init__(self) -> None:
        self.now = datetime(2026, 8, 31, 12, 0, 0)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, delta: timedelta) -> None:
        self.now += delta


class Entropy:
    """Predictable nonces, so a test can name the exact bytes the claimant must sign."""

    def __init__(self, label: str = "nonce") -> None:
        self.n = 0
        self.label = label

    def __call__(self) -> str:
        self.n += 1
        return f"{self.label}{self.n}"


@pytest.fixture
def parts():
    # The nonce and the emailed code come from SEPARATE sources — a nonce is handled by
    # tooling and a code is retyped by a person — so the suite labels them apart.
    return FakeIdentifiers(), FakeMailer(), FakeIssuer(), Clock(), Entropy("code")


@pytest.fixture
def merti(parts):
    identifiers, mailer, issuer, clock, entropy = parts
    return Merti(identifiers=identifiers, mailer=mailer, issuer=issuer, clock=clock,
                 entropy=entropy, nonce=Entropy("nonce"))


def walk_to_address(merti):
    """Steps three and four: resolve, sign the challenge, hold a token."""
    challenge = merti.begin(oobi=OOBI)
    token, _ = merti.prove(aid=challenge.aid, signature=fake_signature(challenge.nonce.encode()))
    return token


def walk_to_terms(merti, mailer):
    """Steps three through six: everything before the terms, so step eight can be reached."""
    token = walk_to_address(merti)
    merti.offer_address(token=token, address="alice@example.com", consent=True)
    code = mailer.last_code()
    merti.prove_address(token=token, code=code, signature=fake_signature(code.encode()))
    return token


def test_defaults_are_real_when_nothing_is_injected():
    """The production wiring — a real clock and real entropy — is the untested path otherwise."""
    merti = Merti(identifiers=FakeIdentifiers(), mailer=FakeMailer(), issuer=FakeIssuer())
    challenge = merti.begin(oobi=OOBI)
    assert challenge.nonce
    assert challenge.aid == AID


def test_the_whole_ceremony(parts, merti):
    identifiers, mailer, issuer, clock, entropy = parts

    challenge = merti.begin(oobi=OOBI)
    assert challenge.aid == AID
    assert challenge.stage is Stage.CHALLENGE
    assert challenge.witnesses == identifiers.witnesses

    token, stage = merti.prove(aid=AID, signature=fake_signature(challenge.nonce.encode()))
    assert stage is Stage.ADDRESS

    merti.offer_address(token=token, address="alice@example.com", consent=True)
    assert mailer.sent == [("alice@example.com", "code1")]
    assert merti.stage(token=token) is Stage.CODE

    code = mailer.last_code()
    merti.prove_address(token=token, code=code, signature=fake_signature(code.encode()))
    assert merti.stage(token=token) is Stage.TERMS

    issued = merti.issue(token=token)
    assert issued.grant.startswith(b"-FAKE-GRANT-")
    assert issued.said
    assert merti.stage(token=token) is Stage.ISSUED
    aid, address, expires = issuer.issued[0]
    assert (aid, address) == (AID, "alice@example.com")
    # 30 days, not 90: @pxfdnc makes expiry the substitute for revocation, so the window has to be
    # short enough that waiting it out is an acceptable remedy for a wrong issuance.
    assert expires == clock.now + timedelta(days=30)


# -- step three: the identifier ---------------------------------------------------------------

@pytest.mark.parametrize("value", [
    "witness.example/oobi/EAlice",          # no scheme separator
    "ftp://witness.example/oobi/EAlice",    # a scheme I do not fetch
    "https://witness.example",              # no path at all
    "https://witness.example/oobi/",        # a path naming nothing
])
def test_begin_refuses_a_malformed_oobi(merti, value):
    with pytest.raises(BakoboError) as raised:
        merti.begin(oobi=value)
    assert raised.value.code == errors.OOBI_MALFORMED.code


def test_begin_refuses_an_oversized_oobi(merti):
    with pytest.raises(BakoboError) as raised:
        merti.begin(oobi="h" * (LIMITS["oobi"] + 1))
    assert raised.value.code == errors.TOO_LONG.code


def test_begin_surfaces_an_unreachable_oobi(parts, merti):
    identifiers, *_ = parts
    identifiers.unreachable.add(OOBI)
    with pytest.raises(BakoboError) as raised:
        merti.begin(oobi=OOBI)
    assert raised.value.code == errors.OOBI_UNREACHABLE.code


def test_beginning_twice_resumes_with_a_fresh_challenge(merti):
    """The tab closed. Same identifier, same ceremony, new nonce — this.i @zzlbin."""
    first = merti.begin(oobi=OOBI)
    token = merti.prove(aid=AID, signature=fake_signature(first.nonce.encode()))[0]
    merti.offer_address(token=token, address="alice@example.com", consent=True)

    second = merti.begin(oobi=OOBI)
    assert second.nonce != first.nonce
    assert second.stage is Stage.CODE      # not rewound to the start

    resumed, stage = merti.prove(aid=AID, signature=fake_signature(second.nonce.encode()))
    assert stage is Stage.CODE
    assert resumed != token


def test_resuming_invalidates_the_token_it_replaced(merti):
    token = walk_to_address(merti)
    second = merti.begin(oobi=OOBI)
    merti.prove(aid=AID, signature=fake_signature(second.nonce.encode()))
    with pytest.raises(BakoboError) as raised:
        merti.stage(token=token)
    assert raised.value.code == errors.TOKEN_INVALID.code


# -- step four: the challenge -----------------------------------------------------------------

def test_prove_needs_a_ceremony(merti):
    with pytest.raises(BakoboError) as raised:
        merti.prove(aid=AID, signature="signed:whatever")
    assert raised.value.code == errors.CEREMONY_MISSING.code


def test_prove_refuses_a_signature_that_does_not_verify(merti):
    merti.begin(oobi=OOBI)
    with pytest.raises(BakoboError) as raised:
        merti.prove(aid=AID, signature="signed:the-wrong-bytes")
    assert raised.value.code == errors.CHALLENGE_SIG_MISMATCH.code


def test_prove_refuses_an_oversized_signature(merti):
    with pytest.raises(BakoboError) as raised:
        merti.prove(aid=AID, signature="s" * (LIMITS["signature"] + 1))
    assert raised.value.code == errors.TOO_LONG.code


def test_an_expired_ceremony_is_indistinguishable_from_one_that_never_was(parts, merti):
    _, _, _, clock, _ = parts
    challenge = merti.begin(oobi=OOBI)
    clock.advance(timedelta(minutes=31))
    with pytest.raises(BakoboError) as raised:
        merti.prove(aid=AID, signature=fake_signature(challenge.nonce.encode()))
    assert raised.value.code == errors.CEREMONY_MISSING.code


# -- the token --------------------------------------------------------------------------------

def test_an_unknown_token_is_refused(merti):
    with pytest.raises(BakoboError) as raised:
        merti.stage(token="not-a-token-I-minted")
    assert raised.value.code == errors.TOKEN_INVALID.code


def test_an_oversized_token_is_refused(merti):
    with pytest.raises(BakoboError) as raised:
        merti.stage(token="t" * (LIMITS["token"] + 1))
    assert raised.value.code == errors.TOO_LONG.code


def test_a_token_whose_ceremony_expired_is_refused(parts, merti):
    _, _, _, clock, _ = parts
    token = walk_to_address(merti)
    clock.advance(timedelta(minutes=31))
    with pytest.raises(BakoboError) as raised:
        merti.stage(token=token)
    assert raised.value.code == errors.TOKEN_INVALID.code


# -- step five: the address -------------------------------------------------------------------

def test_address_needs_consent(parts, merti):
    _, mailer, _, _, _ = parts
    token = walk_to_address(merti)
    with pytest.raises(BakoboError) as raised:
        merti.offer_address(token=token, address="alice@example.com", consent=False)
    assert raised.value.code == errors.CONSENT_MISSING.code
    assert mailer.sent == []


@pytest.mark.parametrize("value", ["@example.com", "alice.example.com", "alice@example",
                                   "alice@ex@ample.com"])
def test_address_must_look_like_one(merti, value):
    token = walk_to_address(merti)
    with pytest.raises(BakoboError) as raised:
        merti.offer_address(token=token, address=value, consent=True)
    assert raised.value.code == errors.ADDRESS_MALFORMED.code


def test_address_refuses_an_oversized_value(merti):
    token = walk_to_address(merti)
    with pytest.raises(BakoboError) as raised:
        merti.offer_address(token=token, address="a" * (LIMITS["address"] + 1), consent=True)
    assert raised.value.code == errors.TOO_LONG.code


def test_address_is_not_the_step_this_ceremony_is_on(merti):
    token = walk_to_address(merti)
    merti.offer_address(token=token, address="alice@example.com", consent=True)
    with pytest.raises(BakoboError) as raised:
        merti.offer_address(token=token, address="alice@example.com", consent=True)
    assert raised.value.code == errors.STAGE_CONFLICT.code


# -- step six: the code -----------------------------------------------------------------------

def test_code_must_be_signed_by_the_same_identifier(parts, merti):
    _, mailer, _, _, _ = parts
    token = walk_to_address(merti)
    merti.offer_address(token=token, address="alice@example.com", consent=True)
    with pytest.raises(BakoboError) as raised:
        merti.prove_address(token=token, code=mailer.last_code(), signature="signed:not-the-code")
    assert raised.value.code == errors.CHALLENGE_SIG_MISMATCH.code


def test_a_wrong_code_is_refused(merti):
    token = walk_to_address(merti)
    merti.offer_address(token=token, address="alice@example.com", consent=True)
    with pytest.raises(BakoboError) as raised:
        merti.prove_address(token=token, code="nonce9", signature=fake_signature(b"nonce9"))
    assert raised.value.code == errors.CODE_MISMATCH.code


def test_code_refuses_oversized_values(merti):
    token = walk_to_address(merti)
    with pytest.raises(BakoboError) as raised:
        merti.prove_address(token=token, code="c" * (LIMITS["code"] + 1), signature="s")
    assert raised.value.code == errors.TOO_LONG.code
    with pytest.raises(BakoboError) as raised:
        merti.prove_address(token=token, code="c", signature="s" * (LIMITS["signature"] + 1))
    assert raised.value.code == errors.TOO_LONG.code


def test_code_is_not_the_step_this_ceremony_is_on(merti):
    token = walk_to_address(merti)
    with pytest.raises(BakoboError) as raised:
        merti.prove_address(token=token, code="nonce2", signature=fake_signature(b"nonce2"))
    assert raised.value.code == errors.STAGE_CONFLICT.code


# -- step eight: issuance ---------------------------------------------------------------------

def test_issue_is_not_the_step_this_ceremony_is_on(merti):
    token = walk_to_address(merti)
    with pytest.raises(BakoboError) as raised:
        merti.issue(token=token)
    assert raised.value.code == errors.STAGE_CONFLICT.code


def test_the_ceremony_keeps_the_credentials_name(parts, merti):
    """~3zsw will persist this; @qisa6jvt's job is that there is something to persist.

    The SAID is the only handle for revoking this credential later, and the ceremony record is
    where merti is holding it until in-flight state is durable.
    """
    _, mailer, _, _, _ = parts
    token = walk_to_terms(merti, mailer)
    issued = merti.issue(token=token)
    assert merti.credential(token=token) == issued.said


def test_a_ceremony_that_has_not_issued_names_no_credential(parts, merti):
    """Not an empty string and not a guess: there is nothing to name yet, and it says so."""
    _, mailer, _, _, _ = parts
    token = walk_to_terms(merti, mailer)
    assert merti.credential(token=token) is None


def test_the_fake_issuer_answers_the_whole_port_including_revocation(parts, merti):
    """The prototype runs on the fakes, so a verb missing here is a verb the prototype cannot show.

    The fake ends nothing — there is no TEL to append to — but it records, because a no-op that
    forgets would make the verb unobservable to whatever drives it.
    """
    from merti.ports import Issuer

    _, mailer, issuer, _, _ = parts
    assert isinstance(issuer, Issuer)
    token = walk_to_terms(merti, mailer)
    issued = merti.issue(token=token)
    assert issuer.revoke(said=issued.said) is None
    assert issuer.revoked == [issued.said]


# -- the predicates, at their edges -----------------------------------------------------------

@pytest.mark.parametrize("value,expected", [
    ("alice@example.com", True),
    ("@example.com", False),
    ("alice", False),
    ("alice@example", False),
    ("a@b@example.com", False),
])
def test_valid_address(value, expected):
    assert _valid_address(value) is expected
