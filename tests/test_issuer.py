"""The real issuer adapter: heti mints, and merti hands over.

These tests open real lockboxes and issue real credentials against the real schema. That is slower
than the rest of the suite and it is the point — the thing worth proving is that heti, the schema in
bakobo/schema, and merti's port agree, and every one of those agreements has already been wrong
once. A mocked heti would have proved none of them.

Witnessless throughout, deliberately: designating witnesses would put the network in the suite, and
what is under test is the issuance shape rather than the witness posture.
"""

import pathlib
from datetime import datetime, timedelta, timezone

import pytest
from bakobo.errors import BakoboError
from heti.testing import Baseline

from merti import errors, schemas
from merti.adapters import HetiIssuer, open_issuer

RULES = {"d": "", "disclaimer": "Bakobo verified control of this address and nothing else."}
BITS = 64


@pytest.fixture(scope="module")
def claimant():
    return Baseline.inception(witnesses=3, tally=2).interact()


@pytest.fixture
def issuer(tmp_path):
    return open_issuer(
        home=str(tmp_path / "issuer"), passcode="a-passcode-of-at-least-21-chars",
        alias="bakobo-email-poc", witnesses=(), schema_raw=schemas.proof_of_control(),
        rules=RULES, entropy_bits=BITS,
    )


def test_issuing_produces_a_grant_conveying_a_credential(issuer, claimant):
    issued = issuer.issue(aid=claimant.aid, address="alice@example.com",
                          expires=datetime(2026, 10, 11, tzinfo=timezone.utc))
    assert isinstance(issued.grant, bytes) and len(issued.grant) > 0


def test_the_credential_binds_the_address_and_the_claimant(issuer, claimant):
    """The two facts the ceremony exists to establish have to survive into the ACDC."""
    issuance = _issued(issuer, claimant, "alice@example.com")
    body = issuance.decode("utf-8", "replace")
    assert "mailto:alice@example.com" in body
    assert claimant.aid in body


def test_the_credential_states_what_the_code_was_worth(issuer, claimant):
    """`be` is computed from the ceremony's code length, so it cannot drift from the truth."""
    assert f'"be":{BITS}' in _issued(issuer, claimant, "bob@example.com").decode("utf-8", "replace")


def test_the_credential_carries_its_own_expiry(issuer, claimant):
    """@pxfdnc makes expiry the substitute for revocation, so it has to be IN the credential."""
    expires = datetime(2026, 10, 11, tzinfo=timezone.utc)
    assert "2026-10-11" in _issued(issuer, claimant, "carol@example.com",
                                   expires=expires).decode("utf-8", "replace")


def test_reopening_the_same_home_reuses_the_issuer_rather_than_minting_a_second(tmp_path):
    """A restart that minted a fresh identity would strand every credential already issued."""
    home = str(tmp_path / "issuer")
    kwargs = dict(passcode="a-passcode-of-at-least-21-chars", alias="bakobo-email-poc",
                  witnesses=(), schema_raw=schemas.proof_of_control(), rules=RULES, entropy_bits=BITS)
    first = open_issuer(home=home, **kwargs)
    aid, regid = first.facet.aid, first.registry.regid
    first.facet._lockbox.close()

    second = open_issuer(home=home, **kwargs)
    try:
        assert second.facet.aid == aid
        assert second.registry.regid == regid
    finally:
        second.facet._lockbox.close()


def test_a_witnessless_posture_must_be_said_rather_than_defaulted():
    """heti refuses a library default (@0wrjurj0) and merti does not add one back."""
    with pytest.raises(TypeError):
        open_issuer(home="/unused", passcode="x" * 21, alias="a",
                    schema_raw=b"{}", rules={}, entropy_bits=1)


@pytest.mark.parametrize("when,expected", [
    (datetime(2026, 10, 11, tzinfo=timezone.utc), "+00:00"),
    (datetime(2026, 10, 11), "+00:00"),
])
def test_a_naive_deadline_is_read_as_utc_rather_than_rejected(when, expected):
    """merti's ceremony clock is naive by default, and the schema's format wants an offset."""
    assert schemas.stamp(when).endswith(expected)


def test_the_vendored_schema_is_the_said_merti_promises(issuer):
    """The vendored copy goes stale silently, so the drift is asserted rather than hoped for.

    learn_schema recomputes the SAID over these exact bytes and refuses any that do not reproduce
    the $id they claim — so this failing means the copy moved, not that it was tampered with.
    """
    assert issuer.schema == schemas.PROOF_OF_CONTROL_SAID


def test_the_vendored_schema_matches_the_corpus_when_the_corpus_is_present():
    """Skipped in CI, which has no sibling checkout. Locally it is the drift alarm."""
    canonical = pathlib.Path(
        pathlib.Path(__file__).resolve().parents[2] / "schema" / "proof-of-control" / "proof-of-control.schema.json")
    if not canonical.exists():
        pytest.skip("bakobo/schema not checked out beside merti")
    assert canonical.read_bytes() == schemas.proof_of_control()


def test_the_adapter_satisfies_the_port(issuer):
    from merti.ports import Issuer
    assert isinstance(issuer, Issuer)


def test_the_lockbox_arm_names_what_it_minted_too(issuer, claimant):
    """~3ugk. heti's Issuance carries no SAID, so this arm recovers it by matching the bytes.

    Worth a test rather than a comment because the recovery is a lookup that CAN come back empty,
    and the port promising a name on one adapter and not the other is exactly what @qisa6jvt
    refused. Asserted against heti's own retention rather than a fixture: the SAID here is the one
    heti read off the credential it kept.
    """
    issued = issuer.issue(aid=claimant.aid, address="alice@example.com",
                          expires=datetime(2026, 10, 11, tzinfo=timezone.utc))
    kept = {entry.said for entry in issuer.facet.credentials(role="issued")}
    assert issued.said in kept
    assert issued.said.startswith("E")


def test_revoking_ends_the_credential_it_names(issuer, claimant):
    """Against a real heti registry, so the TEL event is one heti actually anchored."""
    issued = issuer.issue(aid=claimant.aid, address="alice@example.com",
                          expires=datetime(2026, 10, 11, tzinfo=timezone.utc))
    assert issuer.revoke(said=issued.said) is None


def test_revoking_the_same_credential_twice_is_hetis_refusal_untranslated(issuer, claimant):
    """merti does not re-mint heti's failures — the boundary errors.py states.

    A second revocation gains the chain nothing, and heti says so in its own code rather than
    merti deciding what a repeat means.
    """
    issued = issuer.issue(aid=claimant.aid, address="alice@example.com",
                          expires=datetime(2026, 10, 11, tzinfo=timezone.utc))
    issuer.revoke(said=issued.said)
    with pytest.raises(BakoboError) as caught:
        issuer.revoke(said=issued.said)
    assert caught.value.code.startswith("e.")
    assert not caught.value.code.startswith(errors.REVOCATION_REFUSED.code)


def test_a_registry_that_has_issued_twice_can_revoke_the_first(issuer, claimant):
    """Revocation is per credential, not per registry head (heti 56ab0a5).

    heti once compared the SAID against the registry's single head, so the older of two
    credentials was refused as never issued (closed tick 2qdq). It now walks the settled TEL for
    the last event naming the credential. The repeat is the proof that the first revocation landed
    on the first credential: heti refuses it as already revoked, not as never issued. The second credential still revokes,
    so ending the first did not end it too.
    """
    first = issuer.issue(aid=claimant.aid, address="alice@example.com",
                         expires=datetime(2026, 10, 11, tzinfo=timezone.utc))
    second = issuer.issue(aid=claimant.aid, address="bob@example.com",
                          expires=datetime(2026, 10, 11, tzinfo=timezone.utc))
    from heti.anchored.produce.errors import ALREADY_REVOKED

    assert issuer.revoke(said=first.said) is None
    with pytest.raises(BakoboError) as caught:
        issuer.revoke(said=first.said)
    assert caught.value.code == ALREADY_REVOKED.code
    assert issuer.revoke(said=second.said) is None


def test_two_issuances_from_one_facet_are_named_apart(issuer, claimant):
    """The scan matches on the acdc bytes, so a facet that has issued twice must not confuse them.

    This is the case ~3ugk's O(n) lookup exists to get right, and the one heti's fix must preserve.
    """
    first = issuer.issue(aid=claimant.aid, address="alice@example.com",
                         expires=datetime(2026, 10, 11, tzinfo=timezone.utc))
    second = issuer.issue(aid=claimant.aid, address="bob@example.com",
                          expires=datetime(2026, 10, 11, tzinfo=timezone.utc))
    assert first.said != second.said


def _issued(issuer: HetiIssuer, claimant, address: str, expires=None) -> bytes:
    """Issue, and hand back the ACDC bytes rather than the grant that wraps them."""
    captured = {}
    real = issuer.registry.issue

    async def capture(**kwargs):
        captured["issuance"] = await real(**kwargs)
        return captured["issuance"]

    issuer.registry.issue = capture
    try:
        issuer.issue(aid=claimant.aid, address=address,
                     expires=expires or (datetime.now(timezone.utc) + timedelta(days=30)))
    finally:
        issuer.registry.issue = real
    return captured["issuance"].acdc


def test_a_facet_left_without_a_registry_gets_one_rather_than_failing(tmp_path):
    """Minting and creating the registry are two anchored acts, so a crash can land between them.

    open_issuer is re-entrant precisely so that the second run repairs this rather than either
    exploding or minting a second issuer identity.
    """
    from heti.anchored.produce.lockbox import Lockbox

    home = str(tmp_path / "issuer")
    passcode = "a-passcode-of-at-least-21-chars"
    box = Lockbox.create(path=home, passcode=passcode)
    stranded = _run_coro(box.mint(witnesses=(), alias="bakobo-email-poc"))
    aid = stranded.aid
    assert stranded.registries() == ()
    box.close()

    repaired = open_issuer(home=home, passcode=passcode, alias="bakobo-email-poc", witnesses=(),
                           schema_raw=schemas.proof_of_control(), rules=RULES, entropy_bits=BITS)
    try:
        assert repaired.facet.aid == aid
        assert repaired.registry is not None
    finally:
        repaired.facet._lockbox.close()


def _run_coro(coroutine):
    import asyncio
    return asyncio.run(coroutine)
