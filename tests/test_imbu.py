"""The issuer port over imbu's control plane.

No imbu process here. What is worth proving without one is that merti sends what imbu's
authenticator demands — the right route, a signature covering the body, a digest imbu can
recompute — and that every way imbu can refuse becomes something a person can read. The far side
is exercised for real by the pool oracle when an imbu is actually running.

The signing is NOT stubbed. It goes through fiki with a real Ed25519 key, and the headers are
checked against what imbu's own auth module requires of the plain dialect, so a dialect drift shows
up here rather than as a 401 in a deployment (`this.i` @6vwwglyb).
"""

import base64
import hashlib
import json
from datetime import datetime, timezone

import httpx
import pytest
from bakobo.errors import BakoboError
from fiki import DEFAULT_COVERED, Key, to_aid

from merti import errors
from merti.imbu import ISSUANCES_PATH, REVOCATIONS_PATH, SIGNED_FIELDS, ImbuIssuer
from merti.ports import Issuer

WHEN = datetime(2026, 9, 11, 12, 0, tzinfo=timezone.utc)
EXPIRES = datetime(2026, 10, 11, 12, 0, tzinfo=timezone.utc)
GRANT = b"-IPEX-GRANT-BYTES-not-really-cesr"


def _digest(body: bytes) -> str:
    """RFC 9530, recomputed here rather than imported so the assertion is independent of fiki."""
    return "sha-256=:" + base64.b64encode(hashlib.sha256(body).digest()).decode() + ":"


def _issuer(answer, *, key=None, base_url="http://127.0.0.1:9999"):
    """An ImbuIssuer whose imbu is whatever ``answer`` decides, plus what it was sent."""
    seen = {}

    def handle(request: httpx.Request) -> httpx.Response:
        seen["request"] = request
        return answer(request)

    made = ImbuIssuer(base_url=base_url, key=key or Key.generate(),
                      entropy_bits=40, clock=lambda: WHEN,
                      transport=httpx.MockTransport(handle))
    return made, seen


SAID = "ECredentialTheCeremonyJustMinted0000000000"


def _granting(request):
    return httpx.Response(200, json={"grant": base64.b64encode(GRANT).decode(), "said": SAID})


def _covered(request) -> list[str]:
    """The components a request's Signature-Input says the signature covers."""
    raw = request.headers["signature-input"]
    inside = raw[raw.index("(") + 1:raw.index(")")]
    return [item.strip('"') for item in inside.split()]


def test_the_adapter_satisfies_the_port():
    made, _ = _issuer(_granting)
    assert isinstance(made, Issuer)


def test_a_grant_comes_back_as_bytes_with_the_credentials_name():
    made, _ = _issuer(_granting)
    issued = made.issue(aid="EClaimant", address="alice@example.com", expires=EXPIRES)
    assert issued.grant == GRANT
    assert issued.said == SAID


def test_merti_posts_to_imbus_issuances_route():
    made, seen = _issuer(_granting)
    made.issue(aid="EClaimant", address="alice@example.com", expires=EXPIRES)
    assert seen["request"].method == "POST"
    assert seen["request"].url.path == ISSUANCES_PATH


def test_the_body_carries_the_recipient_and_the_attributes_imbu_expects():
    """imbu's IssuancesResource reads recipient, attributes and an optional message."""
    made, seen = _issuer(_granting)
    made.issue(aid="EClaimant", address="alice@example.com", expires=EXPIRES)
    body = json.loads(seen["request"].content)
    assert body["recipient"] == "EClaimant"
    assert body["attributes"]["res"] == "mailto:alice@example.com"
    assert body["attributes"]["be"] == 40
    assert body["attributes"]["validUntil"].startswith("2026-10-11")
    assert body["message"]


def test_merti_names_no_schema_because_imbu_owns_it():
    """One imbu instance is one credential family. A schema here would be merti overreaching."""
    made, seen = _issuer(_granting)
    made.issue(aid="EClaimant", address="a@b.c", expires=EXPIRES)
    assert "schema" not in json.loads(seen["request"].content)


def test_the_request_carries_the_signature_headers_imbus_auth_reads():
    """The plain dialect is two headers, and imbu refuses a request carrying only one of them."""
    made, seen = _issuer(_granting)
    made.issue(aid="EClaimant", address="a@b.c", expires=EXPIRES)
    headers = {name.lower() for name in seen["request"].headers}
    assert "signature-input" in headers
    assert "signature" in headers


def test_merti_sends_no_signify_resource_because_that_header_picks_the_other_dialect():
    """imbu discriminates on this header alone, and it is not a preference.

    A request carrying ``Signify-Resource`` is verified as heti's KERI flavour whether or not that
    header is any good — imbu's ``read_claim`` is deliberately not a fallback cascade. So merti
    sending one out of habit would route every request to the arm merti no longer signs for, and
    the failure would be a 401 naming a signer rather than anything about the dialect.
    """
    made, seen = _issuer(_granting)
    made.issue(aid="EClaimant", address="a@b.c", expires=EXPIRES)
    headers = {name.lower() for name in seen["request"].headers}
    assert "signify-resource" not in headers
    assert "signify-timestamp" not in headers


def test_the_signer_identifies_itself_by_carrying_its_key_inline():
    """A bare Ed25519 key whose public half IS the AID — no lockbox, nothing for imbu to fetch.

    On the plain dialect the key rides in ``keyid`` inside Signature-Input rather than in a header
    of its own, and imbu builds the AID from it with fiki's own ``to_aid``. This asserts the round
    trip imbu performs, not merely that some keyid is present.
    """
    key = Key.generate()
    made, seen = _issuer(_granting, key=key)
    made.issue(aid="EClaimant", address="a@b.c", expires=EXPIRES)
    raw = seen["request"].headers["signature-input"]
    keyid = raw.split('keyid="', 1)[1].split('"', 1)[0]
    decoded = base64.b64decode(keyid + "=" * (-len(keyid) % 4), altchars=b"-_", validate=True)
    assert to_aid(decoded) == key.aid
    assert key.aid.startswith("B")


def test_the_body_digest_is_sent_and_matches_the_body():
    """imbu recomputes it and refuses a mismatch, so a wrong one is worse than none."""
    made, seen = _issuer(_granting)
    made.issue(aid="EClaimant", address="a@b.c", expires=EXPIRES)
    assert seen["request"].headers["content-digest"] == _digest(seen["request"].content)


def test_every_component_imbu_requires_of_the_plain_dialect_is_covered():
    """imbu's VANILLA_REQUIRED_COMPONENTS, plus content-digest because there is a body.

    imbu enforces each dialect's own floor rather than the intersection, and the floor for this one
    is four components rather than the KERI arm's four different ones.
    """
    made, seen = _issuer(_granting)
    made.issue(aid="EClaimant", address="a@b.c", expires=EXPIRES)
    covered = _covered(seen["request"])
    for required in ("@method", "@authority", "@path", "@query", "content-digest"):
        assert required in covered, required


def test_a_query_string_appended_after_signing_breaks_the_signature():
    """The reason this arm is stronger and not merely lighter (`this.i` @6vwwglyb).

    keripy's ``ending.siginput`` structurally cannot cover a query string, so on the KERI arm a
    signed request and the same request with a query appended carry the same valid signature. This
    replays merti's real headers through fiki's verifier — imbu's own verifier on this arm — twice:
    once against the URL merti addressed, and once against that URL with a query bolted on. The
    first must verify and the second must not, which is the property, rather than the presence of a
    component name over an empty query.
    """
    from fiki import verify_request
    from fiki.errors import SignatureMismatch

    made, seen = _issuer(_granting)
    made.issue(aid="EClaimant", address="a@b.c", expires=EXPIRES)
    request = seen["request"]
    headers, body = dict(request.headers), request.content

    assert verify_request(method="POST", url=str(request.url), headers=headers,
                          body=body, max_age=None).aid == made.key.aid
    with pytest.raises(SignatureMismatch):
        verify_request(method="POST", url=f"{request.url}?limit=1000000", headers=headers,
                       body=body, max_age=None)


def test_what_merti_covers_is_stated_here_rather_than_inherited_from_fiki():
    """Written out so a fiki that changed its defaults fails a test instead of moving merti's floor.

    imbu writes the same set out for the same reason, in ``control/auth.py``. The two are held
    together by this assertion and by imbu's own ``test_vanilla_controller``.
    """
    assert tuple(SIGNED_FIELDS) == DEFAULT_COVERED + ("content-digest",)


def test_an_unreachable_imbu_is_reported_as_such_and_names_nothing_issued():
    def refuse(request):
        raise httpx.ConnectError("nothing listening")

    made, _ = _issuer(refuse)
    with pytest.raises(BakoboError) as caught:
        made.issue(aid="EClaimant", address="a@b.c", expires=EXPIRES)
    assert caught.value.code == errors.ISSUER_UNREACHABLE.code


@pytest.mark.parametrize("status,body", [
    (401, {"code": "e.id.unauthorized.controller.f", "detail": "not a controller here"}),
    (403, {"code": "e.perm.denied.act.f", "detail": "holds no issuing act"}),
    (409, {"code": "e.feature.issuance.f", "detail": "never stood up to issue"}),
    (500, {"title": "something broke"}),
])
def test_imbus_refusal_is_carried_through_with_its_own_code(status, body):
    """merti cannot restate imbu's reason and should not guess at it."""
    made, _ = _issuer(lambda request: httpx.Response(status, json=body))
    with pytest.raises(BakoboError) as caught:
        made.issue(aid="EClaimant", address="a@b.c", expires=EXPIRES)
    assert caught.value.code == errors.ISSUER_REFUSED.code
    rendered = str(caught.value)
    assert str(status) in rendered
    assert (body.get("code") or body.get("title")) in rendered


def test_a_refusal_that_is_not_a_problem_document_is_still_a_refusal():
    made, _ = _issuer(lambda request: httpx.Response(502, content=b"<html>bad gateway</html>"))
    with pytest.raises(BakoboError) as caught:
        made.issue(aid="EClaimant", address="a@b.c", expires=EXPIRES)
    assert caught.value.code == errors.ISSUER_REFUSED.code


def test_a_success_carrying_no_grant_is_a_refusal_rather_than_an_empty_ceremony():
    """imbu's defect, not the claimant's — and it must not look like a completed issuance."""
    made, _ = _issuer(lambda request: httpx.Response(200, json={"nothing": "here"}))
    with pytest.raises(BakoboError) as caught:
        made.issue(aid="EClaimant", address="a@b.c", expires=EXPIRES)
    assert caught.value.code == errors.ISSUER_REFUSED.code


def test_a_success_carrying_a_grant_but_no_name_is_a_refusal_too():
    """A credential merti can never name again is worse found now than found at revocation time.

    imbu's answer carried no `said` before its @qibdz63o, so this is also what merti does when it
    is pointed at an imbu too old to name what it minted: refuse, rather than hand over a grant
    whose credential nothing can revoke.
    """
    made, _ = _issuer(lambda request: httpx.Response(
        200, json={"grant": base64.b64encode(GRANT).decode()}))
    with pytest.raises(BakoboError) as caught:
        made.issue(aid="EClaimant", address="a@b.c", expires=EXPIRES)
    assert caught.value.code == errors.ISSUER_REFUSED.code


def test_a_success_whose_body_is_not_json_is_a_refusal_too():
    made, _ = _issuer(lambda request: httpx.Response(200, content=b"not json at all"))
    with pytest.raises(BakoboError) as caught:
        made.issue(aid="EClaimant", address="a@b.c", expires=EXPIRES)
    assert caught.value.code == errors.ISSUER_REFUSED.code


# -- revocation (`this.i` @ybglap6e) -----------------------------------------------------------

def _revoking(request):
    return httpx.Response(200, json={"said": SAID, "chain": "AAA=", "kel": "AAA="})


def test_revoking_posts_the_said_to_imbus_revocations_route():
    made, seen = _issuer(_revoking)
    made.revoke(said=SAID)
    assert seen["request"].method == "POST"
    assert seen["request"].url.path == REVOCATIONS_PATH
    assert json.loads(seen["request"].content) == {"said": SAID}


def test_a_revocation_is_signed_the_same_way_an_issuance_is():
    """One dialect for the whole control plane, not one per verb."""
    made, seen = _issuer(_revoking)
    made.revoke(said=SAID)
    covered = _covered(seen["request"])
    for required in ("@method", "@authority", "@path", "@query", "content-digest"):
        assert required in covered, required
    assert "signify-resource" not in {name.lower() for name in seen["request"].headers}


def test_revoking_hands_nothing_back_because_it_conveys_nothing():
    """imbu answers with the chain and the KEL. merti reads neither, and says so by returning None.

    A verifier learns that a credential is revoked by replaying the TEL. There is nobody for merti
    to deliver bytes to, and returning them would invite a caller to believe a message went out.
    """
    made, _ = _issuer(_revoking)
    assert made.revoke(said=SAID) is None


def test_an_unreachable_imbu_says_the_credential_still_stands():
    """A different code from issuance's, because it is a different fact for the reader."""
    def refuse(request):
        raise httpx.ConnectError("nothing listening")

    made, _ = _issuer(refuse)
    with pytest.raises(BakoboError) as caught:
        made.revoke(said=SAID)
    assert caught.value.code == errors.REVOCATION_UNREACHABLE.code


@pytest.mark.parametrize("status,body,why", [
    (403, {"code": "e.perm.denied.act.f", "detail": "holds no destroy point"},
     "~4hgf: the ordinary deployment grant has no destroy point, so this is the common refusal"),
    (409, {"code": "e.state.missing.issuance.f", "detail": "the registry head is another said"},
     "~2qdq: heti revokes only what the registry's head commits to"),
    (502, {"title": "upstream is unhappy"}, "anything else imbu can answer"),
])
def test_a_refused_revocation_carries_imbus_reason_and_is_not_an_issuance_refusal(status, body, why):
    """The two codes are distinct so a reader is never left guessing which verb failed."""
    made, _ = _issuer(lambda request: httpx.Response(status, json=body))
    with pytest.raises(BakoboError) as caught:
        made.revoke(said=SAID)
    assert caught.value.code == errors.REVOCATION_REFUSED.code, why
    assert caught.value.code != errors.ISSUER_REFUSED.code
    assert (body.get("code") or body.get("title")) in str(caught.value)


def test_the_two_issuers_assert_the_same_thing():
    """The reason the attribute map moved into merti.schemas: one shape, not two that drift.

    A verifier reading credentials from both would otherwise see two issuers with one name.
    """
    from merti import schemas
    made, seen = _issuer(_granting)
    made.issue(aid="EClaimant", address="alice@example.com", expires=EXPIRES)
    assert json.loads(seen["request"].content)["attributes"] == schemas.proof_of_control_attributes(
        address="alice@example.com", expires=EXPIRES, entropy_bits=40, asserted=WHEN)
