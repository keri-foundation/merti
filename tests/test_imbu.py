"""The issuer port over imbu's control plane.

No imbu process here. What is worth proving without one is that merti sends what imbu's
authenticator demands — the right route, a signature covering the body, a digest imbu can
recompute — and that every way imbu can refuse becomes something a person can read. The far side
is exercised for real by the pool oracle when an imbu is actually running.

The signing is NOT stubbed. It goes through heti's ephemeral bundle with a real Ed25519 key, and
the headers are checked against what imbu's own auth module requires, so a dialect drift shows up
here rather than as a 401 in a deployment.
"""

import base64
import json
from datetime import datetime, timezone

import httpx
import pytest
from bakobo.errors import BakoboError
from heti.ephemeral import EphemeralKey

from merti import errors
from merti.imbu import ISSUANCES_PATH, ImbuIssuer, content_digest
from merti.ports import Issuer

WHEN = datetime(2026, 9, 11, 12, 0, tzinfo=timezone.utc)
EXPIRES = datetime(2026, 10, 11, 12, 0, tzinfo=timezone.utc)
GRANT = b"-IPEX-GRANT-BYTES-not-really-cesr"


def _issuer(answer, *, key=None):
    """An ImbuIssuer whose imbu is whatever ``answer`` decides, plus what it was sent."""
    seen = {}

    def handle(request: httpx.Request) -> httpx.Response:
        seen["request"] = request
        return answer(request)

    made = ImbuIssuer(base_url="http://127.0.0.1:9999", key=key or EphemeralKey.generate(),
                      entropy_bits=40, clock=lambda: WHEN,
                      transport=httpx.MockTransport(handle))
    return made, seen


def _granting(request):
    return httpx.Response(200, json={"grant": base64.b64encode(GRANT).decode()})


def test_the_adapter_satisfies_the_port():
    made, _ = _issuer(_granting)
    assert isinstance(made, Issuer)


def test_a_grant_comes_back_as_bytes():
    made, _ = _issuer(_granting)
    assert made.issue(aid="EClaimant", address="alice@example.com", expires=EXPIRES) == GRANT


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
    made, seen = _issuer(_granting)
    made.issue(aid="EClaimant", address="a@b.c", expires=EXPIRES)
    headers = {name.lower(): value for name, value in seen["request"].headers.items()}
    # The four wire names imbu's auth module names as the dialect it reads.
    for required in ("signature-input", "signature", "signify-resource", "signify-timestamp"):
        assert required in headers, required


def test_the_signer_identifies_itself_as_its_own_key():
    """A bare Ed25519 key whose public half IS the AID — no lockbox, nothing to fetch."""
    key = EphemeralKey.generate()
    made, seen = _issuer(_granting, key=key)
    made.issue(aid="EClaimant", address="a@b.c", expires=EXPIRES)
    assert seen["request"].headers["signify-resource"] == key.aid
    assert key.aid.startswith("B")


def test_the_body_digest_is_sent_and_matches_the_body():
    """imbu recomputes it and refuses a mismatch, so a wrong one is worse than none."""
    made, seen = _issuer(_granting)
    made.issue(aid="EClaimant", address="a@b.c", expires=EXPIRES)
    assert seen["request"].headers["content-digest"] == content_digest(seen["request"].content)


def test_the_digest_is_covered_by_the_signature():
    """imbu requires content-digest among the covered components whenever there is a body.

    A signature over method and path alone would authenticate a message that once came from merti
    rather than the instruction merti actually sent.
    """
    made, seen = _issuer(_granting)
    made.issue(aid="EClaimant", address="a@b.c", expires=EXPIRES)
    assert "content-digest" in seen["request"].headers["signature-input"].lower()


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


def test_a_success_whose_body_is_not_json_is_a_refusal_too():
    made, _ = _issuer(lambda request: httpx.Response(200, content=b"not json at all"))
    with pytest.raises(BakoboError) as caught:
        made.issue(aid="EClaimant", address="a@b.c", expires=EXPIRES)
    assert caught.value.code == errors.ISSUER_REFUSED.code


def test_the_two_issuers_assert_the_same_thing():
    """The reason the attribute map moved into merti.schemas: one shape, not two that drift.

    A verifier reading credentials from both would otherwise see two issuers with one name.
    """
    from merti import schemas
    made, seen = _issuer(_granting)
    made.issue(aid="EClaimant", address="alice@example.com", expires=EXPIRES)
    assert json.loads(seen["request"].content)["attributes"] == schemas.proof_of_control_attributes(
        address="alice@example.com", expires=EXPIRES, entropy_bits=40, asserted=WHEN)
