"""The HTTP binding: the walk over the wire, the token rules, and the shape of a refusal."""

from __future__ import annotations

import falcon
import pytest
from falcon import testing

from merti import errors
from merti.ceremony import Merti
from merti.fakes import FakeIdentifiers, FakeIssuer, FakeMailer, fake_signature
from merti.http import MEDIA_PROBLEM_JSON, TOKEN_HEADER, app, status_for

OOBI = "http://witness.example/oobi/EAlice0000000000000000000000000000000000000"
AID = "EAlice0000000000000000000000000000000000000"


@pytest.fixture
def mailer():
    return FakeMailer()


@pytest.fixture
def service(mailer):
    return Merti(identifiers=FakeIdentifiers(), mailer=mailer, issuer=FakeIssuer())


@pytest.fixture
def client(service, mailer):
    return testing.TestClient(app(service, mailer=mailer))


def start(client) -> dict:
    return client.simulate_post("/v1/merti/ceremonies", json={"oobi": OOBI}).json


def prove(client, nonce: str) -> str:
    result = client.simulate_put(f"/v1/merti/ceremonies/{AID}/proof",
                                 json={"signature": fake_signature(nonce.encode())})
    return result.json["token"]


def auth(token: str) -> dict:
    return {TOKEN_HEADER: token}


def test_the_whole_ceremony_over_http(client, mailer):
    started = client.simulate_post("/v1/merti/ceremonies", json={"oobi": OOBI})
    assert started.status_code == 201
    assert started.json["aid"] == AID
    assert started.json["stage"] == "challenge"
    assert started.json["witnesses"]

    token = prove(client, started.json["nonce"])

    posted = client.simulate_put(f"/v1/merti/ceremonies/{AID}/address", headers=auth(token),
                                 json={"address": "alice@example.com", "consent": True})
    assert posted.json["stage"] == "code"

    code = mailer.last_code()
    answered = client.simulate_put(f"/v1/merti/ceremonies/{AID}/address/proof", headers=auth(token),
                                   json={"code": code, "signature": fake_signature(code.encode())})
    assert answered.json["stage"] == "terms"

    issued = client.simulate_post(f"/v1/merti/ceremonies/{AID}/credential", headers=auth(token))
    assert issued.status_code == 201
    assert issued.json["grant"].startswith("-FAKE-GRANT-")
    assert issued.json["said"].startswith("E")
    assert issued.json["stage"] == "issued"

    standing = client.simulate_get(f"/v1/merti/ceremonies/{AID}", headers=auth(token))
    assert standing.json == {"aid": AID, "stage": "issued"}


def test_the_prototype_mailbox_shows_what_was_sent(client, mailer):
    started = start(client)
    token = prove(client, started["nonce"])
    client.simulate_put(f"/v1/merti/ceremonies/{AID}/address", headers=auth(token),
                        json={"address": "alice@example.com", "consent": True})
    outbox = client.simulate_get("/dev/mailbox")
    assert outbox.json["sent"] == [{"address": "alice@example.com", "code": mailer.last_code()}]


def test_the_mailbox_is_absent_unless_a_mailer_is_passed(service):
    bare = testing.TestClient(app(service))
    assert bare.simulate_get("/dev/mailbox").status_code == 404


# -- refusals ----------------------------------------------------------------------------------

def test_a_refusal_is_problem_json(client):
    failed = client.simulate_post("/v1/merti/ceremonies", json={"oobi": "not-an-oobi"})
    assert failed.status_code == 400
    assert failed.headers["content-type"] == MEDIA_PROBLEM_JSON
    assert failed.headers["bakobo-request-id"]
    assert failed.headers["content-language"] == "en"
    assert failed.json["code"] == errors.OOBI_MALFORMED.code
    assert failed.json["type"] == f"https://errors.bakobo.com/{errors.OOBI_MALFORMED.code}"
    assert failed.json["title"] == errors.OOBI_MALFORMED.title
    assert failed.json["retryable"] is False
    assert failed.json["args"] == []
    assert failed.json["instance"] == "/v1/merti/ceremonies"
    assert failed.json["request_id"] == failed.headers["bakobo-request-id"]


def test_args_are_positional_in_the_envelope(client):
    failed = client.simulate_put(f"/v1/merti/ceremonies/{AID}/proof", json={"signature": "nope"})
    assert failed.status_code == 404
    assert failed.json["code"] == errors.CEREMONY_MISSING.code
    assert failed.json["args"] == [AID]


def test_a_body_that_is_not_a_json_object_is_refused(client):
    failed = client.simulate_post("/v1/merti/ceremonies", json=["not", "an", "object"])
    assert failed.json["code"] == errors.BODY_MALFORMED.code


def test_an_unparseable_body_is_refused(client):
    failed = client.simulate_post("/v1/merti/ceremonies", body="{oh dear",
                                  content_type=falcon.MEDIA_JSON)
    assert failed.json["code"] == errors.BODY_MALFORMED.code


def test_a_missing_field_is_refused(client):
    failed = client.simulate_post("/v1/merti/ceremonies", json={"not_an_oobi": OOBI})
    assert failed.status_code == 400
    assert failed.json["code"] == errors.FIELD_MISSING.code
    assert failed.json["args"] == ["oobi"]


def test_a_non_string_field_is_refused(client):
    failed = client.simulate_post("/v1/merti/ceremonies", json={"oobi": 17})
    assert failed.json["code"] == errors.FIELD_MISSING.code


def test_a_missing_token_is_refused(client):
    start(client)
    failed = client.simulate_get(f"/v1/merti/ceremonies/{AID}")
    assert failed.status_code == 401
    assert failed.json["code"] == errors.TOKEN_INVALID.code


def test_a_token_for_another_identifier_is_refused(client):
    started = start(client)
    token = prove(client, started["nonce"])
    failed = client.simulate_get("/v1/merti/ceremonies/ESomebodyElse", headers=auth(token))
    assert failed.status_code == 401
    assert failed.json["code"] == errors.TOKEN_INVALID.code


def test_consent_must_be_explicit_over_the_wire(client):
    started = start(client)
    token = prove(client, started["nonce"])
    failed = client.simulate_put(f"/v1/merti/ceremonies/{AID}/address", headers=auth(token),
                                 json={"address": "alice@example.com", "consent": "yes please"})
    assert failed.status_code == 400
    assert failed.json["code"] == errors.CONSENT_MISSING.code


def test_the_wrong_step_is_a_conflict(client):
    started = start(client)
    token = prove(client, started["nonce"])
    failed = client.simulate_post(f"/v1/merti/ceremonies/{AID}/credential", headers=auth(token))
    assert failed.status_code == 409
    assert failed.json["code"] == errors.STAGE_CONFLICT.code


def test_an_oversized_value_is_too_large_not_merely_bad(client):
    failed = client.simulate_post("/v1/merti/ceremonies", json={"oobi": "h" * 3000})
    assert failed.status_code == 413
    assert failed.json["code"] == errors.TOO_LONG.code


def test_an_unreachable_oobi_is_a_retryable_503(service, mailer):
    service._identifiers.unreachable.add(OOBI)
    client = testing.TestClient(app(service, mailer=mailer))
    failed = client.simulate_post("/v1/merti/ceremonies", json={"oobi": OOBI})
    assert failed.status_code == 503
    assert failed.json["retryable"] is True


@pytest.mark.parametrize("code,expected", [
    ("e.input.range.length.f", 413),
    ("e.input.format.oobi.f", 400),
    ("e.id.invalid.token.f", 401),
    ("e.proof.challenge.sig.f", 400),
    ("e.state.conflict.stage.f", 409),
    ("e.state.missing.ceremony.f", 404),
    ("e.env.oobi.unreachable.r", 503),
    ("e.self.unknown.surprise.f", 500),
])
def test_status_for(code, expected):
    assert status_for(code) == expected
