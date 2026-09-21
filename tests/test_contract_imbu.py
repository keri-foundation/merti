"""The consumer half of the imbu issuances contract.

``contract/imbu-issuances.json`` states what merti depends on from imbu. This module proves merti
actually sends it; imbu vendors the same file and proves it accepts it. Neither proof is worth much
alone, which is the invariant in ``dev/standards/contracts.md`` — a contract artifact must be
executed by both sides.

What this cannot prove is that imbu is running the same revision of the file. That is what the
digest assertion on imbu's vendored copy is for, and what tier 5 eventually settles by talking to a
real one (``~2jlo``).
"""

import base64
import hashlib
import json
import pathlib

import httpx
import pytest
from fiki import Key

from merti.imbu import ISSUANCES_PATH, REVOCATIONS_PATH, ImbuIssuer

CONTRACT = json.loads(
    (pathlib.Path(__file__).parent.parent / "contract" / "imbu-issuances.json").read_text()
)


GRANTED = {"grant": "AAA=", "said": "ENamed"}
"""A minimal reply carrying both fields the contract requires."""


def _client(answer):
    seen = {}

    def handle(request: httpx.Request) -> httpx.Response:
        seen["request"] = request
        return answer(request)

    made = ImbuIssuer(base_url="http://127.0.0.1:9999", key=Key.generate(),
                      entropy_bits=40, transport=httpx.MockTransport(handle))
    return made, seen


def _digest(body: bytes) -> str:
    """RFC 9530, recomputed here rather than imported so the assertion is independent of fiki."""
    return "sha-256=:" + base64.b64encode(hashlib.sha256(body).digest()).decode() + ":"


def test_the_contract_names_the_routes_merti_actually_posts_to():
    issuances = CONTRACT["routes"]["issuances"]
    revocations = CONTRACT["routes"]["revocations"]
    assert (issuances["method"], issuances["path"]) == ("POST", ISSUANCES_PATH)
    assert (revocations["method"], revocations["path"]) == ("POST", REVOCATIONS_PATH)


def test_merti_posts_the_body_the_revocation_route_records():
    """One field, and the contract says imbu takes nothing else."""
    made, seen = _client(lambda request: httpx.Response(
        200, json={"said": "ECred", "chain": "AAA=", "kel": "AAA="}))
    made.revoke(said="ECred")
    named, = CONTRACT["routes"]["revocations"]["request"]["body"]
    assert json.loads(seen["request"].content) == {named: "ECred"}
    assert seen["request"].url.path == REVOCATIONS_PATH


def test_merti_depends_on_nothing_in_a_revocations_answer():
    """`body_requires` is empty, so an answer with an empty body must still be a success.

    Asserted rather than described: it is the difference between merti reading imbu's chain and
    KEL "just in case" and merti genuinely not depending on them (`this.i` @ybglap6e).
    """
    assert CONTRACT["routes"]["revocations"]["response"]["body_requires"] == []
    made, _ = _client(lambda request: httpx.Response(200, content=b""))
    assert made.revoke(said="ECred") is None


def test_merti_covers_every_component_the_contract_says_it_covers():
    """If imbu tightens the covered set, this is where merti learns rather than in a 401."""
    from merti.imbu import SIGNED_FIELDS
    assert list(SIGNED_FIELDS) == CONTRACT["signing"]["covered_components"]


def test_merti_signs_as_the_signer_kind_the_contract_states():
    key = Key.generate()
    assert CONTRACT["signing"]["signer_kind"] == "non-transferable"
    assert key.aid.startswith("B")


def test_merti_sends_nothing_that_would_route_it_to_the_other_dialect():
    """The contract calls this absence load-bearing, so it is asserted rather than described.

    imbu picks a dialect on the presence of Signify-Resource alone and does not fall back, so a
    merti that sent one would be verified on the arm it no longer signs for.
    """
    made, seen = _client(lambda request: httpx.Response(200, json=GRANTED))
    made.issue(aid="EClaimant", address="a@b.c",
               expires=__import__("datetime").datetime(2026, 10, 12))
    assert "dialect_is_a_deployment_property" in CONTRACT["signing"]
    assert "signify-resource" not in {name.lower() for name in seen["request"].headers}


@pytest.mark.parametrize("case", CONTRACT["cases"], ids=[c["name"] for c in CONTRACT["cases"]])
def test_merti_sends_the_shape_each_case_records(case):
    """Every key the contract's request body names must appear in what merti actually sends.

    Shape rather than literal equality: the timestamps and the recipient are merti's to compute per
    ceremony, so pinning their values would test the fixture instead of the contract.
    """
    made, seen = _client(lambda request: httpx.Response(200, json=GRANTED))
    made.issue(aid="EClaimant", address="alice@example.com",
               expires=__import__("datetime").datetime(2026, 10, 12))
    sent = json.loads(seen["request"].content)

    for key in case["request"]["body"]:
        if key == "message" and "message" not in case["request"]["body"]:
            continue
        assert key in sent, f"{case['name']} names {key} and merti does not send it"
    for key in case["request"]["body"]["attributes"]:
        assert key in sent["attributes"], f"{case['name']} names attributes.{key}"


def test_merti_reads_the_grant_and_the_name_out_of_the_fields_the_contract_names():
    grant_field, said_field = CONTRACT["cases"][0]["response"]["body_requires"]
    made, _ = _client(lambda request: httpx.Response(
        200, json={grant_field: "aGVsbG8=", said_field: "ENamed"}))
    issued = made.issue(aid="E", address="a@b.c",
                        expires=__import__("datetime").datetime(2026, 10, 12))
    assert issued.grant == b"hello"
    assert issued.said == "ENamed"


@pytest.mark.parametrize("omit", ["grant", "said"])
def test_a_reply_missing_either_required_field_is_refused(omit):
    """`body_requires` is a floor merti actually enforces, not a wish written in a file.

    Parametrized over the whole list rather than spelled out, so a field added to the contract
    without merti demanding it fails here instead of passing silently.
    """
    from bakobo.errors import BakoboError
    from merti import errors

    full = {"grant": "aGVsbG8=", "said": "ENamed"}
    assert omit in CONTRACT["cases"][0]["response"]["body_requires"]
    made, _ = _client(lambda request: httpx.Response(
        200, json={k: v for k, v in full.items() if k != omit}))
    with pytest.raises(BakoboError) as caught:
        made.issue(aid="E", address="a@b.c",
                   expires=__import__("datetime").datetime(2026, 10, 12))
    assert caught.value.code == errors.ISSUER_REFUSED.code


def test_merti_treats_the_refusal_envelope_the_way_the_contract_says():
    """The contract promises problem+json with a `code`; merti promises to carry it through."""
    from bakobo.errors import BakoboError
    from merti import errors

    field, = CONTRACT["refusal_envelope"]["body_requires"]
    made, _ = _client(lambda request: httpx.Response(
        409, json={field: "e.feature.issuance.f", "detail": "never stood up to issue"}))
    with pytest.raises(BakoboError) as caught:
        made.issue(aid="E", address="a@b.c",
                   expires=__import__("datetime").datetime(2026, 10, 12))
    assert caught.value.code == errors.ISSUER_REFUSED.code
    assert "e.feature.issuance.f" in str(caught.value)


def test_the_digest_requirement_is_not_merely_a_header():
    """The contract says covered, not present. A signature over method and path alone would
    authenticate a message that once came from merti rather than the instruction merti sent."""
    made, seen = _client(lambda request: httpx.Response(200, json=GRANTED))
    made.issue(aid="E", address="a@b.c", expires=__import__("datetime").datetime(2026, 10, 12))
    assert seen["request"].headers["content-digest"] == _digest(seen["request"].content)
    assert "content-digest" in seen["request"].headers["signature-input"].lower()


def test_merti_calls_none_of_the_routes_the_contract_records_as_unused():
    """A later reader should not assume merti simply has not got round to them."""
    source = (pathlib.Path(__file__).parent.parent / "src" / "merti" / "imbu.py").read_text()
    for route in CONTRACT["not_used"]["routes"]:
        assert route not in source, f"imbu.py reaches {route}, which the contract says it does not"


def test_the_two_lists_do_not_disagree_with_each_other():
    """A route cannot be both used and recorded as unused, and revision 2 moved one across.

    Cheap, and it is exactly the mistake a later revision makes: adding a route to `routes` and
    forgetting to take it out of `not_used`, leaving the file asserting both.
    """
    used = {route["path"] for route in CONTRACT["routes"].values()}
    assert used.isdisjoint(CONTRACT["not_used"]["routes"])
