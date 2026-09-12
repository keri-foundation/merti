"""The consumer half of the imbu issuances contract.

``contract/imbu-issuances.json`` states what merti depends on from imbu. This module proves merti
actually sends it; imbu vendors the same file and proves it accepts it. Neither proof is worth much
alone, which is the invariant in ``dev/standards/contracts.md`` — a contract artifact must be
executed by both sides.

What this cannot prove is that imbu is running the same revision of the file. That is what the
digest assertion on imbu's vendored copy is for, and what tier 5 eventually settles by talking to a
real one (``~2jlo``).
"""

import json
import pathlib

import httpx
import pytest
from heti.ephemeral import EphemeralKey

from merti.imbu import ISSUANCES_PATH, ImbuIssuer, content_digest

CONTRACT = json.loads(
    (pathlib.Path(__file__).parent.parent / "contract" / "imbu-issuances.json").read_text()
)


def _client(answer):
    seen = {}

    def handle(request: httpx.Request) -> httpx.Response:
        seen["request"] = request
        return answer(request)

    made = ImbuIssuer(base_url="http://127.0.0.1:9999", key=EphemeralKey.generate(),
                      entropy_bits=40, transport=httpx.MockTransport(handle))
    return made, seen


def test_the_contract_names_the_route_merti_actually_posts_to():
    assert CONTRACT["route"] == {"method": "POST", "path": ISSUANCES_PATH}


def test_merti_covers_every_component_the_contract_says_it_covers():
    """If imbu tightens the covered set, this is where merti learns rather than in a 401."""
    from merti.imbu import SIGNED_FIELDS
    assert list(SIGNED_FIELDS) == CONTRACT["signing"]["covered_components"]


def test_merti_signs_as_the_signer_kind_the_contract_states():
    key = EphemeralKey.generate()
    assert CONTRACT["signing"]["signer_kind"] == "non-transferable"
    assert key.aid.startswith("B")


@pytest.mark.parametrize("case", CONTRACT["cases"], ids=[c["name"] for c in CONTRACT["cases"]])
def test_merti_sends_the_shape_each_case_records(case):
    """Every key the contract's request body names must appear in what merti actually sends.

    Shape rather than literal equality: the timestamps and the recipient are merti's to compute per
    ceremony, so pinning their values would test the fixture instead of the contract.
    """
    made, seen = _client(lambda request: httpx.Response(200, json={"grant": "AAA="}))
    made.issue(aid="EClaimant", address="alice@example.com",
               expires=__import__("datetime").datetime(2026, 10, 12))
    sent = json.loads(seen["request"].content)

    for key in case["request"]["body"]:
        if key == "message" and "message" not in case["request"]["body"]:
            continue
        assert key in sent, f"{case['name']} names {key} and merti does not send it"
    for key in case["request"]["body"]["attributes"]:
        assert key in sent["attributes"], f"{case['name']} names attributes.{key}"


def test_merti_reads_the_grant_out_of_the_field_the_contract_names():
    field, = CONTRACT["cases"][0]["response"]["body_requires"]
    made, _ = _client(lambda request: httpx.Response(200, json={field: "aGVsbG8="}))
    assert made.issue(aid="E", address="a@b.c",
                      expires=__import__("datetime").datetime(2026, 10, 12)) == b"hello"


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
    made, seen = _client(lambda request: httpx.Response(200, json={"grant": "AAA="}))
    made.issue(aid="E", address="a@b.c", expires=__import__("datetime").datetime(2026, 10, 12))
    assert seen["request"].headers["content-digest"] == content_digest(seen["request"].content)
    assert "content-digest" in seen["request"].headers["signature-input"].lower()


def test_merti_calls_none_of_the_routes_the_contract_records_as_unused():
    """A later reader should not assume merti simply has not got round to them."""
    source = (pathlib.Path(__file__).parent.parent / "src" / "merti" / "imbu.py").read_text()
    for route in CONTRACT["not_used"]["routes"]:
        assert route not in source, f"imbu.py reaches {route}, which the contract says it does not"
