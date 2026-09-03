"""One reading of an OOBI, shared by the ceremony, the fake and the real adapter.

The cases that matter are the ones where the fake used to disagree (``~3zxv``). `/oobi/<aid>` was
never the problem — both readings agreed on it, which is exactly why the divergence survived a flow
review: every fixture in the suite happened to use the two-segment form.
"""

import pytest

from bakobo.errors import BakoboError

from merti import errors, oobi
from merti.fakes import FakeIdentifiers

ALICE = "EAlice0000000000000000000000000000000000000"
WITNESS = "BWitness00000000000000000000000000000000000"


@pytest.mark.parametrize("value,expected", [
    ("https://a.example/oobi/E1", True),
    ("http://a.example/oobi/E1", True),
    ("https:/a.example/oobi/E1", False),
    ("gopher://a.example/oobi/E1", False),
    ("https://a.example", False),
    ("https://a.example/", False),
])
def test_valid(value, expected):
    assert oobi.valid(value) is expected


@pytest.mark.parametrize("form,value", [
    ("bare", f"http://w.example/oobi/{ALICE}"),
    ("with a role", f"http://w.example/oobi/{ALICE}/controller"),
    ("with a role and an endpoint provider", f"http://w.example/oobi/{ALICE}/witness/{WITNESS}"),
    ("with a port and a trailing slash", f"http://w.example:5642/oobi/{ALICE}/controller/"),
    ("with a query nobody asked for", f"http://w.example/oobi/{ALICE}/controller?x=1"),
])
def test_the_first_aid_is_the_subject_whatever_follows_it(form, value):
    """keripy's OOBI_URL_TEMPLATE is /oobi/{cid}/{role}, and its optional fourth segment is the
    endpoint provider — a witness, never the subject. Reading the last segment instead would check
    the claimant's signature against their witness's key state."""
    assert oobi.aid_in(value) == ALICE, form


@pytest.mark.parametrize("value", [
    "http://w.example/",
    "http://w.example/oobi",
    f"http://w.example/introduce/{ALICE}/controller",
    f"http://w.example/.well-known/keri/oobi/{ALICE}",
    "not a url at all",
])
def test_a_shape_heti_will_not_resolve_is_refused(value):
    with pytest.raises(BakoboError) as caught:
        oobi.aid_in(value)
    assert caught.value.code == errors.OOBI_MALFORMED.code


def test_the_fake_reads_an_oobi_the_way_the_real_adapter_does():
    """The regression this module exists to stop. The fake took the last segment, so this case
    resolved to the witness and every ceremony below it ran against the wrong identifier."""
    served = f"http://w.example/oobi/{ALICE}/witness/{WITNESS}"
    assert FakeIdentifiers().resolve(oobi=served).aid == oobi.aid_in(served) == ALICE
