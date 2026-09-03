"""The real heti adapter for the identifier port.

Every fixture here is keripy's own output by way of ``heti.testing`` rather than hand-rolled CESR,
which is heti's rule (`this.i` @4zqk7d there) and applies with more force one layer out: a merti
fixture that hand-built a KEL would be testing merti against merti's idea of KERI.

The fetch is injected in every test. That is not only speed — the adapter's whole job is to turn a
stranger's URL into evidence, and the failures worth testing are the ones a real network would
give us only by accident.
"""

from datetime import datetime, timedelta

import httpx
import pytest
from bakobo.errors import BakoboError
from heti.testing import Baseline

from merti import errors
from merti.adapters import HetiIdentifiers, OOBI_FETCH_CAP, fetch_oobi
from merti.ports import Identifiers


@pytest.fixture(scope="module")
def material():
    """A witnessed identifier with a KEL worth replaying, and the means to sign with it."""
    return Baseline.inception(witnesses=3, tally=2).interact()


@pytest.fixture
def oobi(material):
    return f"http://witness.example/oobi/{material.aid}/controller"


@pytest.fixture
def adapter(material):
    """An adapter whose network is a function returning the baseline's replay."""
    return HetiIdentifiers(fetch=lambda url, timeout: material.stream())


def test_resolve_reports_the_aid_and_the_witnesses_heti_established(adapter, material, oobi):
    resolved = adapter.resolve(oobi=oobi)
    assert resolved.aid == material.aid
    assert resolved.witnesses == material.witnesses


def test_the_adapter_satisfies_the_port(adapter):
    assert isinstance(adapter, Identifiers)


@pytest.mark.parametrize("bad", [
    "http://witness.example/",
    "http://witness.example/oobi",
    "http://witness.example/introduce/EABC/controller",
    "not a url at all",
])
def test_an_oobi_that_is_not_the_form_heti_resolves_is_refused(adapter, bad):
    with pytest.raises(BakoboError) as caught:
        adapter.resolve(oobi=bad)
    assert caught.value.code == errors.OOBI_MALFORMED.code


def test_an_oobi_naming_something_that_is_not_an_aid_is_refused(adapter):
    """heti raises ValueError here — a programmer error to it, ordinary paste damage to merti."""
    with pytest.raises(BakoboError) as caught:
        adapter.resolve(oobi="http://witness.example/oobi/not-an-aid/controller")
    assert caught.value.code == errors.OOBI_MALFORMED.code


def test_a_fetch_that_fails_is_reported_as_unreachable(material):
    def refuse(url, timeout):
        raise errors.OOBI_UNREACHABLE(oobi=url)

    adapter = HetiIdentifiers(fetch=refuse)
    with pytest.raises(BakoboError) as caught:
        adapter.resolve(oobi=f"http://witness.example/oobi/{material.aid}/controller")
    assert caught.value.code == errors.OOBI_UNREACHABLE.code


def test_the_real_fetcher_returns_what_the_witness_served(material):
    served = httpx.MockTransport(lambda request: httpx.Response(200, content=material.stream()))
    assert fetch_oobi("http://witness.example/oobi/x/controller",
                      transport=served) == material.stream()


def test_the_real_fetcher_stops_reading_at_the_cap(material):
    """The bound is here rather than in the adapter because only the reader can stop mid-stream."""
    flood = httpx.MockTransport(lambda request: httpx.Response(200, content=b"x" * 4096))
    with pytest.raises(BakoboError) as caught:
        fetch_oobi("http://witness.example/oobi/x/controller", cap=16, transport=flood)
    assert caught.value.code == errors.OOBI_OVERSIZE.code


@pytest.mark.parametrize("answer", [
    lambda request: httpx.Response(404),
    lambda request: (_ for _ in ()).throw(httpx.ConnectError("nothing listening")),
])
def test_the_real_fetcher_reports_every_failure_as_unreachable(answer):
    with pytest.raises(BakoboError) as caught:
        fetch_oobi("http://witness.example/oobi/x/controller",
                   transport=httpx.MockTransport(answer))
    assert caught.value.code == errors.OOBI_UNREACHABLE.code


def test_the_default_cap_is_the_one_heti_would_have_used(material):
    """Same bytes, same bound — a merti stricter than heti would be two disagreeing limits."""
    assert OOBI_FETCH_CAP == 32 * 1024 * 1024


def test_a_non_transferable_aid_surfaces_hetis_refusal_rather_than_a_merti_code(adapter):
    """~2gmb: heti settles most of open question 1 — a KEL-less AID has no key state to resolve."""
    bare = "BL8Fg5xgVIZNk7Il_sxZIPfEoCKISFyeBQppd8wyfLnD"
    with pytest.raises(BakoboError) as caught:
        adapter.resolve(oobi=f"http://witness.example/oobi/{bare}/controller")
    assert caught.value.code.startswith("e.feature.unsupported.aid")


def test_a_signature_under_the_current_keys_verifies(adapter, material, oobi):
    adapter.resolve(oobi=oobi)
    assert adapter.verify(aid=material.aid, data=b"a thing worth signing",
                          signature=material.sign(b"a thing worth signing"))


def test_a_signature_over_other_bytes_is_a_no_and_not_a_raise(adapter, material, oobi):
    adapter.resolve(oobi=oobi)
    assert not adapter.verify(aid=material.aid, data=b"what I asked you to sign",
                              signature=material.sign(b"something else entirely"))


def test_a_paste_that_is_not_a_signature_at_all_is_a_no(adapter, material, oobi):
    """heti raises ValueError for unparseable material. Here it arrived from a web form."""
    adapter.resolve(oobi=oobi)
    assert not adapter.verify(aid=material.aid, data=b"x", signature="oops I pasted the wrong thing")


def test_a_witness_that_goes_bad_between_the_two_calls_raises_rather_than_saying_no(material, oobi):
    """The port's one rule about raising: a check merti could not attempt is not a refusal.

    heti's own codes travel out untranslated here, which ``errors.py`` states as a boundary — the
    only heti refusal merti turns into a False is the one that means the signature disagreed.
    """
    answers = [material.stream(), b""]

    adapter = HetiIdentifiers(fetch=lambda url, timeout: answers.pop(0))
    adapter.resolve(oobi=oobi)
    with pytest.raises(BakoboError) as caught:
        adapter.verify(aid=material.aid, data=b"x", signature=material.sign(b"x"))
    assert caught.value.code != errors.CHALLENGE_SIG_MISMATCH.code
    assert caught.value.code.startswith("e.")


def test_verifying_for_an_identifier_never_resolved_raises_rather_than_saying_no(adapter, material):
    """Not a refusal: nothing was checked, and reporting False would invent a verdict."""
    with pytest.raises(BakoboError) as caught:
        adapter.verify(aid=material.aid, data=b"x", signature=material.sign(b"x"))
    assert caught.value.code == errors.IDENTIFIER_UNRESOLVED.code


def test_verify_refetches_so_it_answers_against_current_key_state(material, oobi):
    """The adapter remembers where to look, never what it saw. Rotation between the two
    signatures is the case this protects, and re-reading is what makes it visible."""
    calls = []

    def count(url, timeout):
        calls.append(url)
        return material.stream()

    adapter = HetiIdentifiers(fetch=count)
    adapter.resolve(oobi=oobi)
    adapter.verify(aid=material.aid, data=b"x", signature=material.sign(b"x"))
    assert len(calls) == 2


def test_a_remembrance_outlives_neither_its_ttl_nor_the_next_resolution(material, oobi):
    now = datetime(2026, 9, 3, 12, 0)
    adapter = HetiIdentifiers(
        fetch=lambda url, timeout: material.stream(),
        ttl=timedelta(minutes=30),
        clock=lambda: now,
    )
    adapter.resolve(oobi=oobi)
    now = now + timedelta(minutes=31)
    with pytest.raises(BakoboError) as caught:
        adapter.verify(aid=material.aid, data=b"x", signature=material.sign(b"x"))
    assert caught.value.code == errors.IDENTIFIER_UNRESOLVED.code
    assert adapter.remembered == 0


def test_a_live_remembrance_survives_a_sweep(material, oobi):
    now = datetime(2026, 9, 3, 12, 0)
    adapter = HetiIdentifiers(
        fetch=lambda url, timeout: material.stream(),
        ttl=timedelta(minutes=30),
        clock=lambda: now,
    )
    adapter.resolve(oobi=oobi)
    now = now + timedelta(minutes=1)
    adapter.resolve(oobi=oobi)
    assert adapter.remembered == 1
