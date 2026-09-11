"""``merti demo``.

Worth testing rather than treating as a toy: it is the only thing that runs the real issuer outside
the suite, so if it rots, the thing a person reaches for to see whether merti works stops working —
and it is the artifact most likely to be run in front of somebody.
"""

import json

import pytest

from merti import cli, demo


@pytest.fixture(scope="module")
def walked():
    """One demo run, captured. Module-scoped because it mints an AID and a registry."""
    lines = []
    assert demo.run(address="alice@example.com", out=lines.append) == 0
    return "\n".join(lines)


def test_the_demo_issues_a_real_credential_against_the_pinned_schema(walked):
    from merti import schemas
    assert schemas.PROOF_OF_CONTROL_SAID in walked
    assert '"t": "acm"' in walked


def test_the_credential_binds_the_address_and_the_claimant(walked):
    assert '"res": "mailto:alice@example.com"' in walked
    assert "EDemoClaimant" in walked


def test_the_credential_carries_the_published_strength_and_an_expiry(walked):
    assert '"be": 40' in walked
    assert '"validUntil"' in walked


def test_the_printed_credential_is_valid_json(walked):
    """It is printed to be read, so a mangled dump would be worse than none."""
    body = walked[walked.index("the credential:") + len("the credential:"):]
    assert json.loads(body.strip())


def test_the_demo_says_it_is_witnessless_rather_than_hiding_it(walked):
    """The first question the credential invites. A demo must not teach the wrong answer."""
    assert "witnesses    none" in walked


def test_the_demo_shows_the_code_surviving_a_real_transcription(walked):
    """Pasting it back verbatim would exercise the one path that never fails (@2h9lmwd8)."""
    assert "types it back as" in walked
    assert "-" in walked.split("types it back as")[1].split("\n")[0]


def test_the_mailer_prints_instead_of_sending(capsys):
    mailer = demo.PrintingMailer()
    mailer.send(address="bob@example.com", code="ABCD1234")
    printed = capsys.readouterr().out
    assert "bob@example.com" in printed and "ABCD1234" in printed
    assert mailer.written == [("bob@example.com", "ABCD1234")]


@pytest.mark.parametrize("minted,expected", [
    ("ABCD1234", "abcd-1234"),
    ("0000AAAA", "OOOO-aaaa"),
])
def test_the_retyping_mangles_exactly_the_way_crockford_forgives(minted, expected):
    from merti import code
    typed = demo._as_a_person_would_retype(minted)
    assert typed == expected
    assert code.normalize(typed) == minted


def test_the_home_can_be_kept_so_the_issuer_survives_the_run(tmp_path):
    """--home is what turns the demo into the start of something rather than a throwaway."""
    home = str(tmp_path / "kept")
    assert demo.run(address="a@b.c", home=home, out=lambda _: None) == 0
    assert (tmp_path / "kept").exists()


def test_the_cli_routes_demo_without_demanding_the_fake_flag(monkeypatch):
    """--fake guards a SERVER that cannot do anything real. The demo is the opposite case."""
    seen = {}
    monkeypatch.setattr(cli, "demo_run", lambda **kwargs: seen.update(kwargs) or 0)
    assert cli.main(["demo", "--address", "z@y.x"]) == 0
    assert seen == {"address": "z@y.x", "home": None}
