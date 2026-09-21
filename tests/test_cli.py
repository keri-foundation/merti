"""The CLI: what it refuses, and what it hands the server when it does not."""

from __future__ import annotations

import base64

import pytest
from bakobo.errors import BakoboError
from falcon import testing

from merti import errors
from merti.cli import NO_REAL_ADAPTERS, issuer_for, main, parser


class Recorder:
    """Stands in for waitress, so the suite exercises main() without binding anything."""

    def __init__(self) -> None:
        self.app = None
        self.kwargs = None

    def __call__(self, application, **kwargs) -> None:
        self.app, self.kwargs = application, kwargs


def test_serving_without_fake_refuses_and_says_why(capsys):
    assert main(["serve"], serve=Recorder()) == 2
    assert NO_REAL_ADAPTERS in capsys.readouterr().out


def test_serving_with_fake_starts_a_working_app(capsys):
    recorder = Recorder()
    assert main(["serve", "--fake"], serve=recorder) == 0
    assert recorder.kwargs == {"host": "127.0.0.1", "port": 8080}
    assert "127.0.0.1:8080" in capsys.readouterr().out

    client = testing.TestClient(recorder.app)
    started = client.simulate_post("/v1/merti/ceremonies",
                                   json={"oobi": "http://w.example/oobi/EAlice"})
    assert started.status_code == 201
    assert started.json["aid"] == "EAlice"
    assert client.simulate_get("/dev/mailbox").status_code == 200


def test_host_and_port_are_settable():
    recorder = Recorder()
    main(["serve", "--fake", "--host", "0.0.0.0", "--port", "9999"], serve=recorder)
    assert recorder.kwargs == {"host": "0.0.0.0", "port": 9999}


def test_a_command_is_required():
    with pytest.raises(SystemExit):
        parser().parse_args([])


# -- revoke (`this.i` @ybglap6e) ---------------------------------------------------------------

class Revoker:
    """Stands in for the imbu-backed issuer, so the suite drives revoke without a network."""

    def __init__(self, raising=None) -> None:
        self.built = None
        self.revoked = []
        self._raising = raising

    def __call__(self, *, base_url, key_file):
        self.built = (base_url, key_file)
        return self

    def revoke(self, *, said):
        if self._raising is not None:
            raise self._raising
        self.revoked.append(said)


def test_revoking_ends_the_named_credential_and_says_nothing_was_sent(capsys):
    revoker = Revoker()
    assert main(["revoke", "--said", "ECred", "--imbu", "http://127.0.0.1:9999",
                 "--key", "/tmp/seed"], issuer=revoker) == 0
    assert revoker.revoked == ["ECred"]
    assert revoker.built == ("http://127.0.0.1:9999", "/tmp/seed")
    out = capsys.readouterr().out
    assert "revoked ECred" in out
    # The holder is told nothing, and an operator should not have to read this.i to learn that.
    assert "Nothing was sent to the holder" in out


def test_a_refused_revocation_reports_the_reason_and_fails(capsys):
    refusal = errors.REVOCATION_REFUSED(status="403", code="e.perm.denied.act.f",
                                        because="holds no destroy point")
    assert main(["revoke", "--said", "ECred", "--imbu", "http://x", "--key", "/tmp/seed"],
                issuer=Revoker(raising=refusal)) == 1
    assert "e.perm.denied.act.f" in capsys.readouterr().out


@pytest.mark.parametrize("missing", ["--said", "--imbu", "--key"])
def test_revoke_demands_all_three_of_what_it_needs(missing):
    """None of them has a defensible default — least of all which credential to end."""
    full = {"--said": "ECred", "--imbu": "http://x", "--key": "/tmp/seed"}
    argv = ["revoke"]
    for flag, value in full.items():
        if flag != missing:
            argv += [flag, value]
    with pytest.raises(SystemExit):
        parser().parse_args(argv)


@pytest.mark.parametrize("broken,why", [
    ("missing", "the path names nothing at all"),
    ("not base64url at all !!!", "the text is not base64url"),
    ("aGVsbG8", "the bytes decode but are not a 32-byte Ed25519 seed"),
    ("", "the file is empty"),
])
def test_an_unusable_key_file_is_a_coded_error_rather_than_a_traceback(tmp_path, broken, why):
    """Copilot, PR #5. Each of these raised a different library's exception past _revoke's catch.

    OSError, binascii.Error and cryptography's ValueError are one obstacle to the operator standing
    there — "that file is not a key" — so they get one code, and the library's own words travel
    inside it rather than being thrown away.
    """
    if broken == "missing":
        where = str(tmp_path / "nothing-here")
    else:
        seed = tmp_path / "seed"
        seed.write_text(broken)
        where = str(seed)

    with pytest.raises(BakoboError) as caught:
        issuer_for(base_url="http://x", key_file=where)
    assert caught.value.code == errors.KEY_UNUSABLE.code, why
    assert where in str(caught.value)


def test_a_revoke_with_an_unusable_key_file_exits_nonzero_and_says_why(capsys, tmp_path):
    """End to end through main(), with the REAL issuer_for — the traceback path Copilot found."""
    assert main(["revoke", "--said", "ECred", "--imbu", "http://x",
                 "--key", str(tmp_path / "nothing-here")]) == 1
    printed = capsys.readouterr().out
    assert errors.KEY_UNUSABLE.code in printed or "not a key I can sign with" in printed


def test_the_seed_is_read_from_a_file_rather_than_argv(tmp_path):
    """argv is readable by every process on the box, so a --key-seed flag would publish the key.

    This drives the REAL issuer_for, which is otherwise the one path in the module that the
    injectable seam hides.
    """
    from fiki import Key

    key = Key.generate()
    seed = tmp_path / "seed"
    seed.write_text(base64.urlsafe_b64encode(key.seed).decode().rstrip("=") + "\n")
    built = issuer_for(base_url="http://127.0.0.1:9999", key_file=str(seed))
    assert built.key.aid == key.aid
    assert built.base_url == "http://127.0.0.1:9999"


@pytest.mark.parametrize("junk", [
    "{seed}\n{seed}",
    "-----BEGIN KEY-----\n{seed}\n-----END KEY-----",
    "{seed} # the one for staging",
    "{seed}!!!",
])
def test_a_key_file_holding_a_good_seed_plus_garbage_is_refused(tmp_path, junk):
    """Copilot, PR #5. urlsafe_b64decode DISCARDS out-of-alphabet characters.

    So a file with a valid seed and anything else in it — a second seed from a bad paste, a PEM
    wrapper, a trailing comment — decoded to whatever survived the filter and was accepted as a
    credential. The same defect as the one closed in imbu._granted, in the other place merti turns
    base64 into bytes.
    """
    from fiki import Key

    good = base64.urlsafe_b64encode(Key.generate().seed).decode().rstrip("=")
    where = tmp_path / "seed"
    where.write_text(junk.format(seed=good))
    with pytest.raises(BakoboError) as caught:
        issuer_for(base_url="http://x", key_file=str(where))
    assert caught.value.code == errors.KEY_UNUSABLE.code


def test_a_seed_spelled_with_the_base64url_characters_still_decodes(tmp_path):
    """Strict is not the same as narrow: a real seed spelled base64url still has to work.

    Generated until a seed lands that actually uses `-` or `_`, so this exercises the alphabet
    rather than merely the happy path that would pass under either decoder.

    Deliberately NOT a claim that `+` and `/` are refused — `altchars` translates before the
    alphabet check, so standard base64 is still accepted, exactly as it was under the permissive
    decoder (kimi, fix review on PR #5). That is not the defect being closed: the defect was
    silent discarding, and a standard spelling decodes to the same bytes as its url-safe twin, so
    there is no wrong-key hazard in accepting both.
    """
    from fiki import Key

    for _ in range(200):
        key = Key.generate()
        spelled = base64.urlsafe_b64encode(key.seed).decode().rstrip("=")
        if "-" in spelled or "_" in spelled:
            break
    else:                                                    # pragma: no cover - 200 misses is ~0
        pytest.skip("no seed using the url-safe characters turned up")
    where = tmp_path / "seed"
    where.write_text(spelled + "\n")
    assert issuer_for(base_url="http://x", key_file=str(where)).key.aid == key.aid
