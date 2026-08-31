"""The CLI: what it refuses, and what it hands the server when it does not."""

from __future__ import annotations

import pytest
from falcon import testing

from merti.cli import NO_REAL_ADAPTERS, main, parser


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
