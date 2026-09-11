"""The real SMTP mailer.

No mail server anywhere in here. The connection factory is injected, which is what makes every
line drivable before merti has ever been deployed — including the failure paths, which a real
server would only produce by accident.
"""

from datetime import datetime, timezone

import pytest
import smtplib
from bakobo.errors import BakoboError

from merti import errors
from merti.adapters import SmtpMailer
from merti.ports import Mailer

WHEN = datetime(2026, 9, 11, 12, 0, tzinfo=timezone.utc)


class Recorder:
    """An smtplib.SMTP stand-in that remembers what it was told to do."""

    def __init__(self, host, port, timeout=None, *, fail=None):
        self.host, self.port, self.timeout, self._fail = host, port, timeout, fail
        self.did: list[str] = []
        self.sent = []

    def __enter__(self):
        if self._fail is not None:
            raise self._fail
        return self

    def __exit__(self, *_):
        self.did.append("quit")
        return False

    def starttls(self):
        self.did.append("starttls")

    def login(self, username, password):
        self.did.append(f"login:{username}:{password}")

    def send_message(self, message):
        self.did.append("send")
        self.sent.append(message)


def _mailer(**overrides):
    made = {}
    fail = overrides.pop("fail", None)

    def factory(host, port, timeout=None):
        made["conn"] = Recorder(host, port, timeout, fail=fail)
        return made["conn"]

    mailer = SmtpMailer(host="mail.example", port=587, sender="Bakobo <noreply@bakobo.com>",
                        smtp=factory, clock=lambda: WHEN, **overrides)
    return mailer, made


def test_the_mailer_satisfies_the_port():
    mailer, _ = _mailer()
    assert isinstance(mailer, Mailer)


def test_sending_delivers_one_message_to_the_address():
    mailer, made = _mailer()
    mailer.send(address="alice@example.com", code="SNOWDRIFT-41")
    (message,) = made["conn"].sent
    assert message["To"] == "alice@example.com"
    assert message["From"] == "Bakobo <noreply@bakobo.com>"
    assert "SNOWDRIFT-41" in message.get_content()


def test_the_message_tells_the_reader_to_check_spam():
    """The walkthrough calls this the most common failure in the ceremony. It is a requirement."""
    mailer, made = _mailer()
    mailer.send(address="alice@example.com", code="X")
    assert "spam folder" in made["conn"].sent[0].get_content()


def test_the_message_says_the_code_is_worthless_unsigned():
    """So somebody who receives a misdirected code does not think they hold something dangerous."""
    mailer, made = _mailer()
    mailer.send(address="stranger@example.com", code="X")
    assert "unsigned paste cannot finish" in made["conn"].sent[0].get_content()


def test_the_message_carries_the_headers_a_filter_looks_for():
    mailer, made = _mailer()
    mailer.send(address="alice@example.com", code="X")
    message = made["conn"].sent[0]
    assert message["Subject"]
    assert message["Message-ID"].startswith("<")
    assert message["Date"] == "Fri, 11 Sep 2026 12:00:00 +0000"
    assert message["Auto-Submitted"] == "auto-generated"


def test_starttls_runs_before_the_message_when_asked():
    mailer, made = _mailer()
    mailer.send(address="a@b.c", code="X")
    assert made["conn"].did.index("starttls") < made["conn"].did.index("send")


def test_a_plaintext_relay_can_be_asked_for_explicitly():
    """A local relay on loopback has no certificate, and demanding one would make it unusable."""
    mailer, made = _mailer(starttls=False)
    mailer.send(address="a@b.c", code="X")
    assert "starttls" not in made["conn"].did


def test_credentials_are_only_offered_when_there_are_any():
    mailer, made = _mailer(username="bakobo", password="hunter2")
    mailer.send(address="a@b.c", code="X")
    assert "login:bakobo:hunter2" in made["conn"].did

    anonymous, made2 = _mailer()
    anonymous.send(address="a@b.c", code="X")
    assert not any(d.startswith("login") for d in made2["conn"].did)


@pytest.mark.parametrize("failure", [
    smtplib.SMTPRecipientsRefused({"a@b.c": (550, b"no such user")}),
    smtplib.SMTPServerDisconnected("gone"),
    ConnectionRefusedError("nothing listening"),
    TimeoutError("too slow"),
])
def test_every_way_the_send_can_fail_reads_as_one_retryable_code(failure):
    """The person waiting cannot act on the difference, and all of them are worth retrying."""
    mailer, _ = _mailer(fail=failure)
    with pytest.raises(BakoboError) as caught:
        mailer.send(address="a@b.c", code="X")
    assert caught.value.code == errors.MAIL_UNDELIVERABLE.code


def test_the_failure_does_not_leak_the_code_into_the_error():
    """An error rendered into a page or a log must not carry the secret it failed to deliver."""
    mailer, _ = _mailer(fail=ConnectionRefusedError("nope"))
    with pytest.raises(BakoboError) as caught:
        mailer.send(address="a@b.c", code="SNOWDRIFT-41")
    assert "SNOWDRIFT-41" not in str(caught.value)


def test_the_default_connection_is_real_smtp():
    """The injected factory is a test seam, not the deployment path — the default has to be real."""
    assert SmtpMailer(host="h", port=25, sender="a@b.c").smtp is smtplib.SMTP
