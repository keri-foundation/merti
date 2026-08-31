"""``merti serve`` — the prototype server, and nothing else yet.

``--fake`` is not a convenience flag, it is the whole mode. The only adapters that exist are the
fakes (``this.i`` @t53nhw), so a server without it would be a service that cannot verify a signature,
cannot send mail, and issues bytes that mean nothing — while looking from the outside exactly like
one that could. Refusing to start without the flag is the fail-closed reading of that: you cannot
run merti for real by forgetting an argument.
"""

from __future__ import annotations

import argparse

import waitress

from .ceremony import Merti
from .fakes import FakeIdentifiers, FakeIssuer, FakeMailer
from .http import app

NO_REAL_ADAPTERS = (
    "merti has no real adapters yet: signature checking, mail, and issuance are all fakes.\n"
    "Pass --fake to say you know that, or wait for the tranche that wires heti in."
)


def parser() -> argparse.ArgumentParser:
    """The argument surface, separate so a test can read it without running anything."""
    parsed = argparse.ArgumentParser(prog="merti", description=__doc__.splitlines()[0])
    sub = parsed.add_subparsers(dest="command", required=True)
    serve = sub.add_parser("serve", help="run the prototype server")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8080)
    serve.add_argument("--fake", action="store_true",
                       help="acknowledge that every adapter is a fake; required")
    return parsed


def main(argv=None, *, serve=waitress.serve) -> int:
    """Run the CLI.

    ``serve`` defaults to the real server and is injectable, so the suite can drive every line of
    this function without binding a port — and without a coverage pragma, which would be a hole in
    the gate rather than a test.
    """
    options = parser().parse_args(argv)
    if not options.fake:
        print(NO_REAL_ADAPTERS)
        return 2
    mailer = FakeMailer()
    service = Merti(identifiers=FakeIdentifiers(), mailer=mailer, issuer=FakeIssuer())
    print(f"merti (fakes only) on http://{options.host}:{options.port}")
    serve(app(service, mailer=mailer), host=options.host, port=options.port)
    return 0
