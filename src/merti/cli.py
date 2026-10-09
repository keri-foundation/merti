"""``merti serve`` — the prototype server — and ``merti demo``, which issues for real.

``--fake`` is not a convenience flag, it is the whole mode. The only adapters that exist are the
fakes (``this.i`` @t53nhw), so a server without it would be a service that cannot verify a signature,
cannot send mail, and issues bytes that mean nothing — while looking from the outside exactly like
one that could. Refusing to start without the flag is the fail-closed reading of that: you cannot
run merti for real by forgetting an argument.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import pathlib

import waitress
from bakobo.errors import BakoboError
from fiki import Key
from fiki.errors import FikiError

from . import errors
from .ceremony import Merti
from .demo import run as demo_run
from .fakes import FakeIdentifiers, FakeIssuer, FakeMailer
from .http import app
from .imbu import ImbuIssuer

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

    demo = sub.add_parser(
        "demo", help="issue one real credential in this process and print it",
        description="Walks the whole ceremony with the REAL issuer — a heti lockbox, a minted AID, "
                    "an anchored registry, a schema-validated ACDC and an IPEX grant. The "
                    "claimant's signatures and the mail are faked, because a claimant minted here "
                    "has no HTTP endpoint for the identifier adapter to fetch, and because a demo "
                    "should need no account anywhere. Needs no network, no email and no keys.")
    demo.add_argument("--address", default="alice@example.com",
                      help="the address the credential will attest control of")
    demo.add_argument("--home", default=None,
                      help="keep the issuer lockbox here instead of throwing it away")

    revoke = sub.add_parser(
        "revoke", help="end a credential this merti issued, by its SAID",
        description="Asks this merti's imbu to revoke one credential. Revocation PUBLISHES and "
                    "does not convey: it is complete when the TEL event settles and every "
                    "verifier learns by replaying the TEL, so nothing is sent to the holder and "
                    "there is nothing to hand back. Deliberately a command and not a route — "
                    "merti's HTTP surface is public and unauthenticated, and a revocation door "
                    "on it would be an unauthenticated destroy verb (this.i @ybglap6e).")
    revoke.add_argument("--said", required=True,
                        help="the credential to end, as merti reported it at issuance")
    revoke.add_argument("--imbu", required=True,
                        help="base URL of the imbu whose control plane issued it")
    revoke.add_argument("--key", required=True, metavar="FILE",
                        help="file holding this merti's controller seed, base64url. A FILE and "
                             "never a flag or an environment variable: argv is readable by every "
                             "process on the box")
    return parsed


def issuer_for(*, base_url: str, key_file: str) -> ImbuIssuer:
    """The imbu-backed issuer an operator's ``revoke`` will drive.

    ``entropy_bits`` is zero because it is only ever read when building a credential's attributes,
    and revoking builds none. Passing a made-up number that happens never to be used would be worse
    than passing the one that says "not applicable here".

    Every way the file can fail to be a key becomes one coded error (Copilot, PR #5). A missing
    path raises ``OSError``, a mistyped seed ``binascii.Error``, a file that is not text a
    ``UnicodeDecodeError``, and a seed of the wrong length fiki's own ``MalformedKey`` — none of
    them a ``BakoboError``, so an operator typing a path wrong got a traceback naming a library
    they have never heard of. They are one obstacle to whoever is standing there ("that file is
    not a key"), so they get one code, and the specific reason travels inside it rather than being
    thrown away.

    ``FikiError`` is caught by its base class rather than by the concrete ones, which is the same
    boundary rule ``adapters.py`` states for heti: fiki owns its failures, merti translates them at
    the door, and which subclass fiki raises for a given malformation is fiki's to change. Catching
    ``MalformedKey`` alone would be merti depending on a detail it has no business knowing — and it
    is what the first draft of this fix did, so the suite caught it rather than an operator.

    ``validate=True``, because ``urlsafe_b64decode`` is the permissive decoder and DISCARDS every
    character outside the alphabet (Copilot, PR #5). A key file holding a good seed with anything
    else in it — a second seed concatenated by a bad copy-paste, a PEM header, a stray comment —
    decoded to whatever survived the filter and was accepted as a credential. This is the same
    defect as the one closed in ``imbu._granted`` two commits ago, in the other place merti turns
    base64 into bytes, and finding one and not sweeping for the other is what left it here.
    """
    try:
        seed = pathlib.Path(key_file).read_text().strip()
        # b64decode with altchars rather than urlsafe_b64decode, only because the urlsafe spelling
        # has no validate parameter to pass. Same alphabet, strict instead of forgiving.
        raw = base64.b64decode(seed + "=" * (-len(seed) % 4), altchars=b"-_", validate=True)
        key = Key.from_seed(raw)
    except (OSError, ValueError, binascii.Error, TypeError, FikiError) as unusable:
        raise errors.KEY_UNUSABLE(where=key_file, because=str(unusable) or
                                  unusable.__class__.__name__) from unusable
    return ImbuIssuer(base_url=base_url, entropy_bits=0, key=key)


def main(argv=None, *, serve=waitress.serve, issuer=issuer_for) -> int:
    """Run the CLI.

    ``serve`` defaults to the real server and ``issuer`` to the real imbu client; both are
    injectable, so the suite can drive every line of this function without binding a port or
    reaching a network — and without a coverage pragma, which would be a hole in the gate rather
    than a test.
    """
    options = parser().parse_args(argv)
    if options.command == "demo":
        return demo_run(address=options.address, home=options.home)
    if options.command == "revoke":
        return _revoke(options, issuer=issuer)
    if not options.fake:
        print(NO_REAL_ADAPTERS)
        return 2
    mailer = FakeMailer()
    service = Merti(identifiers=FakeIdentifiers(), mailer=mailer, issuer=FakeIssuer())
    print(f"merti (fakes only) on http://{options.host}:{options.port}")
    serve(app(service, mailer=mailer), host=options.host, port=options.port)
    return 0


def _revoke(options, *, issuer) -> int:
    """End one credential, and say which — or report why nothing was ended.

    A ``BakoboError`` is caught rather than allowed to traceback because an operator running a
    command deserves the sentence the error already carries, and the reasons that actually happen
    here are all things they can act on: an unreadable key file, a controller grant with no destroy
    point, and a credential the registry does not attest or has already revoked.

    Building the issuer is inside the ``try`` deliberately, because reading the key file is the
    first thing that can fail and was the one failure that used to escape as a traceback.
    """
    try:
        issuer(base_url=options.imbu, key_file=options.key).revoke(said=options.said)
    except BakoboError as refused:
        print(refused)
        return 1
    # Said rather than shown: there is nothing to show. imbu returns the grown chain and the KEL,
    # merti reads neither, and a verifier learns by replaying the TEL (`this.i` @ybglap6e).
    print(f"revoked {options.said}")
    print("Nothing was sent to the holder. A verifier learns this by replaying the TEL.")
    return 0
