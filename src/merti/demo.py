"""``merti demo`` — walk the whole ceremony in one process and print the credential.

**What this is for.** The issuer adapter and the code module are real, and until this existed there
was no way to watch them work: ``serve`` runs on fakes, and the only other exercise was the suite.
This runs the actual ``Merti`` state machine with the REAL issuer — a heti lockbox, a minted AID, an
anchored registry, a schema-validated ACDC and an IPEX grant — and prints what comes out.

**What is real here and what is not**, stated plainly because a demo that blurs that line is worse
than no demo:

- REAL: the issuer AID, the registry, the credential, its schema validation, the IPEX grant, the
  Crockford code, and every step of the ceremony's own state machine.
- NOT REAL: the claimant's signatures, and the mail. The signature port is faked because a claimant
  AID minted in this process has no HTTP endpoint, and merti's real identifier adapter resolves a
  claimant by FETCHING their OOBI — so a locally-minted identifier is exactly the thing it cannot
  read. Making that half real needs an AID witnessed by something reachable; see ``--help``.
- The mail is printed to the terminal instead of sent, which is the point of a demo you can run
  with no account anywhere.

**Witnessless, and it says so.** The issuer AID designates no witnesses, which is not a posture
anybody should deploy (heti @0wrjurj0 refuses to default it for that reason). It is stated in the
output rather than hidden, because "who witnesses this issuer" is the first question the credential
invites and a demo should not teach the wrong answer by omission.
"""

from __future__ import annotations

import tempfile
from dataclasses import dataclass

from . import schemas
from .adapters import open_issuer
from .ceremony import CODE_BITS, Merti
from .fakes import FakeIdentifiers, fake_signature

PASSCODE = "a-demo-passcode-of-21-plus"
"""Fixed, because this lockbox is thrown away and a secret nobody keeps is not a secret.

Never reuse this shape for a real home: ``open_issuer`` takes the passcode as an argument precisely
so a deployment supplies one that came from somewhere.
"""

RULES = {
    "d": "",
    "disclaimer": (
        "Bakobo verified that whoever controls this identifier could read a message sent to this "
        "address. It says nothing about who they are."
    ),
}


@dataclass
class PrintingMailer:
    """The oracle, replaced by the terminal. Every future ceremony type replaces this and nothing
    else, which is exactly why swapping it is all a demo needs to do."""

    written: list = None

    def __post_init__(self):
        self.written = []

    def send(self, *, address: str, code: str) -> None:
        self.written.append((address, code))
        print(f"  mail to {address}")
        print(f"  the code is {code}   ({CODE_BITS} bits, Crockford base32)")


def run(*, address: str, home: str | None = None, out=print) -> int:
    """Walk it, and print what each step produced."""
    with tempfile.TemporaryDirectory() as scratch:
        issuer = open_issuer(
            home=home or f"{scratch}/issuer", passcode=PASSCODE, alias="bakobo-email-poc",
            witnesses=(), schema_raw=schemas.proof_of_control(), rules=RULES,
            entropy_bits=CODE_BITS,
        )
        try:
            return _walk(issuer=issuer, address=address, out=out)
        finally:
            issuer.facet._lockbox.close()


def _walk(*, issuer, address: str, out) -> int:
    identifiers = FakeIdentifiers()
    mailer = PrintingMailer()
    service = Merti(identifiers=identifiers, mailer=mailer, issuer=issuer)

    out("")
    out(f"issuer AID   {issuer.facet.aid}")
    out(f"registry     {issuer.registry.regid}")
    out(f"schema       {schemas.PROOF_OF_CONTROL_SAID}")
    out("witnesses    none — a demo posture, and not one to deploy")
    out("")

    oobi = "http://witness.example/oobi/EDemoClaimant0000000000000000000000000000/controller"
    out("step 3  resolve the claimant's identifier")
    challenge = service.begin(oobi=oobi)
    out(f"  aid {challenge.aid}")

    out("step 4  sign the challenge")
    token, _ = service.prove(aid=challenge.aid,
                             signature=fake_signature(challenge.nonce.encode()))

    out(f"step 5  take the address, having said what is kept")
    out(f"step 6  send a code")
    service.offer_address(token=token, address=address, consent=True)

    sent = mailer.written[-1][1]
    typed = _as_a_person_would_retype(sent)
    out(f"  the claimant types it back as {typed}")
    out("          (lower case, hyphenated, O for 0 — Crockford reads all of that)")
    service.prove_address(token=token, code=typed, signature=fake_signature(typed.encode()))

    out("step 7  the terms")
    out("step 8  issue, and hand over")
    held = _capturing(issuer)
    issued = service.issue(token=token)
    out("")
    out(f"grant        {len(issued.grant)} bytes of IPEX, ready to admit")
    out(f"said         {issued.said}  — the credential's only name, and the handle to revoke it")
    out("")
    out("the credential:")
    out(_readable(held["acdc"].acdc))
    return 0


def _as_a_person_would_retype(code: str) -> str:
    """Mangle a correct reading the way a real transcription does, to show it still lands.

    Not decoration: the tolerance is the reason the alphabet was chosen (``this.i`` @2h9lmwd8), and
    a demo that pastes the code back verbatim would exercise the one path that never fails.
    """
    lowered = code.lower().replace("0", "O")
    return f"{lowered[:4]}-{lowered[4:]}"


def _readable(acdc: bytes) -> str:
    """The credential, pretty-printed — the part a person wants to read.

    Takes the ACDC the issuer BUILT rather than digging it out of the grant. The grant carries it
    as a CESR substream and not as inline JSON — the only JSON object in those bytes is the IPEX
    ``exn`` itself — so parsing it back out would mean reimplementing heti's framing in a demo, to
    recover something heti already handed us a moment earlier.
    """
    import json

    body = acdc.decode("utf-8", "replace")
    start = body.find("{")
    return "\n".join(f"  {line}" for line in
                      json.dumps(json.loads(body[start:]), indent=2).splitlines())


def _capturing(issuer):
    """Wrap the registry so the demo can show the credential, not only the envelope."""
    held = {}
    real = issuer.registry.issue

    async def capture(**kwargs):
        held["acdc"] = (await real(**kwargs))
        return held["acdc"]

    issuer.registry.issue = capture
    return held
