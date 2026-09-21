"""The whole ceremony with nothing faked but the mail.

**Gated, and slow, and the only test here that proves the thing merti is for.** Every other test
either fakes the claimant or fakes the issuer. This one stands the ceremony up against real
witnesses: a claimant AID that keripy incepted and three containers receipted, resolved by merti
fetching its OOBI over HTTP, with signatures keripy actually made and a credential heti actually
issued. The mail is printed, because reading an inbox is not part of the ceremony — merti sends a
code and a person types it back.

It needs a witness pool, which needs Docker, so it skips unless pointed at one. That gate follows
``bakobo/witness``'s own convention for its image oracles rather than inventing a second one::

    cd ../witness
    docker build -t witness:dev .
    WITNESS_IMAGE=witness:dev uv run witness pool up --name merti --count 3 --seed merti-lab
    uv run witness pool manifest --name merti --format json

    cd ../merti
    MERTI_POOL_OOBIS="<oobi>,<oobi>,<oobi>" uv run pytest tests/test_pool_oracle.py -s

    cd ../witness && uv run witness pool down --name merti

``--seed`` is worth using: a seeded pool gives the same AIDs and OOBIs every run, so the command
line above outlives the pool it was written against.
"""

import asyncio
import os
import pathlib
import tempfile

import pytest

from merti import schemas
from merti.adapters import HetiIdentifiers, open_issuer
from merti.ceremony import CODE_BITS, Merti, Stage
from merti.demo import RULES, PrintingMailer

OOBIS = [o.strip() for o in os.environ.get("MERTI_POOL_OOBIS", "").split(",") if o.strip()]

pytestmark = pytest.mark.skipif(
    not OOBIS,
    reason="set MERTI_POOL_OOBIS to a witness pool's OOBIs (see this module's docstring)",
)


def _run(coroutine):
    return asyncio.run(coroutine)


@pytest.fixture(scope="module")
def claimant():
    """A real AID, witnessed by the pool, whose OOBI a witness will serve to merti."""
    from heti.anchored.produce.lockbox import Lockbox

    with tempfile.TemporaryDirectory() as scratch:
        box = Lockbox.create(path=str(pathlib.Path(scratch) / "claimant"),
                             passcode="a-claimant-passcode-21-plus")
        try:
            designated = [_run(box.learn_witness(oobi=oobi)) for oobi in OOBIS]
            facet = _run(box.mint(witnesses=tuple(designated), toad=len(designated),
                                  alias="claimant"))
            # The OOBI a person would paste: /oobi/<cid>/<role>, served BY a witness. Built from
            # the first pool OOBI's origin, so it follows the pool rather than being hardcoded.
            origin = OOBIS[0].split("/oobi/")[0]
            yield facet, f"{origin}/oobi/{facet.aid}/witness", tuple(designated)
        finally:
            box.close()


@pytest.fixture(scope="module")
def issuer():
    with tempfile.TemporaryDirectory() as scratch:
        made = open_issuer(
            home=str(pathlib.Path(scratch) / "issuer"), passcode="an-issuer-passcode-21-plus",
            alias="bakobo-email-poc", witnesses=(), schema_raw=schemas.proof_of_control(),
            rules=RULES, entropy_bits=CODE_BITS,
        )
        try:
            yield made
        finally:
            made.facet._lockbox.close()


def test_merti_resolves_a_real_claimant_and_agrees_about_its_witnesses(claimant):
    facet, oobi, designated = claimant
    resolved = HetiIdentifiers().resolve(oobi=oobi)
    assert resolved.aid == facet.aid
    assert set(resolved.witnesses) == set(designated)


def test_a_real_signature_verifies_and_a_wrong_one_does_not(claimant):
    """The three answers the port owes, against material keripy actually produced."""
    facet, oobi, _ = claimant
    identifiers = HetiIdentifiers()
    identifiers.resolve(oobi=oobi)

    nonce = b"bytes the claimant was asked to sign"
    assert identifiers.verify(aid=facet.aid, data=nonce,
                              signature=facet.sign(data=nonce).decode()) is True
    assert identifiers.verify(aid=facet.aid, data=b"other bytes",
                              signature=facet.sign(data=nonce).decode()) is False
    # The F-8XVD path: heti raises ValueError here, and merti owes a refusal rather than a crash.
    assert identifiers.verify(aid=facet.aid, data=nonce,
                              signature="pasted the wrong line") is False


def test_the_whole_ceremony_with_real_identifiers_and_a_real_credential(claimant, issuer, capsys):
    """Resolve, challenge, sign, address, code, retype, terms, issue — nothing faked but mail."""
    facet, oobi, _ = claimant
    service = Merti(identifiers=HetiIdentifiers(), mailer=PrintingMailer(), issuer=issuer)

    challenge = service.begin(oobi=oobi)
    assert challenge.aid == facet.aid
    assert len(challenge.witnesses) == len(OOBIS)

    token, stage = service.prove(
        aid=facet.aid, signature=facet.sign(data=challenge.nonce.encode()).decode())
    assert stage is Stage.ADDRESS

    service.offer_address(token=token, address="alice@example.com", consent=True)
    assert service.stage(token=token) is Stage.CODE

    sent = capsys.readouterr().out
    code = [line for line in sent.splitlines() if "the code is" in line][0].split()[3]
    # Retyped the way a person does, to prove Crockford's tolerance on real material too.
    typed = f"{code.lower()[:4]}-{code.lower()[4:]}".replace("0", "O")
    service.prove_address(token=token, code=typed,
                          signature=facet.sign(data=typed.encode()).decode())
    assert service.stage(token=token) is Stage.TERMS

    issued = service.issue(token=token)
    assert service.stage(token=token) is Stage.ISSUED
    assert len(issued.grant) > 1000
    # The name as well as the bytes (`this.i` @qisa6jvt), against real heti retention rather than
    # a fixture — this oracle is the only place the SAID recovery runs on a credential heti
    # actually kept.
    assert issued.said == service.credential(token=token)
    assert issued.said.startswith("E")
    print(f"\nissued {len(issued.grant)} bytes of IPEX grant to {facet.aid}, as {issued.said}")
