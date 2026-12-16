# merti

[![CI](https://github.com/keri-foundation/merti/actions/workflows/ci.yml/badge.svg)](https://github.com/keri-foundation/merti/actions/workflows/ci.yml)
[![CodeQL](https://github.com/keri-foundation/merti/actions/workflows/codeql.yml/badge.svg)](https://github.com/keri-foundation/merti/actions/workflows/codeql.yml)

*Issue credentials for ceremonies an automated oracle can judge.*

> **Prototype.** merti is published under Apache-2.0. Its interfaces may change, and it is not meant to issue credentials anyone relies on yet. It builds on [heti](https://github.com/keri-foundation/heti) for KERI/ACDC issuance and verification. To contribute, see [`CONTRIBUTING.md`](CONTRIBUTING.md); to report a vulnerability, [`SECURITY.md`](SECURITY.md).

merti is a service where a party binds a credential to an AID it controls by passing a ceremony software can judge on its own: prove you can read this email, write this DNS record, answer this challenge. What is actually being built is the ceremony-independent frame — bind an AID, accept terms, present evidence, receive an ACDC — so that the second credential type is a plugin rather than a project.

It is **infrastructure and dogfood, not a product**. It exists to learn, and to make better demos in the ecosystem. That means the verify side and the holder's import path matter as much as issuance: a credential nobody can receive cannot be shown to anyone.

> **Status: a prototype on fakes.** The email proof-of-control ceremony runs end to end — resolve, challenge, address, code, terms, issue — but by default the adapters behind it are fakes: it verifies no real signature and sends no real mail. The real adapters over heti exist and are exercised by the demo and the gated oracle below. See [`this.i`](this.i) `@t53nhw` and `@5ao43h` for why that is the order.

## From a fresh clone to passing tests

Requires [uv](https://docs.astral.sh/uv/) and Python 3.14+.

```sh
uv sync          # create the venv and install deps (incl. dev)
uv run pytest    # the suite, behind a 100% branch-coverage gate
```

## Seeing it issue a real credential

```sh
uv run merti demo --address you@example.com
```

That mints an issuer AID, opens a registry, issues a schema-validated ACDC and builds an IPEX grant, then prints the credential. No network, no email account, no keys. It fakes the claimant's signature and prints the mail instead of sending it, and says so in its own output — the identifier adapter resolves a claimant by *fetching their OOBI*, so an AID minted in that process is exactly what it cannot read.

To make that half real too, stand up a throwaway witness pool with [`bakobo/witness`](https://github.com/bakobo/witness) and run the gated oracle, which walks the whole ceremony with nothing faked but the mail:

```sh
cd ../witness && docker build -t witness:dev .
WITNESS_IMAGE=witness:dev uv run witness pool up --name merti --count 3 --seed merti-lab
uv run witness pool manifest --name merti --format json      # the OOBIs

cd ../merti
MERTI_POOL_OOBIS="<oobi>,<oobi>,<oobi>" uv run pytest tests/test_pool_oracle.py -s

cd ../witness && uv run witness pool down --name merti
```

It skips without that variable, so `uv run pytest` stays hermetic. `--seed` makes the pool's AIDs and OOBIs reproducible, so the command line outlives the pool it was written against.

## Walking the prototype

Two processes. The service:

```sh
uv run merti serve --fake       # http://127.0.0.1:8080
```

`--fake` is required, and refusing to start without it is deliberate: every adapter is a fake, and a server that looked real because someone forgot an argument is exactly the failure the fail-closed rule is about.

The web surface, in another terminal:

```sh
cd web && npm install && npm run dev
```

It is **deliberately unstyled**. Beat two of the rhythm below is about the sequence, and it is much harder to hear "step four asks for something I cannot produce" over an opinion about a button. The visual pass comes later.

The fake identifier port accepts the literal string `signed:<the bytes you were asked to sign>`, and the screen shows you exactly what to paste. The fake mailer delivers nowhere, so the code it "sent" is readable at `/dev/mailbox` — a route mounted only under `--fake`, and one that would hand every ceremony's proof to whoever asked if it ever reached a deployment.

## Where things are

| Path | Contents |
|---|---|
| [`this.i`](this.i) | The intent tree — the source of truth for why this repo is built the way it is. Read it before designing anything. |
| [`docs/ceremony-email.md`](docs/ceremony-email.md) | The email proof-of-control walkthrough: the flow in the words the person reads, what they need before step one, and where it breaks. |
| [`docs/revocation.md`](docs/revocation.md) | How an operator ends a credential merti issued, and the limit that ships with it — imbu grants `destroy` by verb rather than by credential. |
| `src/merti/ceremony.py` | The state machine. Everything the person walks, and nothing about email. |
| `src/merti/ports.py` | The three seams — identifiers, mailer, issuer — shaped to heti's real signatures. |
| `src/merti/oobi.py` | What an OOBI looks like, in one place, so the ceremony and both adapters cannot read one differently. |
| `src/merti/fakes.py` | The fake adapters. They ship in the package because the prototype server runs on them. |
| `src/merti/adapters.py` | The real ones over heti: the identifier seam on heti's pure verification path with no lockbox, and the issuer that does hold one. |
| `src/merti/imbu.py` | The other issuer arm — imbu's control plane over plain RFC 9421, so merti holds no issuer keys. Issuance and revocation. |
| `src/merti/http.py` | The falcon binding and RFC 9457 problem+json. |
| `web/` | The unstyled React walk (Vite + TypeScript), built to static assets a deployment serves from the falcon process. |

## How the work is sequenced

Each ceremony's human flow is written and reviewed as prose **before** the intent that constrains it (`this.i` `@zwvdsj`), because for this service the flow is the architecture — whether a stranger can finish determines the state machine, the error taxonomy, and whether a demo lands. Three beats: the walkthrough, then this unstyled prototype reviewed for sequence, then the visual pass.

It has paid for itself twice. Reading heti to answer two questions the walkthrough left open confirmed the challenge-signing flow and broke the registry-free issuance default, now carried as a tension (`@3y4oko`). Then the first-timer and human-surface panel found that the walkthrough presumed KERI vocabulary from its opening sentence and named no destination for a reader with no AID — which turned out to be a scope fact, not a copy fix, and is now the constraint at `@qy4is7`.

## Related repos

- [`../heti`](https://github.com/keri-foundation/heti) — the substrate: key state, signed-request verification, registries, issuance, IPEX. merti consumes it and is not part of it.
- [`../schema`](https://github.com/bakobo/schema) — where the credential schemas and their governance frameworks live, including `proof-of-control`, whose ceremony this repo implements first.
- [`../fiki`](https://github.com/bakobo/fiki) — RFC 9421 request signing with a bare Ed25519 key as the identifier, no KERI dependencies. merti signs imbu's control plane with it (`this.i` `@6vwwglyb`).
