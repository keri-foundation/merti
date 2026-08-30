# merti

*Issue credentials for ceremonies an automated oracle can judge.*

merti is a service where a party binds a credential to an AID it controls by passing a ceremony software can judge on its own: prove you can read this email, write this DNS record, answer this challenge. What is actually being built is the ceremony-independent frame — bind an AID, accept terms, present evidence, receive an ACDC — so that the second credential type is a plugin rather than a project.

It is **infrastructure and dogfood, not a product**. It exists to learn, and to make better demos in the ecosystem. That means the verify side and the holder's import path matter as much as issuance: a credential nobody can receive cannot be shown to anyone.

> **Status: nothing runs yet.** The repo holds intent and one ceremony walkthrough. There is no code, no tests, and no CI.

## Where things are

| Path | Contents |
|---|---|
| [`this.i`](this.i) | The intent tree — the source of truth for why this repo is built the way it is. Read it before designing anything. |
| [`docs/ceremony-email.md`](docs/ceremony-email.md) | The email proof-of-control walkthrough: the flow in the words the person reads, what they need before step one, and where it breaks. |

## How the work is sequenced

Each ceremony's human flow is written and reviewed as prose **before** the intent that constrains it (`this.i` `@zwvdsj`), because for this service the flow is the architecture — whether a stranger can finish determines the state machine, the error taxonomy, and whether a demo lands. The pattern is three beats: the walkthrough, then an unstyled prototype reviewed for sequence, then the visual pass.

It has already paid for itself once. Reading heti to answer two questions the first walkthrough left open confirmed the challenge-signing flow and broke the registry-free issuance default, which is now carried as a tension (`this.i` `@3y4oko`) instead of being discovered in code.

## Related repos

- [`../heti`](https://github.com/bakobo/heti) — the substrate: key state, signed-request verification, registries, issuance, IPEX. merti consumes it and is not part of it.
- [`../schema`](https://github.com/bakobo/schema) — where the credential schemas and their governance frameworks live, including `proof-of-control`, whose ceremony this repo implements first.
- [`../dev`](https://github.com/bakobo/dev) — the engineering standards and the review panel, including the `first-timer` lens this repo's rhythm depends on.
