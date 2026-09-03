# Ceremony walkthrough — email proof of control

**Status:** design input, not a description of anything that exists. This is beat one of the rhythm recorded in `this.i` `@zwvdsj`: the human flow is written and argued with before the intent that constrains it. Revised 2026-08-31 after the first-timer and human-surface panel; the findings and what was done with each are in [`reviews/2026-08-31-ceremony-walkthrough/`](../reviews/2026-08-31-ceremony-walkthrough).

**What the ceremony proves:** that whoever controls the identifier you gave me could also read a message I sent to the address you claimed. It proves nothing about who you are, and nothing about whether the address belongs to you in any legal sense. Those limits are the credential's whole meaning, so the copy has to carry them without a wall of text.

The ceremony is the data-sink form described in `bakobo/schema`'s `proof-of-control/index.md`: I hold the entropy, I send it to the resource, and you prove you can read it in a way that is bound to your identifier by a signature.

## Two words this document cannot avoid

**An AID** is an identifier you make for yourself and keep control of with a private key. Nobody issues it to you and nobody can revoke it, which is why a credential can be bound to it. It looks like a long string of letters and digits.

**An OOBI** is a web address that tells me where to fetch the key history behind an AID, so I can check that a signature really came from it. Your tooling prints one for you; you do not compose it by hand.

Both are terms of art from KERI, and neither is explained anywhere the reader has already been. Every user-facing screen that uses them carries a one-sentence gloss like the two above — not a link to a glossary, and not the bare word.

## What you need before you start

This section exists because the review lens that grades a built surface asks how well it serves someone who can get through it, and never asks what that person had to already have. For this ceremony the honest answer is uncomfortable, and hiding it until step four would be the cost-shifting the brand essence refuses.

You need two capabilities, not two products: something that can **sign with your AID's keys**, and something that can **receive a credential** — accept an IPEX grant, which the tooling usually calls an *admit*. A keripy script, a signify-based tool, or a wallet all qualify. Bakobo runs [heti](https://github.com/bakobo/heti) for both, and heti is a private repo today (`this.i` `@qy4is7`), so it is not something a stranger can go and install.

There is no browser-only path in tranche one. You will leave this page twice: once to sign a challenge, once to receive what I issue.

**If you have no AID, this ceremony is not where you get one.** merti will never hold your keys — if it did, the credential would be asserting something about merti rather than about you. The nearest real starting point is [WebOfTrust/keripy](https://github.com/WebOfTrust/keripy) and its `kli` command line, and it is honest to say that this is an afternoon of reading rather than a five-minute signup. The landing page says exactly that, in those terms, rather than implying a wizard exists.

## The happy path

**1 — Landing.** I say what you get, what it proves, what it costs (nothing), and what you need. The prerequisites are on this screen, not behind a link, and so is the sentence about not having an AID.

> I can issue you a credential that says you control an email address. You will give me your identifier, sign a challenge so I know the identifier is yours, and read a code I email you. The credential says only that: whoever holds that identifier could read mail sent to that address. It does not say who you are.
>
> You need tooling that can sign with your AID's keys and receive a credential. If you do not have an AID yet, this is not the place to get one — see below.

**2 — Bot filter.** The first request I accept is gated by a bot check. This is where a CAPTCHA belongs — throttling an unauthenticated endpoint — and not in a credential.

**3 — Your identifier.** You paste an OOBI, with the gloss above beside the field and an example of the shape. I resolve it, and then I show you what I found: the AID prefix, its witnesses, and the key history I will be checking your signature against. You confirm it is yours before I go further, because everything after this is wasted if you pasted the wrong thing.

> Paste your OOBI — the web address that tells me where to find your identifier's key history. Your tooling prints one for you.

**4 — The challenge.** I show you a nonce and the exact bytes to sign, plus the command that signs them. You sign locally, come back, and paste the signature. I verify it against the key history I resolved, as of now.

> Sign these bytes with the identifier you just gave me, and paste the signature back. I never see your keys, and I cannot do this step for you — if I could, the credential would be worthless.

This step is also the tool check (`this.i` `@j2f77s`). It is deliberately before I send any mail, so someone whose tooling cannot sign fails here having spent one paste, rather than after a round trip.

**5 — The address, and what I will do with it.** You give me the address. Before I send anything, I tell you what I keep: the address, for as long as the credential is valid, so I can put it in the credential; and a digest of the ceremony, indefinitely, so the issuance stays auditable. Not the message, not your IP beyond the rate-limiting window. This is the processing consent, and it is a different act from accepting the credential's terms — it happens here, before the data is collected, and the terms happen at the end.

**6 — The code.** I email a code to that address. You paste it back, signed, so the answer is bound to the same identifier that answered step four. An unsigned paste would let anyone who saw the code finish someone else's ceremony.

**7 — The terms.** I show, in plain words, what the governance framework binds both of us to, with a link to the framework itself and its SAID. There is no box to tick, and the screen says why:

> Accepting the credential is what accepts these terms. In the next step your tooling will *admit* it — that is the moment you agree. If you would rather not, close this page and nothing is issued to you.

**8 — Delivery.** I issue the credential and hand you a grant. You download it and admit it in your tooling, and that admit is your acceptance of step seven. The raw grant bytes are offered alongside the download, so a scripted holder with no wallet can proceed.

**9 — Done.** I tell you what you now hold, when it expires, how to renew it, and how to show it to someone. If this page does not survive being read by someone who has never presented a credential, the ceremony has produced an artifact nobody can use, which for a demo-purposed service is the same as failing.

## Where it breaks

**You have no AID.** The largest cliff, and the one that sets the audience. Tranche one serves people who already run KERI tooling, which is recorded as a constraint rather than left as an accident (`this.i` `@qy4is7`). The landing page says so and names the real starting point without pretending it is quick.

**The OOBI does not resolve.** Three operationally different failures, which must not collapse into one message, because each sends you somewhere different:

| What happened | What you see | Code | Retry? |
|---|---|---|---|
| It is not a well-formed OOBI | "That does not look like an OOBI. It should be a web address with `/oobi/` in its path, followed by your AID prefix." | `e.input.format.oobi.f` (merti) | no |
| I could not reach the address | "I could not reach the address in that OOBI. The host may be down — try again in a few minutes." | `e.env.oobi.unreachable.r` (merti) | yes |
| I reached it and it established no key history | "I reached that address, but it did not give me a key history for the identifier. Check that your witnesses have your inception event." | `e.state.missing.kel.r` (heti's) | yes |

Two of those three already have codes from the substrate, so merti's job at this step is mostly translation into house voice rather than a new taxonomy. The merti-side codes above are proposals, not registered.

**Your AID is non-transferable.** heti raises `e.feature.unsupported.aid.nontrans.f`. Whether merti refuses this or accepts it is still open — question 1 below.

**Your key rotates mid-ceremony.** I verify against key history as of a moment, so a rotation between step three and step four invalidates a signature that was honestly produced. Rare, confusing, and the error must say so rather than accusing you of a bad signature.

**The mail never arrives.** Spam foldering, greylisting, a typo, a provider that silently drops us. This is the most common failure in the whole ceremony and the one most likely to be blamed on me. It needs a resend with a cooling-off period, a visible "check spam", and a way to correct the address without starting over.

**You close the tab.** You come back and sign a fresh challenge with the same AID, and the ceremony picks up where it stopped (`this.i` `@zzlbin`). There is no cookie, no account, and no secret link — the identifier you are already proving is the only key the state is held under, and it expires on a short timer. Losing both the tab and the keys is unrecoverable, which is correct.

**The address is a shared mailbox or a list.** `proof-of-control/index.md` is explicit that a data sink must be readable only by its controller, and I cannot tell `support@example.com` from a personal address. The governance framework has to state that I do not check this, so a verifier knows what they are trusting.

**Somebody else reads the code for you.** A colluding or shadowing controller is indistinguishable from you, and the schema's own security considerations say so. Not a bug to fix; a limit to publish.

**Delivery fails at the last step.** You can sign but you cannot admit — a scripted signer with no IPEX-capable holder. This is the worst end state in the flow, because you did all the work first. It is narrowed rather than closed: both capabilities are named at step one, and the raw grant is offered at step eight so a script can take it. What remains is a real, if small, way to lose the whole ceremony at the end.

## Open questions

1. **Do we accept non-transferable AIDs?** Refusing is simpler and pushes people toward a durable identifier. Accepting serves the throwaway-identity case that proof-of-control's "parties are only identifiers" framing arguably invites.
2. ~~Is the ceremony resumable, and at what cost to the no-accounts posture?~~ **Decided:** resume by signing a fresh challenge, state keyed by AID prefix under a short TTL — `this.i` `@zzlbin`.
3. ~~Does heti expose a way to verify a bare signature over a challenge from a transferable AID?~~ **Answered: yes.** `heti.anchored.consume.resolve.verify(aid=, data=, signature=, evidence=, as_of=, threshold=)` (`resolve.py:526`, with the session method at `session.py:78`) verifies arbitrary bytes against resolved key state as of a moment. Steps four and six stand as written.
4. ~~Can heti issue without a registry?~~ **Answered: no, and it matters.** `Registry.issue` builds every ACDC with `rd` present by recorded decision, and issuance hangs off a registry that anchors an `upd`. So the registry-free half of `this.i` `@pxfdnc` is unreachable with the shipped substrate, and issuing anyway makes every issuance a publicly visible timestamped event on an unblinded registry. Held as a tension in `this.i` `@3y4oko`, tick `73lp` — the way out may belong in heti rather than here.
5. **What is the validity window?** Short enough that "wait for expiry" is an acceptable substitute for revocation, long enough to be worth earning.
6. **Disposable and aliased addresses.** Refuse, allow, or allow and say so in the framework.
7. ~~Does step one need to prove you have a working tool?~~ **Decided:** no separate probe; step four is the tool check, and it runs before any mail is sent — `this.i` `@j2f77s`.
