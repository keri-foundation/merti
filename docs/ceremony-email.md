# Ceremony walkthrough — email proof of control

**Status:** design input, not a description of anything that exists. This is beat one of the rhythm recorded in `this.i` `@zwvdsj`: the human flow is written and argued with before the intent that constrains it. It is true only until the prototype contradicts it, at which point it gets corrected rather than quietly abandoned.

**What the ceremony proves:** that whoever controls the AID you gave me could also read a message I sent to the address you claimed. It proves nothing about who you are, and nothing about whether the address belongs to you in any legal sense. Those limits are the credential's whole meaning, so the copy has to carry them without a wall of text.

The ceremony is the data-sink form described in `bakobo/schema`'s `proof-of-control/index.md`: I hold the entropy, I send it to the resource, and you prove you can read it in a way that is bound to your identifier by a signature.

## What you need before you start

This section exists because the review lens that grades a built surface asks how well it serves someone who can get through it, and never asks what that person had to already have. For this ceremony the honest answer is uncomfortable, and hiding it until step four would be the cost-shifting the brand essence refuses.

You need three things: an AID that other people can resolve, the keys for it, and a tool that can sign with those keys and receive a credential. In tranche one that tool is heti, and there is no browser-only path — you will leave this page twice, once to sign a challenge and once to receive what I issue.

That is a real cliff, and it is the first thing the site says rather than the last. If you do not have an AID, this ceremony is not the place to get one, and the page should say so plainly and point somewhere useful rather than pretending a wizard can fix it.

## The happy path

**1 — Landing.** I say what you get, what it proves, what it costs (nothing), and what you need. The prerequisites are on this screen, not behind a link.

> I can issue you a credential that says you control an email address. You will give me your AID, sign a challenge so I know the AID is yours, and read a code I email you. The credential says only that: whoever holds that AID could read mail sent to that address. It does not say who you are.

**2 — Bot filter.** The first request I accept is gated by a bot check. This is where a CAPTCHA belongs — throttling an unauthenticated endpoint — and not in a credential.

**3 — Your identifier.** You paste an OOBI. I resolve it, and then I show you what I found: the AID prefix, its witnesses, and the key state I will be checking your signature against. You confirm it is yours before I go further, because everything after this is wasted if you pasted the wrong thing.

**4 — The challenge.** I show you a nonce and the exact bytes to sign, plus the command that signs them. You sign locally, come back, and paste the signature. I verify it against the key state I resolved, as of now.

> Sign these bytes with the AID you just gave me, and paste the signature back. I never see your keys, and I cannot do this step for you — if I could, the credential would be worthless.

**5 — The address, and what I will do with it.** You give me the address. Before I send anything, I tell you what I keep: the address, for as long as the credential is valid, so I can put it in the credential; and a digest of the ceremony, indefinitely, so the issuance stays auditable. Not the message, not your IP beyond the rate-limiting window. This is the processing consent, and it is a different act from accepting the credential's terms — it happens here, before the data is collected, and the terms happen at the end.

**6 — The code.** I email a code to that address. You paste it back, signed, so the answer is bound to the same AID that answered step four. An unsigned paste would let anyone who saw the code finish someone else's ceremony.

**7 — The terms.** I show, in plain words, what the governance framework binds both of us to, with a link to the framework itself and its SAID. You do not click a box here. Accepting the credential is what accepts the terms, and that happens in the next step, in your own tool.

**8 — Delivery.** I issue the credential and hand you a grant. You download it, admit it in heti, and that admit is your acceptance of the terms in step seven.

**9 — Done.** I tell you what you now hold, when it expires, how to renew it, and how to show it to someone. If this page does not survive being read by someone who has never presented a credential, the ceremony has produced an artifact nobody can use, which for a demo-purposed service is the same as failing.

## Where it breaks

**You have no AID.** The largest cliff, and the one that decides whether this ceremony has any audience beyond people who already work on KERI. I do not mint one for you: merti holding your keys would destroy the thing the credential asserts. So the landing page either sends you somewhere that helps, or it admits the ceremony is not for you yet. Both are honest; pretending otherwise is not.

**The OOBI does not resolve.** The witness is down, the URL is wrong, or the address is unreachable from where I run. The failure has to distinguish those, because "could not resolve" sends you to check the wrong thing.

**Your AID is non-transferable.** Then it cannot rotate, and a credential bound to it dies with the key. Open question below.

**Your key rotates mid-ceremony.** I verify against key state as of a moment, so a rotation between step three and step four invalidates a signature that was honestly produced. Rare, confusing, and the error must say so rather than accusing you of a bad signature.

**The mail never arrives.** Spam foldering, greylisting, a typo, a provider that silently drops us. This is the most common failure in the whole ceremony and the one most likely to be blamed on me. It needs a resend with a cooling-off period, a visible "check spam", and a way to correct the address without starting over.

**You close the tab.** With no account table there is nothing to log back into. Either the ceremony is resumable through a capability in the URL — which is a bearer secret with its own risks — or it is not resumable and you start again. This is a genuine tension between the privacy posture in `this.i` `@g3lxeo` and a humane flow, and it should be decided in the open rather than by whichever gets implemented first.

**The address is a shared mailbox or a list.** `proof-of-control/index.md` is explicit that a data sink must be readable only by its controller, and I cannot tell `support@example.com` from a personal address. The governance framework has to state that I do not check this, so a verifier knows what they are trusting.

**Somebody else reads the code for you.** A colluding or shadowing controller is indistinguishable from you, and the schema's own security considerations say so. Not a bug to fix; a limit to publish.

**Delivery fails.** You have no tool that can admit a grant, or the admit errors. The credential exists and you cannot hold it, which is the worst end state in the flow — worse than an early refusal, because you did all the work first. It argues for checking that you have a working tool at step one rather than discovering it at step eight.

## Open questions for the review

1. **Do we accept non-transferable AIDs?** Refusing is simpler and pushes people toward a durable identifier. Accepting serves the throwaway-identity case that proof-of-control's "parties are only identifiers" framing arguably invites.
2. **Is the ceremony resumable, and at what cost to the no-accounts posture?**
3. ~~Does heti expose a way to verify a bare signature over a challenge from a transferable AID?~~ **Answered: yes.** `heti.anchored.consume.resolve.verify(aid=, data=, signature=, evidence=, as_of=, threshold=)` (`resolve.py:526`, with the session method at `session.py:78`) verifies arbitrary bytes against resolved key state as of a moment. Steps four and six stand as written.
4. ~~Can heti issue without a registry?~~ **Answered: no, and it matters.** `Registry.issue` builds every ACDC with `rd` present by recorded decision, and issuance hangs off a registry that anchors an `upd`. So the registry-free half of `this.i` `@pxfdnc` is unreachable with the shipped substrate, and issuing anyway makes every issuance a publicly visible timestamped event on an unblinded registry. Held as a tension in `this.i` `@3y4oko`, tick `73lp` — the way out may belong in heti rather than here.
5. **What is the validity window?** Short enough that "wait for expiry" is an acceptable substitute for revocation, long enough to be worth earning.
6. **Disposable and aliased addresses.** Refuse, allow, or allow and say so in the framework.
7. **Does step one need to prove you have a working tool** before spending your time, given that failing at step eight wastes the whole ceremony?
