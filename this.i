# merti — Intent Tree (this.i)
#
# Source of truth for this repo's intentions and the decisions that follow. Code and docs/ are
# derived from it. Format: dhh1128/intent node tree; see bakobo/dev/methodology.md.
# Node key line:  Name = [marks...] type:   (types: goal | decision | constraint | tension | deviation)
# id: opaque base32 [a-z2-7]{6,12}, never a semantic label.  why: meets the rebuttal-surface standard.

Issue credentials for ceremonies an automated oracle can judge = goal:
  id: aczvhn
  why: >
    merti is a service where any party can bind a credential to an AID it controls by passing a
    ceremony that software, not a person, can judge: prove you can read this email, write this DNS
    record, answer this challenge. The thing being built is the ceremony-independent frame — bind an
    AID, accept terms, present evidence, receive an ACDC — so that the second credential type is a
    plugin rather than a project. Rejected building one credential type well as a standalone tool:
    the corpus in bakobo/schema already holds several ceremonies that differ only in their oracle
    (proof-of-control across email/SMS/DNS/web, org-vet at LoA 1), and a tool per ceremony would
    reimplement the AID binding, the terms, the audit trail and the issuance every time. Accepted
    tradeoff: the first credential costs more than it would alone, and the abstraction is being
    designed from one example plus a corpus read, so it will be wrong somewhere.
  children:

    Infrastructure and dogfood, not a product = decision:
      id: ib23aw
      why: >
        merti is not a product and deliberately does not
        open as a product concept or run the discovery gauntlet (founder disposition,
        2026-08-30). Its purposes are to learn and to make better ecosystem demos. Rejected framing
        it as a product: demand for a Bakobo-issued
        proof-of-control credential is unevidenced, and pretending otherwise would import a
        justification burden that buys nothing here. Accepted tradeoff: with no external user,
        nothing external forces the scope to stay honest, so the discipline has to come from the
        milestones. Consequence that runs through every decision below: the verify side and the
        holder's import path are first-class, because a credential nobody can receive cannot be
        demonstrated to anyone.

    One repo for the service and its web surface = decision:
      id: ic7df6
      why: >
        The falcon service and the React app that drives it live in one repo, and the credential
        schemas plus their governance frameworks live in bakobo/schema, which already exists for
        exactly that and already enforces SAID integrity, registry consistency and example
        validation in CI. Rejected a monorepo for the whole initiative: every Bakobo repo carries
        its own this.i, CI and coverage gate, and there is no precedent for a shared one. Rejected
        splitting service from UI: that buys a versioned API contract between two things that always
        deploy together, at the cost of maintaining it forever — a sibling Bakobo repo is the precedent for the
        other direction, one repo holding a Python core beside a Java SPI because they are one
        deliverable. The oracle connectors stay inside the service until a second consumer exists
        (extract at the second pattern). Accepted tradeoff: when the ceremony framework does turn out
        to be library-shaped, extracting it will be a real refactor rather than a move.

    heti is the substrate, and merti is not part of it = decision:
      id: pn42me
      why: >
        merti consumes heti and does not extend it. heti holds no policy seam at all (heti this.i
        @3pszqp: verification plus business logic is a different verb with a different owner), and
        merti is entirely policy — which ceremony proves what, at which assurance, on what terms.
        Rejected adding the ceremony machinery to heti as a module: it would put the first policy
        into a library whose recorded doctrine excludes policy, which is the argument bakobo/arf-interop
        already made for its own separation. Rejected building on imbu, the closest relative and the
        eventual home for the admission half: imbu's challenge verdict cannot yet be satisfied
        (imbu tick 2m23), and it was private when this was decided, while merti wants to be visible to the ecosystem it
        demonstrates to. Accepted tradeoff: merti implements its own front door now and converges on
        imbu's admission layer later, which means one deliberate duplication.

    Python falcon service, React SPA served as static assets = decision:
      id: 3f6dcl
      why: >
        The service is Python 3.14 on falcon and waitress, matching bakobo/witness; the web surface is
        Vite + React + TypeScript, built to static assets the falcon process serves. Rejected an SSR
        framework (Next.js and the like): it puts a Node runtime in production beside the Python one,
        and a ceremony sitting behind a bot filter has no SEO or first-paint argument to pay for that.
        an existing KERI agent service's web front end is the closest reference worth lifting from — RTK Query
        with OpenAPI codegen off the service's own spec, react-intl, vitest and playwright — but not
        its MUI and Redux, which are heavy for a four-screen ceremony and carry a templated default
        look. Accepted tradeoff: no server-side rendering, and the frontend toolchain is a second
        language and test runner in one repo.

    The privacy architecture is built now, not retrofitted = constraint:
      id: g3lxeo
      why: >
        A self-serve issuing site sees AID, email, phone, domain, document, address and timing, joined
        by the ceremony that produced them — a correlation honeypot by construction, and the live C1
        (empowerment, not extraction) objection already recorded against a proposed
        interop-reissuer. So: a distinct issuer facet per credential family; no account table; evidence
        digests retained rather than evidence; no cross-ceremony join key; and a retention schedule
        published in each governance framework. Rejected deferring this until a phase that needs it:
        phase 1 barely needs any of it, which is exactly why it would be skipped, and a later
        vendor-backed phase that arrives holding years of joined ceremony records negotiates its
        regulatory position from a much worse place. Accepted tradeoff: more machinery than the first
        credential justifies, and some of it will look like ceremony until the second one lands.

    Short-lived and registry-free by default = decision:
      id: pxfdnc
      why: >
        Credentials expire and are re-earned rather than being long-lived and revoked, so the default
        issuance is rd-less with no registry behind it. Control of an email address or a phone number
        decays, and a credential that expires in weeks tells the truth about that. It also keeps a
        leak off the table: heti ships produce-side registries unblinded (heti this.i @895yr58n), so a
        registry-bound issuance is a publicly visible, timestamped event even when the ACDC itself
        never leaves the holder. Rejected registry-binding everything for uniformity. Accepted
        tradeoff: a credential cannot be withdrawn early — if merti learns an issuance was wrong, the
        remedy is to wait out the expiry and refuse the renewal, so validity windows have to be short
        enough that this is an acceptable answer. Families where a verifier must genuinely check
        current status (org-vet at LoA 2 and above, anything slaved to a foreign status list) are the
        deliberate exceptions and carry a registry.
      children:

        The substrate cannot issue registry-free = [~73lp] tension:
          id: 3y4oko
          why: >
            The decision above is half unreachable today. heti's issuance surface hangs `issue` off a
            `Registry` and builds every ACDC with `rd` present by recorded decision (heti this.i
            @2ce9tr0y, @89kk7cft; heti src/heti/anchored/produce/registries.py:113), so merti cannot
            currently mint the rd-less credential @pxfdnc calls for. The short-lived half stands and
            carries most of the value; the registry-free half does not, and issuing anyway means every
            issuance is a publicly visible, timestamped event on an unblinded registry (@895yr58n) —
            which is the leak @g3lxeo exists to avoid, arriving through the substrate rather than
            through a design choice. Three ways out, none taken yet: accept registry-bound issuance and
            mitigate the correlation some other way; keep the default and ask heti for rd-less issuance,
            which the ACDC spec permits and which correlation minimization is the textbook argument for;
            or hold the default and let it block. Recorded as a tension rather than resolved because the
            answer belongs with heti's maintainers as much as with merti's, and because a decision node
            here would assert an agreement that does not exist. Found before any code was written, which
            is the rhythm in @zwvdsj working as intended.

    The emailed code is eight Crockford base32 characters, read back forgivingly = decision:
      id: 2h9lmwd8
      why: >
        Forty bits, from an alphabet that omits I, L, O and U, with a decoder that folds I/L onto 1
        and O onto 0, drops hyphens and ignores case. Chosen by Daniel 2026-09-11, replacing
        `secrets.token_urlsafe(8)`.
        The driver is the hand in the middle of this ceremony. The code leaves merti, becomes glyphs
        in a mail client, and returns through a person who may retype rather than paste it, possibly
        from a phone. `token_urlsafe` gave sixty-four bits of mixed-case base64 with `-` and `_` in
        it — stronger, and unreadable. That is strength against an attack nobody is mounting, bought
        with the failure mode that actually occurs, which is a transcription error that reads to the
        person as "it says my code is wrong when it isn't".
        THE TOLERANCE IS THE WHOLE REASON TO PICK THIS ALPHABET. An encoder that emits unambiguous
        characters while the decoder still rejects the ambiguous ones has paid Crockford's cost and
        declined its benefit, so `normalize` is asserted in the suite rather than assumed. It
        forgives transcription of a CORRECT reading and nothing else: a wrong character is a wrong
        code, and the tolerance never covers a guess.
        Rejected six numeric digits, which the schema's own `be` description reaches for as its
        example (~20 bits): that is the weakest thing a person will accept, and there is no reason to
        sit at the floor when eight characters is barely worse to type. Rejected keeping sixty-four
        bits: see above. Forty bits against a single-use code under a thirty-minute TTL, behind the
        rate limiting ~6imv owes, is a wide margin.
        THE SIGNATURE IS OVER WHAT WAS TYPED, NOT OVER WHAT WAS MEANT. @j3q3fg has the claimant sign
        the code, so normalizing before verifying would check a signature against bytes the claimant
        never saw. merti verifies over the typed bytes and compares the normalized forms: the
        signature establishes who typed it, normalization decides whether what they typed is the
        code. Getting that order backwards would reject every honest transcription.
        CONSEQUENCE FOR THE CREDENTIAL, and it is why this is a decision rather than a detail: the
        strength is PUBLISHED. `proof-of-control`'s `be` field records what the challenge was worth
        and a verifier reads that number to decide what the credential is evidence of. So `be` is
        computed from the code module rather than written down anywhere, and the published claim
        cannot drift from what is minted. The challenge nonce is deliberately NOT this — it is
        handled by tooling end to end, so it stays at 256 bits and shares nothing with the code.

    The validity window is thirty days = decision:
      id: 9ugsrvtz
      why: >
        Credentials merti issues expire thirty days out, down from the ninety the prototype carried.
        @pxfdnc made expiry the SUBSTITUTE for revocation — "if merti learns an issuance was wrong,
        the remedy is to wait out the expiry and refuse the renewal" — and that sentence is only
        honest if the window is short enough for waiting to be an acceptable answer. Ninety days is
        not: a quarter of a year holding a credential merti knows is wrong, with no way to withdraw
        it, is a revocation story in name only.
        Rejected going shorter still. Seven days would make the remedy nearly immediate, and it would
        also make the ceremony a monthly chore for anyone who depends on the credential — and the
        thing being attested, control of an email address, does not usually change weekly. A window
        has to be short against the harm and long against the friction, and thirty days is the least
        uncomfortable place between them for THIS resource. It is not a house default: a ceremony
        attesting something that decays faster should choose its own, which is why the value is a
        constructor argument and not a constant.
        Accepted tradeoff, stated because it is the real cost: a wrong issuance stands for up to a
        month, and every holder re-walks the ceremony twelve times a year. If the re-walk turns out
        to be what people complain about, the answer is renewal that reuses a live proof, not a
        longer window — lengthening it would quietly dismantle @pxfdnc.

    Tranche one serves people who already run KERI tooling = constraint:
      id: qy4is7
      why: >
        The ceremony can only be completed by someone who can sign with their AID's keys and receive
        an IPEX grant, and merti will not hold keys for them — doing so would destroy the thing the
        credential asserts. There is no five-minute path from nothing to an AID, and the tool Bakobo
        itself uses, heti, is a private repo, so it is not even obtainable by a stranger. That makes
        the honest tranche-one audience Bakobo's own people and the KERI-literate ecosystem this build
        exists to demo to — not the public. Rejected softening this with an onboarding wizard: it would
        be a wallet, which merti is not, and it would put the newcomer's keys somewhere they should
        never be. Rejected naming a destination that does not deliver: pointing a stranger at
        WebOfTrust/keripy's kli is honest about what exists and dishonest about how long it takes,
        unless the surface says which it is. Accepted tradeoff: the reachable audience in tranche one
        is small, which is tolerable for a build whose purpose is learning and demos (@ib23aw) and
        would not be for a product. The requirement is stated as a capability — sign with an AID, admit
        a grant — rather than as heti specifically, so a keripy script, a signify-based tool, or a
        wallet all qualify.

    Resume a ceremony by signing, not by a cookie or a link = decision:
      id: zzlbin
      why: >
        A ceremony that is interrupted resumes when the claimant signs a fresh challenge with the same
        AID; merti keys the in-flight state by AID prefix under a short TTL and has no other way back
        in. Rejected a capability URL: a bearer secret in a link is a credential in browser history,
        in referrers, and in whatever the person pastes it into, which trades the account table for
        something worse. Rejected no resumption at all: it is the lazy default, it silently discards
        work the person already did, and it forces a second email round trip for a closed tab. The AID
        is already the only thing merti authenticates, so making it the resumption key adds no new
        identifier and no password — the person is not logging in, they are proving the same thing
        they proved a minute ago. Accepted tradeoff: in-flight state keyed to an AID exists for the TTL
        window, a small correlation surface the ceremony already creates while it runs; and a claimant
        who loses the tab *and* the keys cannot recover, which is the correct outcome rather than a
        gap.

    The tool check is step four, and there is no separate probe = decision:
      id: j2f77s
      why: >
        Signing the challenge already requires the tool the rest of the ceremony needs, and it happens
        before merti sends any mail — so a claimant who cannot sign fails having spent one paste, not a
        whole round trip. Rejected adding a "prove you have a working tool" step at the start: it puts
        a step in front of everyone to protect against a case step four already catches, and a probe
        that does not exercise a real signature would not prove much anyway. The residual gap is a
        claimant who can sign but cannot admit — someone signing from a bare script with no
        IPEX-capable holder — so the landing page names *both* capabilities as prerequisites, and the
        delivery step offers the raw grant bytes so a scripted holder can proceed without a wallet.
        Accepted tradeoff: that residual case still fails at the end, after the work; it is narrowed
        rather than closed.

    Two signatures per ceremony, and a tab-lived token between them = decision:
      id: j3q3fg
      why: >
        The claimant signs twice — once over the challenge, once over the emailed code — and the steps
        in between and after carry a ceremony token minted at the first signature. Rejected signing
        every request, which is the shape heti's `verify_request` is built for and the right answer
        when a machine is calling: here a person is pasting signatures by hand, and four round trips
        to a local tool instead of two would buy authentication nobody was attacking. Rejected a
        session cookie or an account: same objection as @zzlbin, and the token is deliberately weaker
        than either — it lives in the tab, never appears in a URL or a cookie, expires with the
        ceremony's TTL, and cannot resume anything. Losing the tab loses the token, and recovery is
        re-signing a fresh challenge, which is the same door as before. Accepted tradeoff: between the
        two signatures there is a bearer secret in the browser, so someone who can read the tab's
        memory can finish that ceremony — a materially smaller exposure than a resumable link, and
        bounded by the TTL.

    Ports shaped to heti, fakes behind them, and no heti dependency yet = decision:
      id: t53nhw
      why: >
        The ceremony talks to the outside through three narrow ports — an identifier seam, a mailer,
        and an issuer — whose signatures are shaped to heti's real ones (`resolve_key_state`,
        `verify(aid=, data=, signature=, evidence=, as_of=, threshold=)`, `Lockbox.add_other(oobi=)`,
        `Registry.issue`, `OwnFacet.grant`), but this tranche ships only fake implementations and does
        not depend on heti. Rejected depending on heti now: it is private, so CI would need the
        Bakobo Dependency Reader App wired up before a single test could run — two admin acts and a
        repo secret standing between this repo and a green build, bought for a tranche whose whole
        purpose is the human sequence rather than the cryptography. Rejected inventing convenient port
        signatures and reconciling later: the seam is exactly where a flow discovers it cannot be
        built, so it is shaped to the real verbs from the start even though nothing calls them yet.
        Accepted tradeoff: the adapters are unwritten and unproven, so a mismatch between these
        signatures and heti's behavior is still possible — it is narrowed by having read heti's source,
        not eliminated, and the next tranche's first job is the real adapter.
      children:

        merti is a second issuer in an estate that has one = [~2jlo] tension:
          id: qnhbnf
          why: >
            The ports above make merti hold a heti lockbox: a passcode, a keystore on disk held
            exclusively per machine, merti's own issuer AID, and the registries and credentials it
            mints. But imbu already claims that job. imbu's @95r9073l was corrected on 2026-08-28 to
            say its control plane carries the ceremonies of empowerment and names the worst case as
            "a plane that can seat, grant and issue", and imbu tick 7q43 states plainly that imbu
            "carries the ceremonies of granting, amending and revoking" and "is the issuer in
            Bakobo's estate". So a heti-direct adapter here does not merely implement a port — it
            decides where the estate issues from, in the wrong repo and without arguing it.
            The alternative is that merti's backend is a SECONDARY CONTROLLER of a deployed imbu,
            alongside a Bakobo org AID as primary, and holds no issuer key material at all. imbu
            anticipated exactly this: @9lsumfcm's derive-then-configure rule admits "an operator
            BEYOND the constitutive controller" as a recorded widening, and control/controller.py:54
            already carries the controller set with that provenance distinction. The security
            argument is the strongest one for it and is not tidiness: merti is a public,
            unauthenticated, self-serve site sitting behind a bot filter that does not exist yet
            (~6imv), so the issuer's keys living in a separate loopback-bound process is defence in
            depth of exactly the kind @g3lxeo says to build now rather than retrofit. merti need not
            hold a lockbox to be that controller either — heti.ephemeral.EphemeralKey is a bare
            Ed25519 key whose public half is its own AID, signing RFC 9421 requests with no keystore
            and no passcode.
            Not resolved, and the direct adapter proceeds anyway, for three reasons. The surface
            does not exist: imbu's control plane has one route, /v1/imbu/preferences, and cannot
            resolve, verify, issue or grant (imbu tick 73fl). A configured controller there is today a
            FULL controller, so merti compromised could revoke everything the party ever issued
            (imbu tick 7j3n). And imbu's control-plane auth accepts only transferable AIDs, so the
            lockbox-free controller above is refused as things stand (imbu tick 2cja). Against that,
            writing the direct adapter proves the thing @t53nhw admitted was unproven — that these
            port signatures survive contact with real signatures — and it is bounded work behind
            three protocols, so the swap when it comes touches the adapters and nothing else.
            Recorded as a tension rather than a decision so the direct adapter does not become the
            architecture by inertia, which is precisely how it would happen. The same shape as
            @3y4oko: the answer belongs with another repo's maintainers as much as with merti's.
            BOTH ARMS NOW EXIST, 2026-09-11. Every one of the three blockers above has moved, in
            imbu rather than here. The surface exists: imbu's control plane now serves /resolutions,
            /verifications, /issuances and /confirmations, and its IssuancesResource cites merti's
            own ports.py for keeping mint and convey fused. A configured controller is no longer
            automatically a full one: imbu grew src/imbu/acts.py, an effect-by-state-kind authority
            grid, and each resource declares the act holding it requires. And the control plane now
            verifies BOTH signer kinds — heti's ephemeral verify_request sits beside the anchored
            one — so a bare-key machine controller is accepted, which is what imbu's tick 2cja
            asked. Those three imbu ticks are still OPEN in imbu's ledger; what moved is the code,
            and closing them is imbu's call rather than merti's to assume.
            So merti now has two issuer adapters behind one port: adapters.HetiIssuer holds the keys
            here, and imbu.ImbuIssuer holds none and asks imbu. Which one a deployment wires is
            configuration. THE TENSION IS NOT RESOLVED BY THAT — it is narrowed to the thing it was
            always about, which is where Bakobo's issuer keys live in a deployment, and that is a
            deployment decision rather than a code one (~3rv4).
            ONE BOUNDARY THE BUILD SETTLED, and it went the other way from the rest. merti does NOT
            use imbu's /resolutions, even though it exists. imbu's resolve_other goes through heti's
            Lockbox.add_other, and imbu carries its own tick 73xp saying so: "a public consumer
            grows the book by a contact per ceremony start." That is the same retention problem
            @qnhbnf's own reasoning made merti avoid by replaying an OOBI's bytes through heti's
            pure path. Resolution needs no keys, which is the only thing imbu is wanted for here, so
            routing it through imbu would import a bug for no gain. The identifier port stays local
            whichever arm wins.
            A CONSEQUENCE WORTH NAMING for @g3lxeo. imbu's service.issue takes no schema and refuses
            when an instance "was never stood up to issue", so one imbu instance is one credential
            family. @g3lxeo's "distinct issuer facet per credential family" therefore arrives as
            deployment configuration rather than as merti juggling schemas — which is a better place
            for it than anywhere merti could have put it.
          children:

            merti signs imbu in plain RFC 9421, not in heti's KERI dialect = decision:
              id: 6vwwglyb
              why: >
                The ImbuIssuer authenticates with `fiki.sign_request` directly, and merti's
                control-plane requests no longer pass through `heti.ephemeral` at all. imbu's
                @53rtolqu made its control plane answer TWO RFC 9421 dialects, discriminated on the
                wire rather than by a fallback cascade: a request carrying `Signify-Resource` is
                verified as heti's KERI flavour, and a request without one is offered to fiki, which
                finds the signer's key inline in `keyid`. Both arms enforce everything @9gzkpj9v
                requires; each enforces its own floor, because the intersection of the two covered
                sets is `@method` alone.
                THE PLAIN ARM IS STRONGER, and that is the reason rather than the weight. fiki's
                DEFAULT_COVERED is `@method`, `@authority`, `@path`, `@query`, plus a Content-Digest
                that fiki computes and covers whenever it is handed a body. heti's KERI dialect
                covers `Signify-Resource`, `@method`, `@path` and `Signify-Timestamp` — no
                `@authority` and, the one that matters, no `@query`. keripy's `ending.siginput`
                structurally cannot cover a query string, so on the KERI arm a signed `GET …?limit=1`
                and the same request rewritten to `?limit=1000000` carry the same valid signature.
                merti's issuance is a POST with no query today, so this is not a live hole in merti;
                it is a whole class of hole merti stops being exposed to as the control plane grows
                verbs, and buying that costs nothing here.
                Rejected: staying on the KERI arm because it works. It does work, and imbu's tick
                6kv5 intends to pin one dialect per controller and refuse the other from that AID —
                so which arm merti speaks stops being reversible at low cost once that lands, and
                choosing the weaker one now would be choosing it for good.
                Rejected: signing both ways, or choosing at runtime. imbu states plainly that the
                dialect is a DEPLOYMENT property and not a fallback chain, for the reason that a
                cascade makes every refusal provisional and lets one unaccepted caller buy every
                arm's verification work. merti has no business reintroducing on the client side the
                thing the server deliberately refused.
                WHAT THIS DOES NOT BUY, stated because the obvious motive is the wrong one. It does
                not remove heti, or keripy behind it, from merti. `adapters.py` resolves an OOBI and
                verifies the claimant's two ceremony signatures through `heti.anchored.consume`,
                which is KERI work that nothing plain can do, and @qnhbnf settled that the identifier
                port stays local whichever issuer arm wins. merti's dependency closure is unchanged.
                What changes is that the SIGNING path holds no KERI, so the arm that made merti hold
                nothing able to sign a credential now also holds nothing able to parse CESR — and a
                deployment that someday wires an identifier port with no heti in it would find the
                issuer already clear.
                Accepted tradeoff: one more direct dependency, since fiki is now named in
                pyproject.toml rather than arriving behind heti. It is public, has two dependencies
                of its own, and forbids keripy by a test, so the cost is a line in a manifest.
                Accepted tradeoff, and the operational one to watch: the plain arm covers
                `@authority`, which the KERI arm did not, so merti's signature now binds the host and
                port it addressed imbu by. A deployment that puts anything between merti and imbu
                that rewrites Host will fail authentication rather than degrade, which is the right
                direction to fail and is still a way to be surprised. imbu refuses X-Forwarded-For
                (@5xvju0cf), so there is no header that would paper over it.

        An issuance yields a name as well as a grant = decision:
          id: qisa6jvt
          why: >
            The Issuer port returns `Issued(grant, said)` rather than the grant bytes alone, and
            both adapters name what they minted. The SAID is the credential's only name and the
            sole handle for revoking it later (@ybglap6e), and issuance is the cheapest moment to
            learn it as well as the only moment merti is guaranteed to be standing there. imbu's
            control plane started answering `{"grant", "said"}` at its @qibdz63o; before that the
            answer carried no name at all.
            Rejected: leaving the port at bytes and asking imbu for the name when it is wanted.
            There is no cheap later. imbu's only public reader scans and parses everything the
            facet has ever issued (imbu tick 77pt), and merti would have to identify which row is
            its credential by content — content merti deliberately never parses, because the grant
            is bytes merti hands over and does not read (@qnhbnf). An interface that can only be
            used by breaking another decision is not an interface.
            Rejected: returning a tuple. Revocation already wants a second field out of this call
            and a named record survives the third, which the seam @t53nhw built is supposed to.
            BOTH ARMS NAME IT, and the cost of that is worth stating. heti's `Issuance` carries
            acdc, chain, kel and the nonce paths, and no SAID — so `adapters.HetiIssuer` recovers
            the name the same way imbu does, by matching the bytes it was just handed against
            `facet.credentials(role="issued")`. That is an O(n) scan of everything the facet ever
            issued, on every issuance, and it is now imbu's known-bad workaround living in a second
            repo. Carried deliberately rather than avoided by letting one arm return no name: a
            port that promises a credential's name on one adapter and not the other is not a seam,
            it is a coin flip at deployment time, and the arm that would have been excused is the
            one merti is supposed to be able to swap to. The fix is one line in heti — `Issuance`
            should carry the SAID heti already computes when it retains the credential — and it
            retires both copies at once (~3ugk).
            Accepted tradeoff, and it is the one that matters: merti holds the name in the ceremony
            record, which is in memory under a TTL (@5ao43h), so a restart drops it and the
            operator's handle on that credential with it. This decision does not fix that and
            should not be read as having fixed it — what it does is make the name available at the
            moment it is cheap, so that persisting it is a change to ~3zsw rather than a search for
            something unrecoverable.
            The name also goes back to the claimant in merti's own response. It is the name of
            their credential, they learn it the moment they admit the grant anyway, so withholding
            it would buy no privacy — and a holder who later wants to ask whether their credential
            still stands needs exactly this string.

        Revocation is an operator's verb, and merti's public surface has no door to it = decision:
          id: ybglap6e
          why: >
            The Issuer port gains `revoke(said=)`, both adapters implement it, and it is reachable
            from `merti revoke` on the command line and from nowhere else. No HTTP route, on the
            public surface or beside it.
            The surface argument first, because it is the one that is not close. merti is a public,
            unauthenticated, self-serve site sitting behind a bot filter that does not exist yet
            (~6imv). A revocation route there would be an unauthenticated destroy verb on the
            estate's credentials, which is the exact thing "untrusted input never carries authority"
            forbids, and no amount of "we would authenticate it" changes the fact that merti has no
            authentication to reach for. Rejected a route guarded by the ceremony token: a token
            lives as long as a tab (@j3q3fg) and proves the holder walked a ceremony, not that they
            may end a credential — and the party who wants to revoke is usually NOT the holder.
            Rejected an admin route on a second port: that is a new authenticated surface, which is
            a real design with a real threat model, and inventing one as a side effect of wanting a
            revocation verb is how surfaces get built by accident. If merti ever needs one it
            should be argued for on its own.
            The CLI is not a consolation prize. The party entitled to revoke is whoever operates
            this merti, they already have the process and the imbu key, and a verb they run is
            authenticated by the fact that they are on the box — which is a claim that is true,
            unlike the ones a route would have to make.
            PUBLISHES AND DOES NOT CONVEY, so the verb returns nothing. imbu sends the holder
            nothing: a revocation is complete when its `upd` settles, and every verifier learns by
            replaying the TEL rather than by being told. merti could send the grown chain to the
            holder over its own channel and deliberately does not — merti's channel is the email
            address the credential is ABOUT, which the credential may have been revoked because the
            claimant lost. Returning bytes nobody carries would only invite a caller to believe a
            message went out. Rejected returning the chain and KEL "in case": an unused return value
            is a suggestion, and this one suggests something false.
            TWO LIMITS SHIP WITH IT, both stated rather than discovered. imbu's authority grid
            scopes by verb and not by object (imbu ~4hgf), so a controller holding `destroy
            commitment` can end ANY credential that imbu instance ever issued, not only the ones
            merti caused. merti's answer is configuration and not code: the documented controller
            grant has no destroy point at all, so the ordinary deployment can issue and cannot
            revoke, and an operator who wants revocation widens the grant deliberately and takes
            that exposure knowingly. That is the right shape while one imbu instance serves one
            consumer, which is merti's deployment, and it stops being the right shape the day one
            serves two.
            And heti's `Registry.revoke` compares the SAID against the registry's single head, so a
            registry that has issued twice refuses to revoke the first as though it were never
            issued (merti tick 2qdq, imbu tick 5zht). merti is built for per-credential revocation and does NOT
            work around this: there is no "revoke the newest instead", no reordering, and no
            retry. heti's refusal travels out as heti wrote it. Rejected papering over it so the
            verb appears to work: a revocation that silently ends the wrong credential is worse
            than one that refuses, and a workaround here would have to be unpicked when heti lands
            the fix.
            Accepted tradeoff, and it is large enough to say plainly: against today's heti this
            verb is only exercisable on the most recent credential in a registry, so the happy path
            has a narrower proof than it looks like it has. It ships anyway because the shape is
            what is being decided — where revocation is reachable from, and what it returns — and
            that shape does not change when heti's limit lifts.
            THE SECOND LIMIT HAS LIFTED, 2026-10-09. heti 56ab0a5 revokes by the credential's own
            state on the settled TEL instead of the registry's head. merti now pins heti 94f096b on
            main, which carries it, and so does imbu's heti pin, 75de363. The paragraph above is
            the record of what was true when this decision was made, and the present tense in it
            is no longer current. The shape did not change, as predicted:
            no adapter code moved, only the descriptions of the limit. The tripwire test that
            asserted the old refusal is gone, and in its place a test issues twice from one
            registry, revokes the first, and proves it was the first that ended. Both ticks are
            closed. The first limit, imbu's verb-scoped grant, stands.

    The prototype is the real state machine with fake edges = decision:
      id: 5ao43h
      why: >
        Beat two of @zwvdsj is a clickable, deliberately unstyled walk through the ceremony, and the
        thing under it is the production state machine, written test-first to the repo's coverage gate
        — not a throwaway. Rejected a disposable prototype: what beat two is testing is the *sequence*,
        and the sequence is precisely the part worth keeping, so throwing it away would discard the
        artifact and keep only the opinions. Rejected waiting for real adapters before anything is
        clickable: that puts the flow discovery after the cryptography, which is the ordering
        @zwvdsj exists to prevent. In-flight ceremonies live in memory keyed by AID prefix under a TTL
        (@zzlbin), with no database: a store that survives a restart is a persistence decision with
        retention consequences (@g3lxeo), and making it now, before the flow is settled, would be
        deciding it by accident. Accepted tradeoff: a restart drops every in-flight ceremony, which is
        acceptable while nobody depends on this and is the first thing to revisit when somebody does.

    The human flow is designed before the intent that constrains it = decision:
      id: zwvdsj
      why: >
        For merti the flow is the architecture: the product is a stranger walking a sequence of steps
        while holding cryptographic material they may not understand, and whether they can finish
        determines the state machine, the error taxonomy and whether a demo lands at all. So each
        ceremony gets a written walkthrough in docs/ — the happy path in the words the person reads,
        plus the ways it breaks — reviewed adversarially as prose, before the decisions it constrains
        are recorded here. Rejected relying on bakobo/dev's human-surface lens alone: it is a good
        lens and it stays, but its steps inventory rendered views and quote offenders by path:line, so
        it cannot fire until a surface exists, by which time the sequence is fixed. It also grades how
        well the surface serves someone who can get through, and never asks what the person had to
        already have, know or install to start. Accepted tradeoff: a design artifact that is prose
        rather than code can drift from what ships, so the walkthrough is only true until the
        prototype contradicts it, and then it gets corrected rather than quietly abandoned.
