# Revoking a credential merti issued

merti can end a credential it caused to be issued. This is the operator's guide to doing it, and to the two limits that ship with it. The reasoning behind the shape is `this.i` @ybglap6e; this file is how to use it.

## There is no route, and that is deliberate

Revocation is reachable from `merti revoke` on the command line and from nothing on merti's HTTP surface. merti's surface is public, unauthenticated and self-serve, so a revocation door on it would be an unauthenticated verb that destroys credentials. The ceremony token is not a substitute — it proves somebody walked a ceremony, not that they may end a credential, and the party who wants to revoke is usually not the holder.

## What you need

Three things, and none of them has a default:

- **The SAID.** merti reports it at issuance: the HTTP surface returns it beside the grant, and `merti demo` prints it. It is the credential's only name. If you did not keep it, imbu has no lookup that is not a scan of everything it ever issued (its tick `77pt`), so keep it.
- **The imbu base URL** — the control plane that issued the credential.
- **A file holding this merti's controller seed**, base64url. A file rather than a flag or an environment variable, because `argv` is readable by every process on the box.

```sh
merti revoke --said ECredentialTheCeremonyJustMinted0000000000 \
             --imbu http://127.0.0.1:9999 \
             --key /etc/merti/controller.seed
```

On success it prints the SAID it ended, and says that nothing was sent to the holder. On refusal it prints imbu's reason and exits 1.

## The holder is told nothing

A revocation **publishes and does not convey**. It is complete when its TEL event settles, and every verifier learns by replaying the TEL rather than by being told — so imbu sends the holder nothing and merti sends the holder nothing. There is no message you are forgetting to send.

If you want to tell a holder anyway, that is your own channel and your own decision. Note that merti's channel to a holder is the email address the credential is *about*, which may be exactly the thing they lost.

## Limit one: the grant is scoped by verb, not by object

imbu's authority grid grants `destroy commitment`, not `destroy this credential`. A controller holding it can end **any** credential that imbu instance ever issued, not only the ones merti caused (imbu tick `4hgf`).

**So the ordinary merti deployment is configured with no destroy point at all** — it can issue and cannot revoke:

```sh
imbu serve <profile> --issuer <aid> --registry <name> --schema <said> \
           --controller '<merti-aid>=create {record, commitment};create relationship;observe info'
```

A `merti revoke` against that instance gets a 403 and says so. If this merti is meant to revoke, add `destroy commitment` to the grant — and understand that you are handing it every credential that instance issued. That is survivable while one imbu instance issues one credential type for one consumer, which is merti's deployment shape. It stops being survivable the day an instance serves two consumers.

## Limit two: only the registry's most recent credential can be revoked today

heti compares the SAID against the registry's single head, so a registry that has issued twice refuses to revoke the first as though it were never issued (merti tick `2qdq`, imbu tick `5zht`). This is a heti defect, not an imbu or merti one.

**merti does not work around it.** There is no reordering, no retry, and no revoking the newest instead — a revocation that silently ended the wrong credential would be worse than one that refuses. heti's refusal travels out as heti wrote it.

The practical consequence for now: plan on one registry per credential you may need to revoke, or wait for heti to land per-credential revocation. `tests/test_issuer.py::test_only_the_registrys_most_recent_credential_can_be_revoked` asserts the current behaviour, so the day heti fixes it that test fails and this section comes out.
