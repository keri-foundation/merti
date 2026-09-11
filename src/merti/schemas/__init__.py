"""The credential schemas merti issues against, vendored and pinned by SAID.

**A copy rather than a dependency, and rather than a fetch.** The canonical schema lives in
``bakobo/schema``; this is a byte copy of it. Three reasons it is copied.

A schema is content-addressed, so a copy is not a fork: ``Lockbox.learn_schema`` recomputes the SAID
over these exact bytes and refuses any that do not reproduce the ``$id`` they claim. A tampered or
drifted copy cannot be learned, let alone issued against — the integrity that would otherwise argue
for a dependency is already carried by the artifact.

Fetching it at startup would make issuance depend on a web server being up, and would mean the bytes
merti commits to are chosen at runtime by whatever answered. An issuer should know exactly which
schema it promises a verifier, at build time.

And depending on ``bakobo/schema`` as a package would put a whole corpus, its tooling and its CI
credential story into merti's dependency tree to obtain one file.

The cost is the one that matters: **this copy goes stale silently.** :data:`PROOF_OF_CONTROL_SAID`
is asserted in the suite so a drift is a test failure rather than a surprise at issuance, and
updating the schema upstream means copying it here in the same change.
"""

from __future__ import annotations

from importlib import resources

PROOF_OF_CONTROL_SAID = "EP7Ef1-gpddGtdIE3EM8HSCuXiWLi9KYL1pvnRayfkRP"
"""SAID of ``proof-of-control`` 2.1.0 — the ACDC v2 envelope with an optional ``validUntil``
(``bakobo/schema`` @2n2vtee3, @3j5lwc7w)."""


def proof_of_control() -> bytes:
    """The raw schema bytes, for ``Lockbox.learn_schema``."""
    return (resources.files(__name__) / "proof-of-control.schema.json").read_bytes()
