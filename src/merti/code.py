"""The emailed code: what it is made of, and how forgivingly it is read back.

**Crockford base32, eight characters, forty bits.** The choice is about the hand and eye in the
middle of this ceremony, not about cryptography. The code leaves merti, becomes glyphs on a screen
in a mail client, and comes back through a person — who may retype it rather than paste it, from a
phone, possibly reading it aloud to themselves. Every property below follows from that.

The alphabet omits **I, L, O and U**. The first three are the characters a reader confuses with
1 and 0; U is left out so the generator cannot accidentally spell an obscenity. So the code is
drawn from an alphabet chosen to be transcribed, which is exactly what is being asked of it.

**Forty bits.** Eight characters at five bits each. The number is worth stating plainly because the
credential publishes it: `proof-of-control`'s `be` field records what the challenge was worth, and
a verifier reads that number to decide what the credential is evidence of. Forty bits against a
code that lives under a thirty-minute TTL, is single-use, and sits behind rate limiting (``~6imv``)
is a wide margin. `secrets.token_urlsafe(8)` gave sixty-four, which was stronger and unreadable —
strength nobody was attacking, bought with the failure mode that actually occurs.

**Reading is deliberately more forgiving than writing.** Crockford's own decoding rule is that
``I``, ``i``, ``L`` and ``l`` read as ``1`` and ``O`` and ``o`` read as ``0``, and that case is
insignificant. Hyphens are noise a person adds to chunk the thing and are dropped. Implementing
that tolerance is the entire reason to choose this alphabet over any other: an encoder that emits
unambiguous characters while the decoder still rejects the ambiguous ones has taken the cost and
declined the benefit.

**What is NOT normalized away:** anything else. A wrong character is a wrong code. The tolerance
covers transcription of a correct reading, never a guess.
"""

from __future__ import annotations

import secrets

ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
"""Crockford's base32: the digits plus the letters, less I, L, O and U."""

LENGTH = 8
"""Characters in an emitted code."""

BITS = LENGTH * 5
"""What a code is worth, and what the credential's ``be`` field publishes."""

_CONFUSABLE = {"I": "1", "L": "1", "O": "0"}
"""Crockford's decoding tolerance, applied after upper-casing."""


def mint(*, entropy=secrets.choice) -> str:
    """A fresh code.

    ``secrets.choice`` per character rather than encoding a random integer, because an integer
    small enough to fit in eight characters would silently lose leading zeros when rendered and the
    code would sometimes be seven characters long. Injectable so the suite can mint a known code
    without stubbing the module.
    """
    return "".join(entropy(ALPHABET) for _ in range(LENGTH))


def normalize(value: str) -> str:
    """Read a typed code the way Crockford says to, so an honest transcription still matches.

    Upper-case, hyphens dropped, and the three confusable letters folded onto the digits they are
    mistaken for. Everything else is passed through untouched: this makes a correct reading
    survive retyping, and does nothing whatever for a wrong one.
    """
    folded = value.replace("-", "").strip().upper()
    return "".join(_CONFUSABLE.get(character, character) for character in folded)
