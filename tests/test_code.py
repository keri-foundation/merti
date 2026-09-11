"""The emailed code, and how forgivingly it is read back.

The tolerance tests are the point of the module. An encoder that emits unambiguous characters
while the decoder still rejects the ambiguous ones has paid Crockford's cost and declined its
benefit, and the only way that stays true is if somebody asserts it.
"""

import pytest

from merti import code


def test_a_code_is_eight_characters_from_crockfords_alphabet():
    minted = code.mint()
    assert len(minted) == code.LENGTH == 8
    assert set(minted) <= set(code.ALPHABET)


def test_the_alphabet_omits_every_character_a_reader_confuses():
    """I and L look like 1, O looks like 0, and U is left out so nothing spells an obscenity."""
    assert not set("ILOU") & set(code.ALPHABET)
    assert len(code.ALPHABET) == 32


def test_the_published_strength_matches_what_is_actually_minted():
    """`be` goes into the credential, so a verifier reads this number. It cannot be aspirational."""
    assert code.BITS == code.LENGTH * 5 == 40


def test_minting_never_drops_a_leading_zero():
    """Encoding a random integer would sometimes yield seven characters. This does not."""
    for index in range(200):
        assert len(code.mint()) == 8


def test_a_code_varies():
    assert len({code.mint() for _ in range(50)}) > 1


@pytest.mark.parametrize("typed,expected", [
    ("abcdefgh", "ABCDEFGH"),            # a phone that lower-cased it
    ("ABCD-EFGH", "ABCDEFGH"),           # chunked by hand for readability
    (" ABCDEFGH ", "ABCDEFGH"),          # pasted with surrounding space
    ("ABCDEFGI", "ABCDEFG1"),            # I read back for 1
    ("ABCDEFGl", "ABCDEFG1"),            # lowercase l likewise
    ("ABCDEFGO", "ABCDEFG0"),            # O read back for 0
    ("io-LO", "1010"),                   # all of it at once
])
def test_an_honest_transcription_still_matches(typed, expected):
    assert code.normalize(typed) == expected


def test_normalizing_is_idempotent():
    assert code.normalize(code.normalize("ab-cO")) == code.normalize("ab-cO")


def test_a_minted_code_normalizes_to_itself():
    """The encoder must never emit something the decoder would rewrite."""
    for _ in range(200):
        minted = code.mint()
        assert code.normalize(minted) == minted


@pytest.mark.parametrize("wrong", ["ABCDEFGX", "ABCDEFG", "ABCDEFGHI", "ZZZZZZZZ"])
def test_tolerance_forgives_transcription_and_nothing_else(wrong):
    """A wrong character is a wrong code. The tolerance covers reading, never guessing."""
    assert code.normalize(wrong) != "ABCDEFGH"


def test_the_generator_is_injectable_so_a_test_can_know_the_code():
    assert code.mint(entropy=lambda alphabet: "Q") == "QQQQQQQQ"
