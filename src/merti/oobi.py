"""What an OOBI looks like, in one place because three modules need to agree about it.

The ceremony asks whether a paste is shaped like a URL at all, the fake adapter and the real one
both have to say which AID it names, and until this module existed they answered that last question
differently: the fake read the *last* path segment, so the ordinary
``/oobi/<aid>/<role>`` form gave it the role word, and ``/oobi/<aid>/<role>/<eid>`` gave it the
witness instead of the subject.

**The first AID is the subject.** keripy's own route table settles it — ``OOBI_URL_TEMPLATE`` is
``/oobi/{cid}/{role}`` (``keri/end/ending.py:54``), its ``OOBI_RE`` names the optional fourth
segment ``eid``, and the handler's docstring distinguishes "qb64 identifier prefix of OOBI" from
"qb64 identifier prefix of participant in role" before serving that first AID's KEL. heti reads it
the same way, and merti reading it any other way would resolve a witness's key state and check the
claimant's signature against it.

This module imports nothing but the standard library and merti's own errors, which is the point:
``fakes.py`` has to reach it without pulling in heti, and keripy behind heti, on a path that exists
precisely so the prototype and its CI need neither.
"""

from __future__ import annotations

import urllib.parse

from . import errors


def valid(value: str) -> bool:
    """Whether this is shaped like a URL at all. Cheap, and the ceremony's own gate.

    Shape only. Whether anything answers there — and whether the path names an identifier — is the
    port's question, asked by :func:`aid_in` once an adapter is actually going to fetch it.
    """
    scheme, sep, rest = value.partition("://")
    return sep == "://" and scheme in ("http", "https") and "/" in rest and not rest.endswith("/")


def aid_in(value: str) -> str:
    """The AID an OOBI names, or ``OOBI_MALFORMED``.

    ``/oobi/<aid>`` and ``/oobi/<aid>/<role>[/<eid>]``, which is what heti resolves. keripy also
    serves a bare ``/oobi`` self-introduction, a ``.well-known`` path, and a data OOBI naming a
    SAID rather than an AID; heti refuses those because they either do not say whose they are or
    are not about key state at all, and guessing between them is how the wrong key state gets
    learned. merti follows heti rather than keripy here, because heti is what will be asked.

    The two-segment form is the unsettled one, and merti is deliberately downstream of it. heti's
    guard accepts it while heti's own docstring says it does not, and keripy reads it both ways —
    its server mounts ``/oobi/{aid}``, its client falls through to ``DOOBI_RE`` and treats the same
    path as a data OOBI naming a SAID. merti matches heti's code rather than heti's prose, since
    the code is what runs. heti tick ``6cbj`` is where that gets decided; if it tightens, this
    tightens with it.

    heti refuses the other shapes with a ``TypeError``, since to heti they are a calling
    programmer's mistake that never crosses a wire. Here they are what a stranger pasted into a web
    form, so this is a named door of merti's own rather than a translation of heti's.
    """
    parts = [part for part in urllib.parse.urlparse(value).path.split("/") if part]
    if len(parts) < 2 or parts[0] != "oobi":
        raise errors.OOBI_MALFORMED()
    return parts[1]
