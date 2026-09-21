"""The HTTP binding: falcon resources over the ceremony, and problem+json when it refuses.

The namespace follows ``dev/standards/url-design.md`` — ``/v1/merti/`` first, then nouns that read
as things rather than actions:

===============================================================  =======================================
``POST   /v1/merti/ceremonies``                                  start or resume; body ``{oobi}``
``GET    /v1/merti/ceremonies/{aid}``                            what step I am on
``PUT    /v1/merti/ceremonies/{aid}/proof``                      body ``{signature}`` → a token
``PUT    /v1/merti/ceremonies/{aid}/address``                    body ``{address, consent}``
``PUT    /v1/merti/ceremonies/{aid}/address/proof``              body ``{code, signature}``
``POST   /v1/merti/ceremonies/{aid}/credential``                 mint and hand over
===============================================================  =======================================

Every route below ``proof`` carries the ceremony token in a ``Merti-Ceremony-Token`` header rather
than in the path or a cookie, because a token in a URL is a secret in browser history and a token in
a cookie is an account by another name (``this.i`` @j3q3fg, @zzlbin). A token presented against an
AID it does not belong to is refused as invalid rather than explained, since explaining it would
confirm which of the two the caller got right.
"""

from __future__ import annotations

import json
import uuid

import falcon
from bakobo.errors import BakoboError

from . import errors
from .ceremony import Merti

TOKEN_HEADER = "Merti-Ceremony-Token"

MEDIA_PROBLEM_JSON = "application/problem+json"
"""RFC 9457's media type. falcon does not ship a constant for it, so merti names it once."""

STATUSES = (
    ("e.input.range.", 413),
    ("e.input.", 400),
    ("e.id.", 401),
    ("e.proof.", 400),
    ("e.state.conflict.", 409),
    ("e.state.missing.", 404),
    ("e.env.", 503),
)
"""Code prefix to status, per ``dev/standards/http-errors.md``. The mapping is from the descriptor,
which is why the taxonomy is closed and this table can be exhaustive without being long."""


def status_for(code: str) -> int:
    """The status a code maps to. Anything unmapped is ours and unattributed, so 500."""
    for prefix, status in STATUSES:
        if code.startswith(prefix):
            return status
    return 500


def problem(request, response, failure: BakoboError, params) -> None:
    """Render a refusal as RFC 9457 problem+json, with the request id echoed in a header."""
    request_id = str(uuid.uuid4())
    response.status = status_for(failure.code)
    response.content_type = MEDIA_PROBLEM_JSON
    response.set_header("Bakobo-Request-Id", request_id)
    response.set_header("Content-Language", "en")
    response.data = json.dumps({
        "code": failure.code,
        "type": f"https://errors.bakobo.com/{failure.code}",
        "title": failure.title,
        "detail": failure.detail,
        "hint": failure.hint,
        "retryable": failure.retryable,
        "args": list(failure.code_args),
        "instance": request.path,
        "request_id": request_id,
    }).encode()


def _body(request) -> dict:
    try:
        media = request.get_media()
    except Exception as failure:                      # falcon raises its own type per media handler
        raise errors.BODY_MALFORMED() from failure
    if not isinstance(media, dict):
        raise errors.BODY_MALFORMED()
    return media


def _text(media: dict, name: str) -> str:
    value = media.get(name)
    if not isinstance(value, str):
        raise errors.FIELD_MISSING(field=name)
    return value


class _Bound:
    """Shared by every resource that needs a token, so the token check exists in exactly one place."""

    def __init__(self, service: Merti) -> None:
        self._service = service

    def _token(self, request, aid: str) -> str:
        token = request.get_header(TOKEN_HEADER) or ""
        if self._service.identify(token=token) != aid:
            raise errors.TOKEN_INVALID()
        return token


class Ceremonies:
    """The container. POST starts a ceremony, or resumes the one this identifier already has."""

    def __init__(self, service: Merti) -> None:
        self._service = service

    def on_post(self, request, response) -> None:
        challenge = self._service.begin(oobi=_text(_body(request), "oobi"))
        response.status = falcon.HTTP_201
        response.media = {
            "aid": challenge.aid,
            "witnesses": list(challenge.witnesses),
            "stage": challenge.stage.value,
            "nonce": challenge.nonce,
        }


class Ceremony(_Bound):
    """One ceremony. GET is how a reloaded tab finds out where it stands."""

    def on_get(self, request, response, aid: str) -> None:
        token = self._token(request, aid)
        response.media = {"aid": aid, "stage": self._service.stage(token=token).value}


class Proof:
    """The claimant's answer to the challenge. Not token-bound — this is what mints the token."""

    def __init__(self, service: Merti) -> None:
        self._service = service

    def on_put(self, request, response, aid: str) -> None:
        token, stage = self._service.prove(aid=aid, signature=_text(_body(request), "signature"))
        response.media = {"token": token, "stage": stage.value}


class Address(_Bound):
    """The address, and the agreement that lets me use it."""

    def on_put(self, request, response, aid: str) -> None:
        token = self._token(request, aid)
        media = _body(request)
        self._service.offer_address(token=token, address=_text(media, "address"),
                                    consent=media.get("consent") is True)
        response.media = {"stage": self._service.stage(token=token).value}


class AddressProof(_Bound):
    """The emailed code, signed, so it is bound to the identifier that answered the challenge."""

    def on_put(self, request, response, aid: str) -> None:
        token = self._token(request, aid)
        media = _body(request)
        self._service.prove_address(token=token, code=_text(media, "code"),
                                    signature=_text(media, "signature"))
        response.media = {"stage": self._service.stage(token=token).value}


class Credential(_Bound):
    """Mint and hand over. The claimant's admit is what accepts the terms."""

    def on_post(self, request, response, aid: str) -> None:
        token = self._token(request, aid)
        issued = self._service.issue(token=token)
        response.status = falcon.HTTP_201
        # `said` is the holder's own credential's name, which they learn anyway the moment they
        # admit the grant — and the string they need to ask later whether it still stands
        # (`this.i` @qisa6jvt).
        response.media = {"grant": issued.grant.decode(), "said": issued.said,
                          "stage": self._service.stage(token=token).value}


class Mailbox:
    """The fake mailer's outbox, so a person walking the prototype can read their own code.

    Mounted only by ``merti serve --fake`` and deliberately outside ``/v1/merti/``: it is scaffolding
    for beat two, not part of the surface, and a deployment that ever exposes it has handed every
    ceremony's proof to whoever asks.
    """

    def __init__(self, mailer) -> None:
        self._mailer = mailer

    def on_get(self, request, response) -> None:
        response.media = {"sent": [{"address": a, "code": c} for a, c in self._mailer.sent]}


def app(service: Merti, *, mailer=None) -> falcon.App:
    """Wire the routes. Pass ``mailer`` only for the prototype, and only a fake one."""
    application = falcon.App()
    application.add_error_handler(BakoboError, problem)
    application.add_route("/v1/merti/ceremonies", Ceremonies(service))
    application.add_route("/v1/merti/ceremonies/{aid}", Ceremony(service))
    application.add_route("/v1/merti/ceremonies/{aid}/proof", Proof(service))
    application.add_route("/v1/merti/ceremonies/{aid}/address", Address(service))
    application.add_route("/v1/merti/ceremonies/{aid}/address/proof", AddressProof(service))
    application.add_route("/v1/merti/ceremonies/{aid}/credential", Credential(service))
    if mailer is not None:
        application.add_route("/dev/mailbox", Mailbox(mailer))
    return application
