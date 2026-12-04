"""msgpack support for FastAPI.

Etebase clients send and accept msgpack (binary fields can't be carried by JSON). This follows FastAPI's documented
pattern for custom request handling (a custom Request class, and an APIRoute subclass that wraps the handler FastAPI
builds), so it doesn't depend on FastAPI internals:

- Requests with `Content-Type: application/msgpack` are decoded from msgpack instead of JSON.
- Responses are msgpack when the request accepts it (`Accept: application/msgpack`), JSON otherwise.
"""

import json
import typing as t
from contextvars import ContextVar

from fastapi.datastructures import DefaultPlaceholder
from fastapi.routing import APIRoute
from pydantic import BaseModel
from starlette.background import BackgroundTask
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from .db_hack import django_db_cleanup_decorator
from .utils import msgpack_decode, msgpack_encode

MSGPACK_MEDIA_TYPE = "application/msgpack"

# Whether the request being handled accepts msgpack, for choosing the response format.
_accepts_msgpack: ContextVar[bool] = ContextVar("accepts_msgpack", default=False)


class MsgpackRequest(Request):
    media_type = MSGPACK_MEDIA_TYPE

    async def raw_body(self) -> bytes:
        return await super().body()

    async def body(self) -> t.Any:  # type: ignore[override]
        # FastAPI parses the body of non-JSON content types from what body() returns, so return it decoded.
        if not hasattr(self, "_msgpack"):
            self._msgpack = msgpack_decode(await self.raw_body())
        return self._msgpack


def render_msgpack(content: t.Any) -> bytes:
    if content is None:
        return b""
    if isinstance(content, BaseModel):
        content = content.model_dump()
    return msgpack_encode(content)


def render_json(content: t.Any) -> bytes:
    # The same as starlette's JSONResponse
    return json.dumps(content, ensure_ascii=False, allow_nan=False, indent=None, separators=(",", ":")).encode("utf-8")


class MsgpackResponse(Response):
    media_type = MSGPACK_MEDIA_TYPE

    def render(self, content: t.Any) -> bytes:
        return render_msgpack(content)


class NegotiatedResponse(Response):
    """The default response class of MsgpackRoute: msgpack if the request accepts it, JSON otherwise."""

    media_type = MSGPACK_MEDIA_TYPE  # What the API documentation shows

    # The full signature, since FastAPI reads the default status_code from it.
    def __init__(
        self,
        content: t.Any = None,
        status_code: int = 200,
        headers: t.Optional[t.Mapping[str, str]] = None,
        media_type: t.Optional[str] = None,
        background: t.Optional[BackgroundTask] = None,
    ):
        self._msgpack = _accepts_msgpack.get()
        if not self._msgpack:
            self.media_type = JSONResponse.media_type
        super().__init__(content, status_code, headers, media_type, background)

    def render(self, content: t.Any) -> bytes:
        return render_msgpack(content) if self._msgpack else render_json(content)


class MsgpackRoute(APIRoute):
    def __init__(self, path: str, endpoint: t.Callable[..., t.Any], *args, **kwargs):
        endpoint = django_db_cleanup_decorator(endpoint)
        if isinstance(kwargs.get("response_class", DefaultPlaceholder(None)), DefaultPlaceholder):
            kwargs["response_class"] = NegotiatedResponse
        super().__init__(path, endpoint, *args, **kwargs)

    def get_route_handler(self) -> t.Callable[[Request], t.Coroutine[t.Any, t.Any, Response]]:
        handler = super().get_route_handler()

        async def msgpack_route_handler(request: Request) -> Response:
            if request.headers.get("Content-Type") == MSGPACK_MEDIA_TYPE:
                request = MsgpackRequest(request.scope, request.receive)
            token = _accepts_msgpack.set(request.headers.get("Accept") == MSGPACK_MEDIA_TYPE)
            try:
                return await handler(request)
            finally:
                _accepts_msgpack.reset(token)

        return msgpack_route_handler
