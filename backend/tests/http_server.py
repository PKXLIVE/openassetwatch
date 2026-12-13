"""A real HTTP server for route tests, using only locked dependencies.

The application is served by uvicorn on a loopback port in a background thread
and called with ``urllib``, so requests pass through routing, query and body
validation, and response serialization exactly as in production.
"""

from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.request
from typing import Any

import uvicorn


class LiveServer:
    def __init__(self, app: Any) -> None:
        config = uvicorn.Config(app, host="127.0.0.1", port=0, log_level="warning", lifespan="off")
        self._server = uvicorn.Server(config)
        self._thread = threading.Thread(target=self._server.run, daemon=True)

    def __enter__(self) -> "LiveServer":
        self._thread.start()
        deadline = time.monotonic() + 10
        while not self._server.started:
            if time.monotonic() > deadline or not self._thread.is_alive():
                raise RuntimeError("test HTTP server did not start")
            time.sleep(0.01)
        port = self._server.servers[0].sockets[0].getsockname()[1]
        self.base = f"http://127.0.0.1:{port}"
        return self

    def __exit__(self, *exc: Any) -> None:
        self._server.should_exit = True
        self._thread.join(10)
        if self._thread.is_alive():
            raise RuntimeError("test HTTP server did not stop")

    def request(self, method: str, path: str, *, token: str | None = None, body: Any = None,
                raw_body: bytes | None = None, session: bool = False) -> tuple[int, Any]:
        """Send one request; returns the status and the decoded JSON body.

        ``session`` sends a fixture operator session cookie; tests resolve it
        with ``tests.operator_reads.operator_session``.
        """

        headers = {"Content-Type": "application/json"}
        if token is not None:
            headers["X-OpenAssetWatch-Admin-Token"] = token
        if session:
            headers["Cookie"] = "__Host-oaw_session=fixture-session"
        data = raw_body if raw_body is not None else (json.dumps(body).encode() if body is not None else None)
        request = urllib.request.Request(self.base + path, data=data, method=method, headers=headers)
        status, _headers, decoded = self._send(request)
        return status, decoded

    def exchange(self, method: str, path: str, *, token: str | None = None,
                 session: bool = False, follow_redirects: bool = True,
                 headers: dict[str, str] | None = None) -> tuple[int, Any, Any]:
        """Send one bodiless request; returns the status, the response headers and the decoded body.

        With ``follow_redirects=False`` a redirect is returned as it was sent.
        """

        headers = dict(headers or {})
        if token is not None:
            headers["X-OpenAssetWatch-Admin-Token"] = token
        if session:
            headers["Cookie"] = "__Host-oaw_session=fixture-session"
        return self._send(urllib.request.Request(self.base + path, method=method, headers=headers),
                          opener=_DIRECT if follow_redirects else _NO_REDIRECT)

    @staticmethod
    def _send(request: urllib.request.Request, *, opener: urllib.request.OpenerDirector | None = None
              ) -> tuple[int, Any, Any]:
        try:
            with (opener or _DIRECT).open(request, timeout=30) as response:
                return response.status, response.headers, _decode(response.read())
        except urllib.error.HTTPError as error:
            return error.code, error.headers, _decode(error.read())


# Loopback requests never go through a proxy configured in the environment.
_DIRECT = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class _KeepRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_: Any, **__: Any) -> None:
        return None


_NO_REDIRECT = urllib.request.build_opener(urllib.request.ProxyHandler({}), _KeepRedirect())


def _decode(payload: bytes) -> Any:
    """The JSON body, or the raw text when a response is not JSON (such as a plain-text 500)."""

    try:
        return json.loads(payload or b"null")
    except ValueError:
        return payload.decode("utf-8", "replace")
