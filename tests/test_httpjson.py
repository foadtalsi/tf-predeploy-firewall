"""The scanner's HTTP client never follows a redirect and never reads an unbounded response.

urllib's default opener follows a 302 to any host and sends the original headers again: a
redirect from a forge or from the hosted service would have handed the GitHub token or the
license key to the host it pointed at."""

from __future__ import annotations

import http.server
import threading
from collections.abc import Iterator
from typing import ClassVar

import pytest

from tfpdf import _httpjson


class _Handler(http.server.BaseHTTPRequestHandler):
    received: ClassVar[list[tuple[str, str]]] = []

    def do_GET(self) -> None:
        _Handler.received.append((self.path, self.headers.get("Authorization", "")))
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}/elsewhere")
            self.end_headers()
            return
        if self.path == "/huge":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"x" * (_httpjson.MAX_RESPONSE_BYTES + 10))
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"ok": true}')

    def log_message(self, *arguments: object) -> None:
        pass


@pytest.fixture
def base_url() -> Iterator[str]:
    _Handler.received = []
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


def test_a_redirect_is_not_followed_and_the_token_goes_nowhere(base_url: str) -> None:
    response = _httpjson.request_raw("GET", base_url + "/redirect", {"Authorization": "Bearer s"})

    assert response.status == 302
    assert [path for path, _ in _Handler.received] == ["/redirect"]


def test_a_redirect_is_an_error_for_a_json_request(base_url: str) -> None:
    with pytest.raises(_httpjson.HTTPError):
        _httpjson.get_json(base_url + "/redirect", {"Authorization": "Bearer s"})
    assert [path for path, _ in _Handler.received] == ["/redirect"]


def test_an_oversized_response_is_refused(base_url: str) -> None:
    with pytest.raises(_httpjson.HTTPError, match="larger than"):
        _httpjson.get_json(base_url + "/huge", {})


def test_an_ordinary_response_is_read(base_url: str) -> None:
    assert _httpjson.get_json(base_url + "/ok", {}) == {"ok": True}
