"""HTTP/1.1 framing over a fake socket (httpclient.py) — the keep-alive
stream must never desync on hostile/malformed gateway responses."""
import pytest
from h3csvpn.httpclient import Connection, HTTPError


class FakeSock:
    """recv() replays preset chunks, then behaves like a closed peer."""

    def __init__(self, chunks):
        self._chunks = list(chunks)
        self.sent = b""

    def recv(self, _n):
        return self._chunks.pop(0) if self._chunks else b""

    def sendall(self, data):
        self.sent += data

    def close(self):
        pass


def conn_with(raw):
    return Connection(FakeSock([raw] if isinstance(raw, bytes) else raw), "gw", 443)


def test_content_length_body_and_leftover_buffer():
    c = conn_with(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nHELLOEXTRA")
    resp = c.get("/")
    assert resp.status == 200 and resp.body == b"HELLO"
    assert c.take_buffered() == b"EXTRA"  # bytes past the body stay buffered


def test_content_length_leading_zeros_accepted():
    c = conn_with(b"HTTP/1.1 200 OK\r\nContent-Length: 005\r\n\r\nHELLO")
    assert c.get("/").body == b"HELLO"


@pytest.mark.parametrize("raw", [
    b"HTTP/1.1 200 OK\r\nContent-Length: -3\r\n\r\nHELLO",
    b"HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\nHELLO",
    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nHELLO!",
])
def test_bad_content_length_rejected(raw):
    with pytest.raises(HTTPError):
        conn_with(raw).get("/")


def test_missing_content_length_on_200_rejected_but_204_ok():
    with pytest.raises(HTTPError):
        conn_with(b"HTTP/1.1 200 OK\r\nServer: x\r\n\r\nHELLO").get("/")
    c = conn_with(b"HTTP/1.1 204 No Content\r\nServer: x\r\n\r\n")
    assert c.get("/").body == b""


def test_chunked_with_trailer_lines():
    raw = (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
           b"5\r\nHELLO\r\n0\r\nX-Trailer: 1\r\n\r\n")
    assert conn_with(raw).get("/").body == b"HELLO"


def test_bad_chunk_size_rejected():
    raw = (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
           b"ZZ\r\nHELLO\r\n")
    with pytest.raises(HTTPError):
        conn_with(raw).get("/")


def test_interim_1xx_is_skipped():
    raw = (b"HTTP/1.1 103 Early Hints\r\nLink: </style.css>\r\n\r\n"
           b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
    resp = conn_with(raw).get("/")
    assert resp.status == 200 and resp.body == b"OK"


def test_cookies_are_stored_and_resent():
    c = conn_with([
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n"
        b"Set-Cookie: svpnginfo=abc; Path=/\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
    ])
    c.get("/")
    c.get("/", cookies=True)
    assert b"Cookie: svpnginfo=abc" in c.sock.sent
