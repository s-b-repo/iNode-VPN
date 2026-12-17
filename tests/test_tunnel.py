"""Frame codec + network-config parsing (tunnel.py)."""
import pytest
from h3csvpn import constants as C
from h3csvpn.tunnel import FrameDecoder, encode_frame, parse_netconfig


def test_frame_roundtrip_split_byte_by_byte():
    wire = encode_frame(1, 0, b"\x45\x00hello") + encode_frame(2, 1)
    dec = FrameDecoder()
    out = []
    for i in range(len(wire)):
        out += dec.feed(wire[i:i + 1])
    assert out == [(1, 0, b"\x45\x00hello"), (2, 1, b"")]


def test_frame_payload_too_large_rejected():
    with pytest.raises(ValueError):
        encode_frame(1, 0, b"x" * 65536)


def test_frame_buffer_cap_rejects_stalled_stream():
    # Declared 65535-byte payload that never completes, fed past the cap.
    dec = FrameDecoder()
    blob = b"\x01\x00\xff\xff" + b"x" * (C.MAX_FRAME_BUFFER + 1)
    with pytest.raises(ValueError, match="cap"):
        dec.feed(blob)


def test_parse_netconfig_full_block():
    cfg = parse_netconfig(
        b"IPADDRESS:10.8.0.2\r\nSUBNETMASK:255.255.255.0\r\nGATEWAY:10.8.0.1\r\n"
        b"DNS:1.1.1.1,8.8.8.8\r\nROUTES:192.168.0.0/24\r\nKEEPALIVETIME:30\r\n")
    assert cfg.ipaddress == "10.8.0.2"
    assert cfg.dns == ["1.1.1.1", "8.8.8.8"]
    assert cfg.keepalive_time == 30
    assert cfg.is_valid
    assert not cfg.default_gateway


def test_parse_netconfig_redirect_all_means_default_gateway():
    cfg = parse_netconfig(b"IPADDRESS:10.8.0.2\nGATEWAY:10.8.0.1\nROUTES:0.0.0.0/0\n")
    assert cfg.default_gateway
    bad = parse_netconfig(
        b"IPADDRESS:10.8.0.2\nROUTES:192.168.0.0/24\nKEEPALIVETIME:soon\n")
    assert bad.keepalive_time == 0 and not bad.is_valid  # has routes, no gateway
