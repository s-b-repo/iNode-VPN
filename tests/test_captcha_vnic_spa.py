"""BMP decoding caps (captcha.py), route/mask parsing (vnic.py),
SPA knock packet shape (spa.py)."""
import struct

import pytest
from h3csvpn.captcha import MAX_DIM, decode_bmp
from h3csvpn.spa import SpaConfig, build_knock


def make_bmp(width, height, bpp=24, pixels=None):
    """Minimal uncompressed BMP; one row unless `pixels` says otherwise."""
    row_size = ((bpp * width + 31) // 32) * 4
    body = pixels if pixels is not None else b"\x00" * (row_size * abs(height))
    header = bytearray(54)
    header[0:2] = b"BM"
    struct.pack_into("<I", header, 10, 54)     # pixel offset
    struct.pack_into("<I", header, 14, 40)     # DIB size
    struct.pack_into("<i", header, 18, width)
    struct.pack_into("<i", header, 22, height)
    struct.pack_into("<H", header, 28, bpp)
    return bytes(header) + body


def test_decode_bmp_24bit():
    pixels = bytes([30, 20, 10, 60, 50, 40, 0, 0])  # BGR, BGR, pad
    w, h, rows = decode_bmp(make_bmp(2, 1, pixels=pixels))
    assert (w, h) == (2, 1)
    assert rows[0] == [(10, 20, 30), (40, 50, 60)]


@pytest.mark.parametrize("bad", [
    b"", b"BM", b"not a bmp at all........",
    make_bmp(2, 1)[:40],                      # truncated header
    make_bmp(MAX_DIM + 1, 1),                 # hostile dimensions
    make_bmp(2, 1, bpp=16),                   # unsupported depth
    make_bmp(2, 2, pixels=b"\x00" * 4),       # truncated pixel data
])
def test_decode_bmp_rejects_garbage_with_valueerror(bad):
    with pytest.raises(ValueError):
        decode_bmp(bad)


def test_vnic_mask_and_cidr():
    vn = pytest.importorskip("h3csvpn.vnic")
    assert vn._mask_to_prefix("255.255.255.0") == 24
    assert vn._mask_to_prefix("24") == 24          # bare prefix (gateway quirk)
    assert vn._mask_to_prefix("999.1.1.1") == 32   # garbage -> safe host route
    assert vn._mask_to_prefix("") == 32
    assert vn._normalize_cidr("10.0.0.0/24") == "10.0.0.0/24"
    assert vn._normalize_cidr("10.0.0.5") == "10.0.0.5/32"
    assert vn._normalize_cidr("2001:db8::5") == "2001:db8::5/128"
    assert vn._normalize_cidr("default") == ""     # keyword smuggling refused
    assert vn._normalize_cidr("999.0.0.0/24") == ""


def test_spa_knock_shape_single_port():
    pkt = build_knock(SpaConfig(aid=b"AID", client_key=b"k" * 32,
                                ports=(443,)), pkt_id=0x01020304)
    assert len(pkt) == 47
    # declaredLen is a native-endian struct field in the original client
    # (onKnockUDPMsg): 0x0110 stored little-endian -> wire 10 01. pktID and
    # ports, by contrast, are explicitly swapped/htons'd.
    assert pkt[0:2] == b"\x10\x01"
    assert pkt[2:5] == b"AID" and pkt[34:38] == b"\x01\x02\x03\x04"
    assert pkt[44] == 1                   # portCount == len(ports)
    assert pkt[45:47] == b"\x01\xbb"      # 443 htons


def test_spa_knock_multi_port_count_and_layout():
    pkt = build_knock(SpaConfig(aid=b"", client_key=b"k",
                                ports=(443, 8443, 19006)), pkt_id=7)
    assert pkt[44] == 3                   # len(ports), not (n//2)+1
    assert len(pkt) == 47 + 4
    assert pkt[45:47] == b"\x01\xbb"
    assert pkt[47:49] == b"\x20\xfb"      # 8443 htons
    assert pkt[49:51] == b"\x4a\x3e"      # 19006 htons


def test_vnic_split_tunnel_suppresses_explicit_default(monkeypatch):
    """--split-tunnel must win over a gateway-pushed 0.0.0.0/0: no
    split-default routes are installed, only the pushed subnets."""
    vn = pytest.importorskip("h3csvpn.vnic")
    from h3csvpn.tunnel import NetworkConfig

    calls = []
    monkeypatch.setattr(vn, "_ip", lambda *a, **kw: calls.append(a) or 0)
    monkeypatch.setattr(vn, "_original_default_gw", lambda: "192.168.1.1")
    nic = vn.VirtualNIC()
    nic.ifname = "inode0"
    cfg = NetworkConfig(ipaddress="10.8.0.2", gateway="10.8.0.1",
                        routes=["0.0.0.0/0", "192.168.0.0/24"],
                        default_gateway=True)
    nic._program_routes(cfg, server_ip="203.0.113.9", split_tunnel=True)
    flat = [" ".join(c) for c in calls]
    assert not any("0.0.0.0/1" in f or "128.0.0.0/1" in f for f in flat)
    assert any("192.168.0.0/24" in f for f in flat)  # pushed subnet kept

    calls.clear()
    nic._added_routes.clear()
    nic._program_routes(cfg, server_ip="203.0.113.9", split_tunnel=False)
    flat = [" ".join(c) for c in calls]
    assert any("0.0.0.0/1" in f for f in flat)       # full tunnel again
    assert any("203.0.113.9/32" in f for f in flat)  # gateway bypass present


def test_spa_knock_degenerate_ports_fall_back_to_443():
    for ports in ((), (0, -1, 70000)):
        pkt = build_knock(SpaConfig(aid=b"", client_key=b"k", ports=ports),
                          pkt_id=1)
        assert pkt[45:47] == b"\x01\xbb"
