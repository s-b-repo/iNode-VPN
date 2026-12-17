"""Zero-Trust SPA (Single Packet Authorization) knock — optional.

Before the SSL VPN port (443) is reachable on a Zero-Trust gateway, the client
sends a 47-byte UDP "knock" to UDP/8000 that authenticates with an RFC 4226
HOTP over a random per-packet counter (PROTOCOL.md §5.6, §7.3).  The per-client
``clientKey`` and ``aid`` come from an earlier SDP registration over HTTPS
(``/api/terminal/...``) — that registration is deployment-specific and out of
scope for this reference client, so the key/aid are supplied by the caller.

SpaKnockPacket (47 bytes base):
    0x00  u16  declaredLen = 0x0110, stored **native little-endian**
               (wire bytes ``10 01`` on x86 — the C struct field is assigned
               without htons; cf. ``onKnockUDPMsg`` in ``libZeroTrust.so``)
    0x02  [32] clientAid (padded/truncated to 32 bytes)
    0x22  u32  pktID  (random, big-endian on the wire; also the HOTP counter)
    0x26  [6]  password = HOTP(clientKey, pktID)  (digits=5 + Luhn check digit)
    0x2c  u8   portCount = len(ports)
    0x2d  u16  port0 (htons)
    0x2f  u16  portN... (htons, optional)

Note on sources: an earlier RE pass (``re/findings/spa.md``, ``docs/PROTOCOL.md``
§7.3 as originally written) described declaredLen as big-endian and
``portCount = (n//2)+1``. The later, function-level re-check of
``onKnockUDPMsg`` recorded in ``docs/PROTOCOLS.md`` (SDP section) and
``CHANGELOG.md`` (2026-06-22) established the native-little-endian store and
``portCount = len(ports)``; this module implements the later pass (the
single-port case is identical under both portCount formulas). Still not
validated against a live SDP gateway — if yours rejects the knock, capture
the real client's packet and diff (see ``docs/INTEROP.md``).
"""
from __future__ import annotations

import os
import socket
import struct
from dataclasses import dataclass

from . import constants as C
from .crypto import hotp_bytes


@dataclass
class SpaConfig:
    aid: bytes              # client AID (<=32 bytes) from SDP registration
    client_key: bytes       # per-client HOTP key from SDP registration
    ports: tuple[int, ...] = (C.SPA_AUTH_PORT,)
    digits: int = C.SPA_HOTP_DIGITS


def build_knock(cfg: SpaConfig, pkt_id: int | None = None) -> bytes:
    if pkt_id is None:
        pkt_id = struct.unpack(">I", os.urandom(4))[0]
    aid = cfg.aid[:C.SPA_AID_LEN].ljust(C.SPA_AID_LEN, b"\x00")
    # digits=5 + RFC4226 Luhn checksum -> 6 chars filling the password[6] field.
    pw = hotp_bytes(cfg.client_key, pkt_id, nbytes=6, digits=cfg.digits,
                    add_checksum=True)
    # A degenerate/empty port list would emit portCount=1 with zero port
    # words; out-of-range ports would raise struct.error mid-send.
    ports = tuple(p for p in (cfg.ports or ()) if 0 < p <= 65535)
    ports = ports or (C.SPA_AUTH_PORT,)
    port_count = len(ports)
    # declaredLen is a native-endian struct field in the original client:
    # stored as-is (little-endian on x86 -> wire 10 01), unlike pktID/ports
    # which are explicitly byte-swapped/htons'd.
    pkt = struct.pack("<H", C.SPA_DECLARED_LEN)
    pkt += aid
    pkt += struct.pack(">I", pkt_id)
    pkt += pw
    pkt += struct.pack(">B", port_count)
    for p in ports:
        pkt += struct.pack(">H", p)
    return pkt


def send_knock(host: str, cfg: SpaConfig, port: int = C.SPA_KNOCK_PORT_GW,
               pkt_id: int | None = None) -> bytes:
    pkt = build_knock(cfg, pkt_id=pkt_id)
    # Resolve first so IPv6 gateways work too (the original client is
    # AF_INET-only; a hostname that resolves to IPv6 previously failed here).
    infos = socket.getaddrinfo(host, port, socket.AF_UNSPEC, socket.SOCK_DGRAM)
    if not infos:
        raise OSError(f"cannot resolve SPA knock host {host!r}")
    family, _type, _proto, _canon, sockaddr = infos[0]
    with socket.socket(family, socket.SOCK_DGRAM) as s:
        s.sendto(pkt, sockaddr)
    return pkt
