# Interop & live-gateway validation guide

The shipped unit/regression suite (`tests/` at the repo root; crypto/HOTP
vectors, HTTP framing, frame codec, XML, config/CLI parsing, BMP caps) runs
without any gateway. An upstream mock-gateway end-to-end suite exists but is
**not shipped in this repo**; the backend was also validated against a live
`SSLVPN-Gateway/7.0` during development (see [CAPTCHA.md](CAPTCHA.md)). The
items below are the things that can only be pinned down against a **real** H3C
gateway, plus exactly how to capture and check them. They map to
[PROTOCOL.md §9](PROTOCOL.md#9-open-questions--unknowns--interop-test-plan)
(open questions / test plan).

## 1. Capture a real session (ground truth)

The fastest way to validate everything is one TLS-decrypted capture of the real
iNode client connecting to your gateway.

* **Option A — `SSLKEYLOGFILE`.** Run the official iNode client with
  `SSLKEYLOGFILE=/tmp/keys.log` set, capture with `tcpdump -i any -w h3c.pcap port 443`,
  then in Wireshark set *TLS → (Pre)-Master-Secret log filename* to `keys.log`.
* **Option B — MITM proxy.** Put `mitmproxy`/`burp` in front with a CA the test
  host trusts; the iNode client must accept the MITM cert (may require disabling
  cert pinning on the client side, often not enforced for the gateway cert).

From that capture, extract and diff against this client:

| What to confirm | Where in this client |
|---|---|
| login POST body is exactly `request=<percent-encoded XML>` | `crypto.urlencode_body`, `--dry-run` |
| `<password>` is the **cleartext** password (not RSA/base64) | `session._encode_password` (Addendum A) |
| login XML field set/order for your firmware | `protocol.build_login_xml` |
| `<private>` blob bytes (we send empty) | `crypto.make_private_blob` |
| `macAddress` format (`AA-BB-CC-DD-EE-FF` vs `:` vs `H;`) — we send empty unless `--mac` is set | `--mac` / `Options.mac` |
| `language` value (`cn`/`CN`/`en`/`EN`/`1`) | `--language` |
| domain-list fetch URL + cookie | `session.authenticate` (best-effort; adjust if it differs) |
| `NET_EXTEND` response: HTTP preamble? then frames? param block text vs binary | `session.open_tunnel`, `tunnel.wait_netconfig` |
| frame header endianness + type/subtype numbers | `tunnel.encode_frame` / `FrameDecoder` |
| heartbeat bytes + interval + miss threshold | `tunnel.Tunnel._heartbeat_loop` |

## 2. Step-by-step bring-up

```bash
# 1. capability probe + auth only (no root):
./svpn-connect.sh --auth-only <gw> <user> <domain> -- -vv --pin-sha256 <pin>
#    (equivalent: PYTHONPATH=backends python3 -m h3csvpn <gw> -u <user> -d <domain> --no-tunnel -vv --pin-sha256 <pin>)

#    -> confirms TLS, version sentinel, gatewayinfo parse, login round-trip.
#    If login fails with a credentials error but you KNOW they're right, your
#    firmware may want RSA-encrypted passwords: re-try with -- --rsa-pubkey <key>.

# 2. full tunnel (root via pkexec/sudo, handled by the wrapper):
./svpn-connect.sh <gw> <user> <domain> -- -vv --pin-sha256 <pin>
#    -> creates inode0, programs IP/routes/DNS; ping an intranet host.
```

Every message these commands can print is explained in
[TROUBLESHOOTING.md §5–§7](TROUBLESHOOTING.md#5-ssl-vpn).

## 3. Known "validate-live" items (and safe defaults we ship)

1. **Password encoding** — we send cleartext-in-TLS (RE-confirmed, Addendum A).
   If your gateway rejects it, capture the real login: if you see
   `base64(...)` in `<password>` and a public key advertised, use `--rsa-pubkey`.
2. **`<private>` blob** — shipped empty; accepted by the gateways we modelled.
   If rejected, capture the real blob and extend `crypto.make_private_blob`.
3. **`NET_EXTEND` framing of the param block** — all three observed forms are
   handled: the block as `type=3/sub=2` frame payload, as the HTTP body after
   the preamble, and (the live `SSLVPN-Gateway/7.0`) in the HTTP **response
   headers** with `Content-Length: 0` (`session._read_tunnel_preamble`). Check
   `open_tunnel` against your capture if a firmware uses yet another form
   (see `PROTOCOL.md` §6.5, OQ#4).
4. **SPA HOTP digit count** — the shipped default is `digits=5` plus the RFC
   4226 Luhn check digit (the 6-byte password field; `SpaConfig.digits` /
   `SPA_HOTP_DIGITS`), and `declaredLen` is emitted native little-endian with
   `portCount = len(ports)` per the later `onKnockUDPMsg` RE pass (see
   `spa.py` / `PROTOCOL.md` §7.3). If a Zero-Trust knock is rejected, capture
   the real knock and diff byte-by-byte (see `PROTOCOL.md` §5.6, OQ#6).
5. **macAddress / language formatting** — we send an **empty** `<macAddress>`
   unless `--mac` is given (then whatever format you pass, e.g.
   `AA-BB-CC-DD-EE-FF`); `language` defaults to `cn` (`--language en` for
   English). The GUI does not set a MAC, so profiles send empty too.

## 4. What is intentionally out of scope

* GM/SM2 (CNTLS) TLS and SKF USB-Key client auth.
* Zero-Trust SDP registration (`/api/terminal/...`) that issues the per-client
  SPA key/aid — only the knock packet builder is provided.
* Windows/macOS virtual-NIC plumbing (the protocol is OS-agnostic; only the
  `vnic.py` layer is Linux-specific).
