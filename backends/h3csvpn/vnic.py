"""Virtual NIC: TUN device + address/route/DNS programming (PROTOCOL.md §6.6).

The real ``libvnic.so`` opens ``/dev/net/tun`` (IFF_TUN|IFF_NO_PI), sets the
address with ``SIOCSIFADDR``/``SIOCSIFNETMASK`` ioctls and routes with rtnetlink.
For a readable, dependency-free reference we open the TUN device with the exact
ioctl the client uses, but program the address/routes with the ``ip`` command
(equivalent, and easy to audit).  DNS is written to ``/etc/resolv.conf`` with the
same marker line the client emits, and everything is restored on close.

Requires root (CAP_NET_ADMIN) to create the device and change routes.
"""
from __future__ import annotations

import fcntl
import ipaddress
import os
import shutil
import sys
import struct
import subprocess
from dataclasses import dataclass, field
from typing import Optional

from . import constants as C
from .tunnel import NetworkConfig


def _ip(*args: str, check: bool = True) -> int:
    cmd = ["ip", *args]
    res = subprocess.run(cmd, check=False, stdout=subprocess.DEVNULL,
                         stderr=subprocess.PIPE)
    if check and res.returncode != 0:
        raise RuntimeError(f"`{' '.join(cmd)}` failed: "
                           f"{res.stderr.decode(errors='replace').strip()}")
    return res.returncode


def _mask_to_prefix(mask: str) -> int:
    """Dotted netmask ("255.255.255.0") or bare prefix length ("24") -> prefix.

    Some gateways send ``SUBNETMASK: 24`` (a bare integer); counting bits in
    ``int("24")`` would wrongly yield /2, so a bare 0-32 integer is returned
    as-is. Anything unparseable (or a non-contiguous mask) falls back to a
    safe /32 host route rather than guessing a wider prefix.
    """
    mask = (mask or "").strip()
    if "." not in mask:
        try:
            prefix = int(mask)
        except ValueError:
            return 32
        return prefix if 0 <= prefix <= 32 else 32
    try:
        ipaddress.IPv4Address(mask)  # validate octets/ranges
        return ipaddress.IPv4Network(f"0.0.0.0/{mask}").prefixlen
    except ValueError:
        return 32


RESOLV_BAK = C.RESOLV_CONF + ".h3c-svpn.bak"


def _resolv_realpath() -> str:
    """Resolve /etc/resolv.conf through symlinks.

    On systemd-resolved systems it is a symlink (usually to
    ../run/systemd/resolve/stub-resolv.conf). os.replace() would swap the
    *symlink* for a regular file, permanently breaking resolved management;
    writing to the resolved target keeps the link intact.
    """
    return os.path.realpath(C.RESOLV_CONF)


@dataclass
class VirtualNIC:
    name_template: str = C.IFNAME_TEMPLATE
    _fd: int = -1
    ifname: str = ""
    _dns_changed: bool = False
    # routes we added, as (family-prefix-args, full spec) so cleanup deletes
    # exactly what was added (a bare `ip route del <net>` could hit a same-
    # prefix route owned by something else).
    _added_routes: list[tuple[list[str], list[str]]] = field(default_factory=list)
    _opened: bool = False

    # -- device ------------------------------------------------------------
    def open(self) -> int:
        """Create the TUN device and return its fd (also a select()able)."""
        self._fd = os.open(C.TUN_DEVICE, os.O_RDWR)
        flags = C.IFF_TUN | C.IFF_NO_PI
        # struct ifreq is 40 bytes on 64-bit; zero-pad the whole thing
        # (matches the client's memset(&ifr,0,sizeof)) instead of relying on
        # CPython copying a short immutable buffer.
        ifr = struct.pack("16sH", self.name_template.encode("ascii"),
                          flags).ljust(40, b"\x00")
        res = fcntl.ioctl(self._fd, C.TUNSETIFF, ifr)
        self.ifname = res[:16].split(b"\x00", 1)[0].decode("ascii")
        self._opened = True
        return self._fd

    @property
    def fd(self) -> int:
        return self._fd

    # -- addressing --------------------------------------------------------
    def configure(self, cfg: NetworkConfig, server_ip: Optional[str] = None,
                  split_tunnel: bool = False) -> None:
        """Program address, routes and DNS.

        ``server_ip`` is the gateway's own IP: in full-tunnel mode it MUST keep
        bypassing the tunnel (via the original default gateway) or the encrypted
        TLS connection would route into itself and deadlock.
        """
        if not self.ifname:
            raise RuntimeError("device not open")
        if not cfg.ipaddress:
            raise ValueError("VirtualNIC requires an IPv4 address")
        prefix = cfg.prefixlength or (str(_mask_to_prefix(cfg.subnetmask))
                                      if cfg.subnetmask else "32")
        _ip("addr", "flush", "dev", self.ifname, check=False)
        _ip("addr", "add", f"{cfg.ipaddress}/{prefix}", "dev", self.ifname)
        _ip("link", "set", "dev", self.ifname, "up")
        if cfg.ipv6address:
            # PREFIXLENGTH refers to IPv4; the IPv6 prefix length rides on the
            # address itself ("<addr>/<len>") when the gateway sends it.
            addr, _, plen = cfg.ipv6address.partition("/")
            v6p = plen.strip() or "64"
            _ip("-6", "addr", "add", f"{addr.strip()}/{v6p}",
                "dev", self.ifname, check=False)

        self._program_routes(cfg, server_ip, split_tunnel)
        self._program_dns(cfg)

    def _add_route(self, family6: bool, *args: str) -> None:
        pre = ["-6"] if family6 else []
        if _ip(*pre, "route", "add", *args, check=False) == 0:
            self._added_routes.append((pre, list(args)))

    def _program_routes(self, cfg: NetworkConfig, server_ip: Optional[str],
                        split_tunnel: bool = False) -> None:
        orig_gw = _original_default_gw()

        # A gateway that sends an explicit "0.0.0.0/0" (or "::/0") inside
        # ROUTES means full tunnel even though cfg.routes is non-empty — unless
        # the user asked for split tunnel, in which case the explicit default
        # is dropped like any other non-split route (only the remaining pushed
        # subnets go through the TUN). Full tunnel (implicit or explicit) must
        # get the gateway bypass below, or the tunnel's own TLS traffic routes
        # into the TUN and deadlocks.
        v4_routes, v6_routes = [], []
        explicit_v4_default = explicit_v6_default = False
        for r in cfg.routes:
            net = _normalize_cidr(r)
            if not net:
                continue
            if net == "0.0.0.0/0":
                explicit_v4_default = True
            else:
                v4_routes.append(net)
        for r in cfg.ipv6routes:
            net = _normalize_cidr(r)
            if not net:
                continue
            if net == "::/0":
                explicit_v6_default = True
            else:
                v6_routes.append(net)

        full_tunnel = (not split_tunnel
                       and ((cfg.default_gateway and not cfg.routes)
                            or explicit_v4_default))
        if full_tunnel and (not server_ip or not orig_gw):
            # Without a bypass route for the gateway's own IP the encrypted
            # connection would route into the TUN and hang the tunnel.
            raise RuntimeError(
                "full-tunnel mode needs the original default gateway and the "
                "server IP to keep the tunnel's own traffic off the TUN; "
                "got gateway=%r server_ip=%r" % (orig_gw, server_ip))

        # 1) keep the gateway IP and explicit exclusions OFF the tunnel.
        bypass = list(cfg.exclude_routes)
        if full_tunnel and server_ip:
            bypass.append(f"{server_ip}/32")
        for r in bypass:
            net = _normalize_cidr(r)
            if not net:
                continue
            if orig_gw:
                self._add_route(False, net, "via", orig_gw)
            # else: best effort — without a known gateway we cannot carve out.

        # 2) IPv4 tunnel routes.
        if full_tunnel:
            for net in ("0.0.0.0/1", "128.0.0.0/1"):  # split-default
                self._add_route(False, net, "dev", self.ifname)
        for net in v4_routes:
            self._add_route(False, net, "dev", self.ifname)

        # 3) IPv6 routes (tracked for cleanup; full-tunnel split if needed).
        #    Split mode suppresses the implicit/explicit IPv6 default too.
        v6_full = (not split_tunnel
                   and ((cfg.ipv6address and cfg.default_gateway
                         and not cfg.ipv6routes)
                        or explicit_v6_default))
        if cfg.ipv6address and v6_full:
            for net in ("::/1", "8000::/1"):
                self._add_route(True, net, "dev", self.ifname)
        for net in v6_routes:
            self._add_route(True, net, "dev", self.ifname)

    def _program_dns(self, cfg: NetworkConfig) -> None:
        # Only IP literals belong in resolv.conf; hostnames (a gateway bug)
        # would leave the client with a broken resolver.
        servers = []
        for s in list(cfg.dns) + list(cfg.ipv6dns):
            try:
                ipaddress.ip_address(s.strip())
            except ValueError:
                continue
            servers.append(s.strip())
        if not servers:
            return
        resolv = _resolv_realpath()
        # Idempotent + crash-safe: if a previous run left our marker / a backup,
        # restore the real original first so we never capture our own file.
        self._restore_dns_if_stale()
        try:
            with open(resolv, "rb") as f:
                original = f.read()
        except OSError:
            original = b""
        try:
            with open(RESOLV_BAK, "wb") as bak:  # on-disk backup survives a crash
                bak.write(original)
        except OSError as exc:
            # Can't back up safely -> don't touch resolv.conf, but say so:
            # the user would otherwise see "dns=..." in the connect line and
            # wonder why names don't resolve.
            sys.stderr.write(f"[!] could not back up {resolv} ({exc}); leaving "
                             "DNS unchanged — is /etc read-only or immutable?\n")
            return
        body = "\n".join(
            [C.RESOLV_MARKER] + [f"nameserver {s}" for s in servers]) + "\n"
        _atomic_write(resolv, body.encode("utf-8"))
        self._dns_changed = True

    def _restore_dns_if_stale(self) -> None:
        resolv = _resolv_realpath()
        try:
            with open(resolv, "rb") as f:
                cur = f.read()
        except OSError:
            return
        if C.RESOLV_MARKER.encode() in cur and os.path.exists(RESOLV_BAK):
            try:
                with open(RESOLV_BAK, "rb") as f:
                    _atomic_write(resolv, f.read())
            except OSError:
                pass

    # -- teardown ----------------------------------------------------------
    def close(self) -> None:
        for pre, args in reversed(self._added_routes):
            _ip(*pre, "route", "del", *args, check=False)
        self._added_routes.clear()
        if self._dns_changed:
            try:
                if os.path.exists(RESOLV_BAK):
                    with open(RESOLV_BAK, "rb") as f:
                        _atomic_write(_resolv_realpath(), f.read())
                    os.unlink(RESOLV_BAK)
            except OSError:
                pass
            self._dns_changed = False
        if self._fd >= 0:
            try:
                os.close(self._fd)
            except OSError:
                pass
            self._fd = -1
        self._opened = False

    def __enter__(self) -> "VirtualNIC":
        self.open()
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def _normalize_cidr(route: str) -> str:
    """Accept ``ip``, ``ip/len`` or ``ip mask``; return ``ip/len`` or "".

    Gateway-supplied strings are validated with ``ipaddress`` so `ip route`
    keywords (``default``, ``throw``, ``unreachable``...) or malformed input
    can never be smuggled into the route table, and garbage masks don't
    silently become host routes.
    """
    route = route.strip()
    if not route:
        return ""
    try:
        parts = route.split()
        if len(parts) == 2:  # "ip mask"
            ipaddress.IPv4Address(parts[1])
            prefix = _mask_to_prefix(parts[1])
            net = ipaddress.ip_network(f"{parts[0]}/{prefix}", strict=False)
        elif "/" in route:
            net = ipaddress.ip_network(route, strict=False)
        elif ":" in route:  # bare IPv6 host route
            net = ipaddress.ip_network(f"{route}/128", strict=False)
        else:
            net = ipaddress.ip_network(f"{route}/32", strict=False)
    except ValueError:
        return ""
    return str(net)


def _original_default_gw() -> str:
    """The IPv4 default gateway BEFORE we touch routing (so the tunnel's own
    traffic and excluded networks keep using the physical path)."""
    try:
        res = subprocess.run(["ip", "route", "show", "default"], check=False,
                             capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return ""
    parts = res.stdout.split()
    for idx, tok in enumerate(parts):
        if tok == "via" and idx + 1 < len(parts):
            return parts[idx + 1]
    return ""


def _atomic_write(path: str, data: bytes) -> None:
    """Write ``data`` to ``path`` atomically (O_EXCL tmp + os.replace)."""
    import tempfile
    dirname = os.path.dirname(path) or "."
    fd, tmp = tempfile.mkstemp(dir=dirname, prefix=".h3c-tmp.")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def have_root() -> bool:
    return os.geteuid() == 0


def have_ip_cmd() -> bool:
    return shutil.which("ip") is not None
