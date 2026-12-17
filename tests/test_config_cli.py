"""Settings store robustness + gateway-string parsing (config.py, cli.py)."""
import json

import pytest
from h3csvpn.cli import _split_host
from h3csvpn.config import Settings


@pytest.fixture
def config_home(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    path = tmp_path / "h3csvpn" / "config.json"
    path.parent.mkdir(parents=True)
    return path


@pytest.mark.parametrize("content", [
    "not json at all",
    "[1, 2, 3]",            # valid JSON, wrong type — used to crash load()
    '"just a string"',
    "42",
    "null",
])
def test_settings_load_survives_malformed_file(config_home, content):
    config_home.write_text(content)
    s = Settings.load()  # must fall back to defaults, not raise
    assert s.auto_captcha is True and s.captcha_retries == 8


def test_settings_load_coerces_and_ignores_unknown(config_home):
    config_home.write_text(json.dumps({
        "auto_captcha": "no", "captcha_retries": "3",
        "show_captcha": 0, "surprise": True}))
    s = Settings.load()
    assert s.auto_captcha is False
    assert s.captcha_retries == 3
    assert s.show_captcha is False


def test_settings_roundtrip(config_home):
    Settings(auto_captcha=False, captcha_retries=5, show_captcha=False).save()
    s = Settings.load()
    assert (s.auto_captcha, s.captcha_retries, s.show_captcha) == (False, 5, False)


@pytest.mark.parametrize("gateway,expected", [
    ("vpn.example.com", ("vpn.example.com", 443)),
    ("vpn.example.com:8443", ("vpn.example.com", 8443)),
    ("10.0.0.1:443", ("10.0.0.1", 443)),
    ("[2001:db8::1]:8443", ("2001:db8::1", 8443)),
    ("[2001:db8::1]", ("2001:db8::1", 443)),
    ("https://vpn.example.com", ("vpn.example.com", 443)),
    ("https://vpn.example.com:8443/x", ("vpn.example.com", 8443)),
])
def test_split_host_valid(gateway, expected):
    assert _split_host(gateway, 443) == expected


@pytest.mark.parametrize("gateway", [
    "", ":443", "gw:", "gw:abc", "gw:0", "gw:65536", "gw:-1",
    "gw :443", "gw:443 ", "gw\r\nInjected: 1", "[::1", "[::1]x",
    "https://gw:99999/",
])
def test_split_host_invalid(gateway):
    with pytest.raises(ValueError):
        _split_host(gateway, 443)


def test_split_host_default_port_validated():
    with pytest.raises(ValueError):
        _split_host("gw", 70000)
    assert _split_host("gw", 8443) == ("gw", 8443)


def test_cli_open_tunnel_valueerror_is_clean_exit3(monkeypatch):
    """A FrameDecoder-cap ValueError from open_tunnel() must be reported as
    '[x] tunnel setup failed' (exit 3), not escape as a traceback."""
    import h3csvpn.cli as cli

    class FakeSession:
        def __init__(self, *a, **kw):
            pass

        def authenticate(self):
            pass

        def open_tunnel(self):
            raise ValueError("tunnel frame buffer exceeds cap 1048576 bytes")

        def logout(self):
            pass

    monkeypatch.setattr(cli, "SslVpnSession", FakeSession)
    monkeypatch.setenv("H3C_SVPN_PASSWORD", "pw")
    rc = cli.main(["gw.example.com:443", "-u", "alice"])
    assert rc == 3
