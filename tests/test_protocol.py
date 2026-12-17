"""XML builders/parsers + hardened parsing (protocol.py, safexml.py)."""
import pytest
from h3csvpn.protocol import build_login_xml, parse_gatewayinfo, parse_login_result
from h3csvpn.safexml import fromstring


def test_login_xml_field_order_and_escaping():
    xml = build_login_xml(username="a</username><evil>1", password="p&<w>",
                          vld_code="AB12")
    order = ["<username>", "<password>", "<vldCode>", "<language>",
             "<OS>", "<macAddress>", "<supportChallengePwd>", "<private>"]
    positions = [xml.index(tag) for tag in order]
    assert positions == sorted(positions)
    assert "<evil>" not in xml and "&lt;/username&gt;" in xml
    assert "p&amp;&lt;w&gt;" in xml


def test_parse_gatewayinfo_new_layout():
    xml = """<data><gatewayinfo>
      <auth><supportPassword>true</supportPassword>
            <supportvldimg>true</supportvldimg></auth>
      <url><login>/x/login.cgi</login><vldimg>/x/vld.cgi</vldimg>
           <logout>/x/logout.cgi</logout></url>
    </gatewayinfo></data>"""
    gi = parse_gatewayinfo(xml)
    assert gi.support_vldimg and gi.login_url == "/x/login.cgi"
    assert gi.vldimg_url == "/x/vld.cgi" and gi.logout_url == "/x/logout.cgi"


def test_parse_login_result_success_challenge_failed():
    ok = parse_login_result("<data><result>Success</result></data>")
    assert ok.is_success and not ok.is_challenge
    ch = parse_login_result("<data><result>Challenge</result><type>SMS</type></data>")
    assert ch.is_challenge and ch.ctype == "SMS"
    bad = parse_login_result(
        "<data><result>Failed</result><replyMessage>no</replyMessage></data>")
    assert not bad.is_success and bad.reply_message == "no"


def test_safexml_rejects_doctype_entity():
    doc = ('<?xml version="1.0"?><!DOCTYPE data [<!ENTITY e "boom">]>'
           "<data>&e;</data>")
    # defusedxml raises its own (ValueError) errors; the stdlib fallback
    # raises UnsafeXMLError(ValueError). Either way it must not parse.
    with pytest.raises((ValueError, SyntaxError)):
        fromstring(doc)


def test_parse_old_user_ids():
    from h3csvpn.session import _parse_old_user_ids
    js = 'var arrOldUserInfo=new Array("12345","678");'
    assert _parse_old_user_ids(js) == ["12345", "678"]
    assert _parse_old_user_ids("var arrOldUserInfo=new Array(12345);") == ["12345"]
    assert _parse_old_user_ids("var arrOldUserInfo=new Array();") == []
    assert _parse_old_user_ids("<html>error page</html>") == []
    assert _parse_old_user_ids("") == []


def test_kick_old_wiring(monkeypatch):
    """_kick_old fetches olduser_info, then kicks the first reported id —
    and never raises when the gateway misbehaves."""
    from h3csvpn import session as S

    class FakeResp:
        def __init__(self, text):
            self.text = text

    class FakeConn:
        def __init__(self, fail=False):
            self.paths = []
            self.fail = fail

        def get(self, path, **kw):
            self.paths.append(path)
            if self.fail:
                raise OSError("boom")
            if "olduser_info" in path:
                return FakeResp('var arrOldUserInfo=new Array("42");')
            return FakeResp("")

    gw = S.P.GatewayInfo()
    sess = S.SslVpnSession(S.Credentials("alice", "pw", ""),
                           S.Options(host="gw.example.com"), log=lambda m: None)
    conn = FakeConn()
    sess._kick_old(conn, gw)
    assert len(conn.paths) == 2
    assert "OldUserID=42" in conn.paths[1] and "NewUserID=42" in conn.paths[1]
    assert "IsKick=1" in conn.paths[1]

    # Gateway failure is swallowed (best-effort), empty array = no kick call.
    sess._kick_old(FakeConn(fail=True), gw)
    empty = FakeConn()
    empty.get = lambda path, **kw: (empty.paths.append(path),
                                    FakeResp("var arrOldUserInfo=new Array();"))[1]
    sess._kick_old(empty, gw)
    assert empty.paths == [S.C.PATH_OLDUSER]


def test_changepwd_prompt_uses_getpass(monkeypatch):
    import getpass
    import h3csvpn.session as S
    seen = {}

    def fake_getpass(prompt=""):
        seen["p"] = prompt
        return "new-secret"

    monkeypatch.setattr(getpass, "getpass", fake_getpass)
    def fail_input(prompt=""):
        raise AssertionError("echoed input used for a password prompt")

    monkeypatch.setattr("builtins.input", fail_input)
    assert S.Prompter().challenge_code("CHANGEPWD", "expired") == "new-secret"
    assert "password" in seen["p"].lower()


def test_safexml_parses_plain_document():
    root = fromstring("<data><result>Success</result></data>")
    assert root.findtext("result") == "Success"
