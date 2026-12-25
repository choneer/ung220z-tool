# -*- coding: utf-8 -*-
"""天邑 SCTY 电信博通（TEWA-768G/708E）离线自测，不联网。"""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ontkit import scty


class TestSuCandidates(unittest.TestCase):
    def test_vector_from_post(self):
        self.assertEqual(
            scty.su_candidates("AA:BB:CC:DD:EE:FF"),
            ("rDsKyJgd", "qhwntTQw", "aBCxUEZS"))

    def test_vector_from_708e(self):
        self.assertEqual(
            scty.su_candidates("24:8b:e0:58:ec:48"),
            ("cbVSrDME", "RFhJqhfG", "CMSVaBbJ"))

    def test_bad_mac(self):
        self.assertEqual(scty.su_candidates("xx"), ())
        self.assertEqual(scty.su_candidates(""), ())


# ── 测试用 LZW 编码器：按解码器同一码宽时间线写 MSB-first 位流 ──
def _pack_codes(codes):
    out = bytearray()
    buf = 0
    nbits = 0

    def emit(code, width):
        nonlocal buf, nbits
        buf = (buf << width) | code
        nbits += width
        while nbits >= 8:
            nbits -= 8
            out.append((buf >> nbits) & 0xFF)

    width, next_code, prev = 9, 258, False
    for code in codes:
        emit(code, width)
        if code == 256:
            width, next_code, prev = 9, 258, False
            continue
        if code == 257:
            break
        if prev:
            next_code += 1
            if next_code + 1 >= (1 << width) and width < 16:
                width += 1
        prev = True
    if nbits:
        out.append((buf << (8 - nbits)) & 0xFF)
    return bytes(out)


def lzw_encode(data):
    table = {bytes([i]): i for i in range(256)}
    next_code = 258
    codes = [256]
    w = b""
    for ch in data:
        c = bytes([ch])
        if not w:
            w = c
            continue
        wc = w + c
        if wc in table:
            w = wc
        else:
            codes.append(table[w])
            if next_code < 65536:
                table[wc] = next_code
                next_code += 1
            w = c
    if w:
        codes.append(table[w])
    codes.append(257)
    return _pack_codes(codes)


class TestLzw(unittest.TestCase):
    def test_roundtrip_small(self):
        data = b"<?xml version=\"1.0\"?><DslCpeConfig>hello hello hello</DslCpeConfig>"
        self.assertEqual(scty.lzw_decode(lzw_encode(data)), data)

    def test_roundtrip_width_growth(self):
        data = (b"<?xml version=\"1.0\"?><DslCpeConfig>" +
                b"<Item>abcdefghijklmnopqrstuvwxyz0123456789</Item>" * 80 +
                b"</DslCpeConfig>")
        enc = lzw_encode(data)
        self.assertEqual(scty.lzw_decode(enc), data)

    def test_decode_psi_container(self):
        xml = b"<?xml version=\"1.0\"?><DslCpeConfig version=\"3.0\">" \
              b"<X_CT-COM_TeleComAccount><Password>Abc&#37;123</Password>" \
              b"</X_CT-COM_TeleComAccount></DslCpeConfig>"
        payload = lzw_encode(xml)
        header = b"<compressed alg=lzw len=%d>" % len(payload)
        blob = header.ljust(40, b"\0") + b"<crc=0x12345678>".ljust(20, b"\0") + payload
        self.assertEqual(scty.decode_psi(blob), xml.decode())

    def test_decode_psi_plain_and_bad(self):
        self.assertEqual(scty.decode_psi(b"junk<?xml version='1.0'?>x"),
                         "<?xml version='1.0'?>x")
        with self.assertRaises(ValueError):
            scty.decode_psi(b"not psi")


SAMPLE_XML = '''<?xml version="1.0"?>
<DslCpeConfig version="3.0"><InternetGatewayDevice>
<DeviceInfo>
<X_CT-COM_MACAddress>18:AA:CA:01:02:03</X_CT-COM_MACAddress>
<X_CT-COM_TeleComAccount><Password>Xk7#mQ2&#37;zR9</Password></X_CT-COM_TeleComAccount>
<X_CT-COM_ServiceManage>
  <TelnetUserName>telnetadmin</TelnetUserName><TelnetPassword>telnetadmin</TelnetPassword>
  <FtpUserName>useradmin</FtpUserName><FtpPassword>ftp&#64;x</FtpPassword>
</X_CT-COM_ServiceManage>
<X_BROADCOM_COM_LoginCfg><UserPassword>YWJjZA==</UserPassword></X_BROADCOM_COM_LoginCfg>
</DeviceInfo>
<WANConnectionDevice><WANPPPConnection>
  <Name>1_TR069_R_VID_46</Name><Username>u1</Username><Password>cGFzcw==</Password>
  <ConnectionType>IP_Routed</ConnectionType>
</WANPPPConnection></WANConnectionDevice>
<LANDevice><WLANConfiguration><PreSharedKey>wifiKey123</PreSharedKey></WLANConfiguration></LANDevice>
<ManagementServer><URL>http://acs.example.com</URL></ManagementServer>
</InternetGatewayDevice></DslCpeConfig>'''


class TestParsePsi(unittest.TestCase):
    def test_fields(self):
        info = scty.parse_psi(SAMPLE_XML)
        self.assertEqual(info["mac"], "18:AA:CA:01:02:03")
        self.assertEqual(info["super_user"], "telecomadmin")
        self.assertEqual(info["super_password"], "Xk7#mQ2%zR9")
        self.assertEqual(info["telnet_user"], "telnetadmin")
        self.assertEqual(info["telnet_password"], "telnetadmin")
        self.assertEqual(info["ftp_password"], "ftp@x")
        self.assertEqual(info["local_login"], "abcd")
        self.assertEqual(info["pppoe"][0]["user"], "u1")
        self.assertEqual(info["pppoe"][0]["password"], "pass")
        self.assertEqual(info["pppoe"][0]["connection_type"], "IP_Routed")
        self.assertEqual(info["wifi"], ["wifiKey123"])
        self.assertEqual(info["acs_url"], "http://acs.example.com")

    def test_missing_password_is_honest(self):
        info = scty.parse_psi("<DslCpeConfig></DslCpeConfig>")
        self.assertEqual(info["super_password"], "")
        self.assertEqual(info["mac"], "")


class TestLoginUrls(unittest.TestCase):
    def test_escaping(self):
        self.assertEqual(
            scty.build_get_login_path("telecomadmin", "Xk7#mQ2%zR9"),
            "/login.cgi?username=telecomadmin&psd=Xk7%23mQ2%25zR9")


class FakeSctyDevice:
    """模拟 768G（GET 登录）或 708E（POST 登录）的 8080 会话。"""

    def __init__(self, mode):
        self.mode = mode
        self.logged = False

    def get(self, path, raw=False):
        if path.startswith("/login.cgi?"):
            ok = (self.mode == "get" and "username=telecomadmin" in path
                  and "psd=Good%23pw%25" in path)
            if ok:
                self.logged = True
                body = "<script>parent.location='http://192.168.1.1:8080/main.html'</script>"
            else:
                body = "<html>login page</html>"
            return (body.encode() if raw else body), 200
        if path == "/MU_User_Management.html":
            if self.logged:
                body = "<html>" + ("x" * 1200) + " telecomadmin ...</html>"
            else:
                body = "<html>please login</html>"
            return (body.encode() if raw else body), 200
        return (b"" if raw else ""), 404

    def post_form(self, path, data):
        if path == "/login.cgi":
            ok = (self.mode == "post" and data.get("username") == "telecomadmin"
                  and data.get("password") == "Good#pw%" and "save" in data)
            if ok:
                self.logged = True
                return "welcome", 200
            return "login page", 200
        return "", 404


class TestVerifySuper(unittest.TestCase):
    def test_get_mode_768g(self):
        web = scty.SctyWeb("192.168.1.1", http=FakeSctyDevice("get"))
        self.assertEqual(web.verify_super("Good#pw%"), "get")

    def test_post_mode_708e(self):
        web = scty.SctyWeb("192.168.1.1", http=FakeSctyDevice("post"))
        self.assertEqual(web.verify_super("Good#pw%"), "post")

    def test_wrong_password(self):
        web = scty.SctyWeb("192.168.1.1", http=FakeSctyDevice("get"))
        self.assertIsNone(web.verify_super("wrong"))
        self.assertIsNone(web.verify_super(""))


class TestTelnetApi(unittest.TestCase):
    class FakeHttp:
        def __init__(self, status=200, body=b""):
            self.status, self.body = status, body

        def get(self, path, raw=False):
            return self.body, self.status

    def test_disable_403_is_false(self):
        web = scty.SctyWeb("192.0.2.1", http=self.FakeHttp(403, b"denied"))
        self.assertFalse(web.disable_telnet())

    def test_disable_success(self):
        web = scty.SctyWeb("192.0.2.1", http=self.FakeHttp(200, b"SUCCESS"))
        self.assertTrue(web.disable_telnet())

    def test_disable_error_body_is_false(self):
        web = scty.SctyWeb("192.0.2.1", http=self.FakeHttp(200, b"<html>login</html>"))
        self.assertFalse(web.disable_telnet())


class TestProbeHttp(unittest.TestCase):
    def test_non_8080_port_supported(self):
        with mock.patch.object(scty, "Http") as http:
            http.return_value.get.return_value = ("<html>ty_httpd login.cgi</html>", 200)
            self.assertTrue(scty.probe_http("192.0.2.1", 9000))

    def test_luci_page_rejected(self):
        with mock.patch.object(scty, "Http") as http:
            http.return_value.get.return_value = ("<html>cgi-bin/luci login.cgi</html>", 200)
            self.assertFalse(scty.probe_http("192.0.2.1", 80))


class TestTelnetCloseConfirm(unittest.TestCase):
    def test_wait_closed_retries_until_closed(self):
        with mock.patch.object(scty, "_tcp_open",
                               side_effect=[True, True, False]), \
             mock.patch.object(scty.time, "sleep", lambda *a: None):
            self.assertTrue(scty._wait_telnet_closed("192.0.2.1", 23, attempts=3))

    def test_wait_closed_false_when_still_open(self):
        with mock.patch.object(scty, "_tcp_open", return_value=True), \
             mock.patch.object(scty.time, "sleep", lambda *a: None):
            self.assertFalse(scty._wait_telnet_closed("192.0.2.1", 23, attempts=2))


if __name__ == "__main__":
    unittest.main()
