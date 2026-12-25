# -*- coding: utf-8 -*-
"""烽火 Pro 平台（/fh_tool/api，MAC 派生 AES）离线自测，不联网。"""
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ontkit import fiberhome_pro

MAC = "AA:BB:CC:DD:EE:FF"
MAC12 = "AABBCCDDEEFF"
# openssl enc -aes-128-cbc -K 366531... -iv 3131... 对
# {"index":"1","func":"GetAdminAccount"} 的输出
CIPHERTEXT = "88xRx0f1WMTkJ+2VZCEh8wmdj9YraRqqzW4cMamqa93kLUaJnqfW9kGJKTaQIefr"


class MacAndKeyTests(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(fiberhome_pro.normalize_mac("aa:bb:cc:dd:ee:ff"), MAC12)
        self.assertEqual(fiberhome_pro.normalize_mac("AA-BB-CC-DD-EE-FF"), MAC12)

    def test_bad_mac_raises(self):
        with self.assertRaises(ValueError):
            fiberhome_pro.normalize_mac("AA:BB:CC")

    def test_derive_vector(self):
        key, iv = fiberhome_pro.derive(MAC12)
        self.assertEqual(key, b"6e1136e3ac9d1607")
        self.assertEqual(iv, b"11660a4d60930c4a")


class AesTests(unittest.TestCase):
    def test_encrypt_matches_openssl(self):
        key, iv = fiberhome_pro.derive(MAC12)
        payload = {"index": "1", "func": "GetAdminAccount"}
        self.assertEqual(fiberhome_pro.encrypt_payload(payload, key, iv), CIPHERTEXT)

    def test_roundtrip(self):
        key, iv = fiberhome_pro.derive(MAC12)
        payload = {"index": "1", "func": "GetAdminAccount"}
        text = fiberhome_pro.encrypt_payload(payload, key, iv)
        self.assertEqual(json.loads(fiberhome_pro.decrypt_body(text, key, iv)), payload)


class FakeHttp:
    def __init__(self, reply=""):
        self.reply = reply
        self.posted = []

    def post(self, path, body, raw=False, ctype=None):
        self.posted.append((path, body, ctype))
        return self.reply, 200


class RpcTests(unittest.TestCase):
    def test_rpc_posts_encrypted_and_decrypts(self):
        key, iv = fiberhome_pro.derive(MAC12)
        reply = fiberhome_pro.encrypt_payload(
            {"index": "1", "result": 0, "adminname": "CUAdmin",
             "adminpwd": "secret"}, key, iv)
        fake = FakeHttp(reply)
        fh = fiberhome_pro.FiberHomePro("192.0.2.1")
        fh.http = fake
        got = fh.rpc(MAC, "GetAdminAccount")
        self.assertEqual(got["adminpwd"], "secret")
        path, body, ctype = fake.posted[0]
        self.assertEqual(path, "/fh_tool/api")
        self.assertEqual(ctype, "text/plain")
        plain = json.loads(fiberhome_pro.decrypt_body(body, key, iv))
        self.assertEqual(plain, {"index": "1", "func": "GetAdminAccount"})

    def test_rpc_appends_extra_params(self):
        key, iv = fiberhome_pro.derive(MAC12)
        fake = FakeHttp(fiberhome_pro.encrypt_payload({"result": 0}, key, iv))
        fh = fiberhome_pro.FiberHomePro("192.0.2.1")
        fh.http = fake
        fh.rpc(MAC, "TelnetEnable", telnet="1")
        plain = json.loads(fiberhome_pro.decrypt_body(fake.posted[0][1], key, iv))
        self.assertEqual(plain, {"index": "1", "func": "TelnetEnable", "telnet": "1"})

    def test_rpc_bad_mac_returns_empty(self):
        fh = fiberhome_pro.FiberHomePro("192.0.2.1")
        fh.http = FakeHttp("")
        self.assertEqual(fh.rpc("AA:BB", "GetDevInfo"), {})


class RpcFakeHttp:
    """按请求里的 func 返回预置 JSON（AES 用测试 MAC 派生）。"""

    def __init__(self, replies):
        self.replies = replies
        self.calls = []

    def post(self, path, body, raw=False, ctype=None):
        key, iv = fiberhome_pro.derive(MAC12)
        req = json.loads(fiberhome_pro.decrypt_body(body, key, iv))
        self.calls.append(req)
        reply = self.replies.get(req.get("func"), {})
        return fiberhome_pro.encrypt_payload(reply, key, iv), 200


REPLIES = {
    "GetDevInfo": {"model": "HG5585F-C", "softwareversion": "V03.00.M0000"},
    "GetAdminAccount": {"index": "1", "result": 0,
                        "adminname": "CUAdmin", "adminpwd": "pw123"},
    "GetTelnetInfo": {"index": "1", "info1": "", "info4": "su-pw", "result": 0},
    "TelnetEnable": {"index": "1", "result": 0},
}


class ExtractTests(unittest.TestCase):
    def _make(self, replies=None):
        fake = RpcFakeHttp(REPLIES if replies is None else replies)
        fh = fiberhome_pro.FiberHomePro("192.0.2.1")
        fh.http = fake
        return fh, fake

    def test_extract_reads_admin_password(self):
        fh, _fake = self._make()
        with mock.patch.object(fiberhome_pro, "FiberHomePro", lambda *a, **k: fh):
            res = fiberhome_pro.extract("192.0.2.1", MAC12)
        self.assertTrue(res["ok"])
        self.assertEqual(res["adminname"], "CUAdmin")
        self.assertEqual(res["adminpwd"], "pw123")
        self.assertEqual(res["device"]["model"], "HG5585F-C")
        self.assertEqual(res["telnet"]["info4"], "su-pw")

    def test_no_admin_password(self):
        replies = dict(REPLIES)
        replies["GetAdminAccount"] = {"adminname": "CUAdmin", "adminpwd": ""}
        fh, _fake = self._make(replies)
        with mock.patch.object(fiberhome_pro, "FiberHomePro", lambda *a, **k: fh):
            res = fiberhome_pro.extract("192.0.2.1", MAC12)
        self.assertFalse(res["ok"])
        self.assertEqual(res["reason"], "no_admin_password")

    def test_rpc_failure(self):
        fh, _fake = self._make({})
        with mock.patch.object(fiberhome_pro, "FiberHomePro", lambda *a, **k: fh):
            res = fiberhome_pro.extract("192.0.2.1", MAC12)
        self.assertFalse(res["ok"])
        self.assertEqual(res["reason"], "rpc_failed")

    def test_enable_telnet_enables_then_restores(self):
        fh, fake = self._make()
        with mock.patch.object(fiberhome_pro, "FiberHomePro", lambda *a, **k: fh):
            res = fiberhome_pro.extract("192.0.2.1", MAC12, enable_telnet=True)
        self.assertTrue(res["ok"])
        enables = [c for c in fake.calls if c["func"] == "TelnetEnable"]
        self.assertEqual([c.get("telnet") for c in enables], ["1", "0"])

    def test_no_restore_keeps_telnet(self):
        fh, fake = self._make()
        with mock.patch.object(fiberhome_pro, "FiberHomePro", lambda *a, **k: fh):
            fiberhome_pro.extract("192.0.2.1", MAC12,
                                  enable_telnet=True, restore=False)
        enables = [c for c in fake.calls if c["func"] == "TelnetEnable"]
        self.assertEqual([c.get("telnet") for c in enables], ["1"])


class ProbeTests(unittest.TestCase):
    def test_probe_session_requires_sessionid(self):
        with mock.patch.object(fiberhome_pro, "Http") as http:
            http.return_value.get.return_value = (
                json.dumps({"sessionid": "abc"}), 200)
            self.assertTrue(fiberhome_pro.probe_session("192.0.2.1", 80))

    def test_probe_session_404(self):
        with mock.patch.object(fiberhome_pro, "Http") as http:
            http.return_value.get.return_value = ("<html>403</html>", 403)
            self.assertFalse(fiberhome_pro.probe_session("192.0.2.1", 80))


class DetectFamilyTests(unittest.TestCase):
    def test_detect_fiberhome_pro(self):
        import ung220z
        with mock.patch.object(ung220z, "probe_port",
                               side_effect=lambda ip, p, t=8: p == 80), \
             mock.patch.object(ung220z, "http_get",
                               return_value="<html>中国联通智能网关</html>"), \
             mock.patch("ontkit.tewa.probe_status", return_value=False), \
             mock.patch("ontkit.fiberhome_cu.probe_ajax",
                        return_value=(False, "", "")), \
             mock.patch("ontkit.fiberhome_pro.probe_session", return_value=True):
            fam, detail = ung220z.detect_family("192.0.2.1")
        self.assertEqual(fam, "fiberhome_pro")
        self.assertIn("Pro", detail)


if __name__ == "__main__":
    unittest.main()
