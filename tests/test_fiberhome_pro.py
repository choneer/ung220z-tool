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

DEV = {"index": "1", "result": 0, "model": "HG5585F-C",
       "softwareversion": "V03.00.M0000"}
ADMIN = {"index": "1", "result": 0, "adminname": "CUAdmin", "adminpwd": "pw123"}
TEL = {"index": "1", "result": 0, "info4": "su-pw"}
REPLIES = {"GetDevInfo": DEV, "GetAdminAccount": ADMIN, "GetTelnetInfo": TEL,
           "TelnetEnable": {"index": "1", "result": 0}}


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
    def __init__(self, reply="", status=200):
        self.reply = reply
        self.status = status
        self.posted = []

    def post(self, path, body, raw=False, ctype=None):
        self.posted.append((path, body, ctype))
        return self.reply, self.status


class RpcTests(unittest.TestCase):
    def _fh(self, reply="", status=200):
        fh = fiberhome_pro.FiberHomePro("192.0.2.1")
        fh.http = FakeHttp(reply, status)
        return fh

    def test_rpc_posts_encrypted_and_decrypts(self):
        key, iv = fiberhome_pro.derive(MAC12)
        reply = fiberhome_pro.encrypt_payload(
            {"index": "1", "result": 0, "adminname": "CUAdmin",
             "adminpwd": "secret"}, key, iv)
        fh = self._fh(reply)
        got = fh.rpc(MAC, "GetAdminAccount")
        self.assertEqual(got["adminpwd"], "secret")
        path, body, ctype = fh.http.posted[0]
        self.assertEqual(path, "/fh_tool/api")
        self.assertEqual(ctype, "text/plain")
        plain = json.loads(fiberhome_pro.decrypt_body(body, key, iv))
        self.assertEqual(plain, {"index": "1", "func": "GetAdminAccount"})

    def test_rpc_appends_extra_params(self):
        key, iv = fiberhome_pro.derive(MAC12)
        fh = self._fh(fiberhome_pro.encrypt_payload({"result": 0}, key, iv))
        fh.rpc(MAC, "TelnetEnable", telnet="1")
        plain = json.loads(fiberhome_pro.decrypt_body(fh.http.posted[0][1], key, iv))
        self.assertEqual(plain, {"index": "1", "func": "TelnetEnable", "telnet": "1"})

    def test_bad_mac_reason(self):
        fh = fiberhome_pro.FiberHomePro("192.0.2.1")
        with self.assertRaises(fiberhome_pro.RpcError) as cm:
            fh.rpc("AA:BB", "GetDevInfo")
        self.assertEqual(cm.exception.reason, "bad_mac")

    def test_http_403_reason(self):
        fh = self._fh("", 403)
        with self.assertRaises(fiberhome_pro.RpcError) as cm:
            fh.rpc(MAC, "GetDevInfo")
        self.assertEqual(cm.exception.reason, "http_403")

    def test_result_nonzero_reason(self):
        key, iv = fiberhome_pro.derive(MAC12)
        fh = self._fh(fiberhome_pro.encrypt_payload({"result": -1}, key, iv))
        with self.assertRaises(fiberhome_pro.RpcError) as cm:
            fh.rpc(MAC, "GetDevInfo")
        self.assertEqual(cm.exception.reason, "rpc_result_nonzero")

    def test_decrypt_failed_reason(self):
        fh = self._fh("AAAA")
        with self.assertRaises(fiberhome_pro.RpcError) as cm:
            fh.rpc(MAC, "GetDevInfo")
        self.assertEqual(cm.exception.reason, "decrypt_failed")

    def test_network_error_reason(self):
        class BoomHttp:
            def post(self, *a, **k):
                raise OSError("boom")
        fh = fiberhome_pro.FiberHomePro("192.0.2.1")
        fh.http = BoomHttp()
        with self.assertRaises(fiberhome_pro.RpcError) as cm:
            fh.rpc(MAC, "GetDevInfo")
        self.assertEqual(cm.exception.reason, "network_error")

    def test_timeout_reason(self):
        class TimeoutHttp:
            def post(self, *a, **k):
                raise TimeoutError("timed out")
        fh = fiberhome_pro.FiberHomePro("192.0.2.1")
        fh.http = TimeoutHttp()
        with self.assertRaises(fiberhome_pro.RpcError) as cm:
            fh.rpc(MAC, "GetDevInfo")
        self.assertEqual(cm.exception.reason, "timeout")


class RpcFakeHttp:
    """按请求里的 func 返回预置 JSON（AES 用测试 MAC 派生）。

    replies: func -> dict（或 ("status", code) 模拟 HTTP 错误）
    state:   dict，TelnetEnable 会改 state["open"]（模拟 23 端口状态）
    """

    def __init__(self, replies, state=None):
        self.replies = replies
        self.state = state
        self.calls = []

    def post(self, path, body, raw=False, ctype=None):
        key, iv = fiberhome_pro.derive(MAC12)
        req = json.loads(fiberhome_pro.decrypt_body(body, key, iv))
        self.calls.append(req)
        reply = self.replies.get(req.get("func"), {})
        if (req.get("func") == "TelnetEnable" and self.state is not None
                and isinstance(reply, dict) and str(reply.get("result")) == "0"):
            self.state["open"] = req.get("telnet") == "1"
        if isinstance(reply, tuple):
            return "", reply[1]
        return fiberhome_pro.encrypt_payload(reply, key, iv), 200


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

    def test_get_admin_http_403_reason(self):
        replies = dict(REPLIES)
        replies["GetAdminAccount"] = ("status", 403)
        fh, _fake = self._make(replies)
        with mock.patch.object(fiberhome_pro, "FiberHomePro", lambda *a, **k: fh):
            res = fiberhome_pro.extract("192.0.2.1", MAC12)
        self.assertFalse(res["ok"])
        self.assertEqual(res["reason"], "http_403")

    def test_get_admin_result_nonzero_reason(self):
        replies = dict(REPLIES)
        replies["GetAdminAccount"] = {"result": -1}
        fh, _fake = self._make(replies)
        with mock.patch.object(fiberhome_pro, "FiberHomePro", lambda *a, **k: fh):
            res = fiberhome_pro.extract("192.0.2.1", MAC12)
        self.assertEqual(res["reason"], "rpc_result_nonzero")

    def test_dev_info_failure_reason(self):
        fh, _fake = self._make({"GetDevInfo": ("status", 500)})
        with mock.patch.object(fiberhome_pro, "FiberHomePro", lambda *a, **k: fh):
            res = fiberhome_pro.extract("192.0.2.1", MAC12)
        self.assertFalse(res["ok"])
        self.assertEqual(res["reason"], "http_500")

    def test_telnet_info_failure_is_not_fatal(self):
        replies = dict(REPLIES)
        replies["GetTelnetInfo"] = ("status", 403)
        fh, _fake = self._make(replies)
        with mock.patch.object(fiberhome_pro, "FiberHomePro", lambda *a, **k: fh):
            res = fiberhome_pro.extract("192.0.2.1", MAC12)
        self.assertTrue(res["ok"])
        self.assertEqual(res["telnet_error"], "http_403")


class TelnetStateTests(unittest.TestCase):
    def _extract(self, replies, initial_open, **kwargs):
        state = {"open": initial_open}
        fake = RpcFakeHttp(replies, state)
        fh = fiberhome_pro.FiberHomePro("192.0.2.1")
        fh.http = fake
        with mock.patch.object(fiberhome_pro, "FiberHomePro", lambda *a, **k: fh), \
             mock.patch.object(fiberhome_pro, "_port_open",
                               side_effect=lambda h, p, t: state["open"]), \
             mock.patch.object(fiberhome_pro.time, "sleep", lambda *a: None):
            res = fiberhome_pro.extract("192.0.2.1", MAC12, enable_telnet=True, **kwargs)
        return res, fake, state

    @staticmethod
    def _enable_calls(fake):
        return [c.get("telnet") for c in fake.calls if c["func"] == "TelnetEnable"]

    def test_closed_enables_then_restores(self):
        res, fake, state = self._extract(REPLIES, False)
        self.assertTrue(res["ok"])
        self.assertEqual(self._enable_calls(fake), ["1", "0"])
        self.assertEqual(res["telnet_state_before"], "closed")
        self.assertEqual(res["telnet_state_after"], "closed")
        self.assertEqual(res["telnet_enable"]["result"], 0)
        self.assertEqual(res["telnet_disable"]["result"], 0)
        self.assertFalse(state["open"])

    def test_open_is_left_open_without_telnet_rpc(self):
        res, fake, state = self._extract(REPLIES, True)
        self.assertEqual(self._enable_calls(fake), [])
        self.assertEqual(res["telnet_state_before"], "open")
        self.assertEqual(res["telnet_state_after"], "open")
        self.assertIn("telnet_note", res)
        self.assertTrue(state["open"])

    def test_enable_failure_does_not_call_disable(self):
        replies = dict(REPLIES)
        replies["TelnetEnable"] = {"result": -1}
        res, fake, state = self._extract(replies, False)
        self.assertEqual(self._enable_calls(fake), ["1"])
        self.assertEqual(res["telnet_enable_error"], "rpc_result_nonzero")
        self.assertNotIn("telnet_disable", res)
        self.assertFalse(state["open"])

    def test_no_restore_keeps_open(self):
        res, fake, state = self._extract(REPLIES, False, restore=False)
        self.assertEqual(self._enable_calls(fake), ["1"])
        self.assertEqual(res["telnet_state_after"], "open")
        self.assertTrue(state["open"])

    def test_enable_rpc_http_error(self):
        replies = dict(REPLIES)
        replies["TelnetEnable"] = ("status", 403)
        res, fake, state = self._extract(replies, False)
        self.assertEqual(res["telnet_enable_error"], "http_403")
        self.assertEqual(self._enable_calls(fake), ["1"])
        self.assertFalse(state["open"])


class ProbeTests(unittest.TestCase):
    def test_probe_hit(self):
        with mock.patch.object(fiberhome_pro, "Http") as http:
            http.return_value.get.return_value = (
                json.dumps({"sessionid": "abc"}), 200)
            self.assertEqual(fiberhome_pro.probe_session_status("192.0.2.1", 80), "hit")

    def test_probe_miss(self):
        with mock.patch.object(fiberhome_pro, "Http") as http:
            http.return_value.get.return_value = ("<html>403</html>", 403)
            self.assertEqual(fiberhome_pro.probe_session_status("192.0.2.1", 80), "miss")

    def test_probe_rate_limited_retries_then_hit(self):
        with mock.patch.object(fiberhome_pro, "Http") as http, \
             mock.patch.object(fiberhome_pro.time, "sleep", lambda *a: None):
            http.return_value.get.side_effect = [
                ("", 204), (json.dumps({"sessionid": "abc"}), 200)]
            self.assertEqual(fiberhome_pro.probe_session_status("192.0.2.1", 80), "hit")

    def test_probe_rate_limited_gives_up(self):
        with mock.patch.object(fiberhome_pro, "Http") as http, \
             mock.patch.object(fiberhome_pro.time, "sleep", lambda *a: None):
            http.return_value.get.side_effect = [("", 204)] * 5
            self.assertEqual(fiberhome_pro.probe_session_status("192.0.2.1", 80),
                             "rate_limited")


class DetectFamilyTests(unittest.TestCase):
    def _detect(self, port_open, session_status):
        import ung220z
        with mock.patch.object(ung220z, "probe_port",
                               side_effect=lambda ip, p, t=8: p == port_open), \
             mock.patch.object(ung220z, "http_get",
                               return_value="<html>中国联通智能网关</html>"), \
             mock.patch("ontkit.tewa.probe_status", return_value=False), \
             mock.patch("ontkit.fiberhome_cu.probe_ajax",
                        return_value=(False, "", "")), \
             mock.patch("ontkit.fiberhome_pro.probe_session_status",
                        return_value=session_status), \
             mock.patch("ontkit.scty.probe_http", return_value=False):
            return ung220z.detect_family("192.0.2.1")

    def test_detect_fiberhome_pro_on_80(self):
        fam, _detail, port = self._detect(80, "hit")
        self.assertEqual(fam, "fiberhome_pro")
        self.assertEqual(port, 80)

    def test_detect_fiberhome_pro_on_8080(self):
        fam, _detail, port = self._detect(8080, "hit")
        self.assertEqual(fam, "fiberhome_pro")
        self.assertEqual(port, 8080)

    def test_rate_limited_is_not_silently_miss(self):
        fam, detail, port = self._detect(80, "rate_limited")
        self.assertEqual(fam, "unknown")
        self.assertIsNone(port)
        self.assertIn("限流", detail)


class NeighbourMacTests(unittest.TestCase):
    """从本机邻居表读设备 MAC 的解析。"""

    def test_parse_ip_neigh(self):
        text = ("192.168.1.1 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE\n"
                "192.168.1.20 dev eth0 lladdr 00:11:22:33:44:55 STALE\n")
        self.assertEqual(
            fiberhome_pro.parse_neighbour_mac(text, "192.168.1.1"),
            "AA:BB:CC:DD:EE:FF")

    def test_parse_bsd_arp(self):
        text = "? (192.168.1.1) at aa:bb:cc:dd:ee:ff on en0 ifscope [ethernet]\n"
        self.assertEqual(
            fiberhome_pro.parse_neighbour_mac(text, "192.168.1.1"),
            "AA:BB:CC:DD:EE:FF")

    def test_parse_windows_arp_with_dashes(self):
        text = ("Interface: 192.168.31.245 --- 0x9\n"
                "  Internet Address      Physical Address      Type\n"
                "  192.168.1.1           aa-bb-cc-dd-ee-ff     dynamic\n")
        self.assertEqual(
            fiberhome_pro.parse_neighbour_mac(text, "192.168.1.1"),
            "AA:BB:CC:DD:EE:FF")

    def test_windows_arp_full_table(self):
        text = ("Interface: 192.168.31.245 --- 0x9\n"
                "  Internet Address      Physical Address      Type\n"
                "  192.168.31.1          00-e0-b4-1b-ef-84     dynamic\n"
                "  192.168.1.1           aa-bb-cc-dd-ee-ff     dynamic\n")
        self.assertEqual(
            fiberhome_pro.parse_neighbour_mac(text, "192.168.1.1"),
            "AA:BB:CC:DD:EE:FF")

    def test_no_match_for_other_host(self):
        text = "192.168.31.1 dev eth0 lladdr 00:e0:b4:1b:ef:84 REACHABLE\n"
        self.assertEqual(fiberhome_pro.parse_neighbour_mac(text, "192.168.1.1"), "")

    def test_does_not_match_longer_ip(self):
        """192.168.1.1 不能误配到 192.168.1.10 上。"""
        text = ("192.168.1.10 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE\n"
                "192.168.1.1 dev eth0 lladdr 11:22:33:44:55:66 REACHABLE\n")
        self.assertEqual(
            fiberhome_pro.parse_neighbour_mac(text, "192.168.1.1"),
            "11:22:33:44:55:66")

    def test_discover_mac_uses_neighbour_table(self):
        proc = mock.Mock()
        proc.stdout = b"192.168.1.1 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE\n"
        with mock.patch.object(fiberhome_pro.subprocess, "run",
                               return_value=proc) as run:
            mac = fiberhome_pro.discover_mac("192.168.1.1")
        self.assertEqual(mac, "AA:BB:CC:DD:EE:FF")
        self.assertTrue(run.called)

    def test_discover_mac_returns_empty_when_absent(self):
        proc = mock.Mock()
        proc.stdout = b"192.168.31.1 dev eth0 lladdr 00:e0:b4:1b:ef:84 REACHABLE\n"
        with mock.patch.object(fiberhome_pro.subprocess, "run",
                               return_value=proc):
            self.assertEqual(fiberhome_pro.discover_mac("192.168.1.1"), "")

    def test_discover_mac_survives_missing_command(self):
        with mock.patch.object(fiberhome_pro.subprocess, "run",
                               side_effect=OSError("no such command")):
            self.assertEqual(fiberhome_pro.discover_mac("192.168.1.1"), "")


class MacCandidateTests(unittest.TestCase):
    def test_candidates_include_plus_and_minus_one(self):
        self.assertEqual(fiberhome_pro.mac_candidates("AABBCCDDEEFF"),
                         ["AABBCCDDEEFF", "AABBCCDDEF00", "AABBCCDDEEFE"])

    def test_candidates_of_invalid_mac(self):
        self.assertEqual(fiberhome_pro.mac_candidates("nope"), ["nope"])

    def test_candidates_do_not_underflow(self):
        self.assertEqual(fiberhome_pro.mac_candidates("000000000000"),
                         ["000000000000", "000000000001"])


class StrictKeyFakeHttp:
    """只有用指定 MAC 派生的密钥加密才认，否则回 403（模拟设备解不开）。"""

    def __init__(self, replies, good_mac):
        self.replies = replies
        self.good_mac = good_mac.upper()
        self.keys = [fiberhome_pro.derive(self.good_mac)]

    def post(self, path, body, raw=False, ctype=None):
        for key, iv in self.keys:
            try:
                req = json.loads(fiberhome_pro.decrypt_body(body, key, iv))
            except Exception:
                continue
            reply = self.replies.get(req.get("func"), {})
            return fiberhome_pro.encrypt_payload(reply, key, iv), 200
        return "", 403


class ExtractMacFallbackTests(unittest.TestCase):
    """标签 MAC 与 br0 差 1 时应自动换 MAC 重试。"""

    def test_falls_back_to_plus_one_mac(self):
        # 设备实际用的是 AABBCCDDEF00（= 标签 MAC +1）
        fake = StrictKeyFakeHttp(REPLIES, "AABBCCDDEF00")
        fh = fiberhome_pro.FiberHomePro("192.0.2.1")
        fh.http = fake
        with mock.patch.object(fiberhome_pro, "FiberHomePro", lambda *a, **k: fh):
            res = fiberhome_pro.extract("192.0.2.1", MAC12)
        self.assertTrue(res["ok"])
        self.assertEqual(res["mac_used"], "AABBCCDDEF00")
        self.assertEqual(res["adminpwd"], "pw123")

    def test_reports_failure_when_no_candidate_works(self):
        fake = StrictKeyFakeHttp(REPLIES, "001122334455")
        fh = fiberhome_pro.FiberHomePro("192.0.2.1")
        fh.http = fake
        with mock.patch.object(fiberhome_pro, "FiberHomePro", lambda *a, **k: fh):
            res = fiberhome_pro.extract("192.0.2.1", MAC12)
        self.assertFalse(res["ok"])
        self.assertEqual(res["reason"], "http_403")

    def test_wrong_mac_reason_is_preserved(self):
        """非密钥类失败（如 500）不触发换 MAC 重试。"""
        fh = fiberhome_pro.FiberHomePro("192.0.2.1")
        fh.http = RpcFakeHttp({"GetDevInfo": ("status", 500)})
        with mock.patch.object(fiberhome_pro, "FiberHomePro", lambda *a, **k: fh):
            res = fiberhome_pro.extract("192.0.2.1", MAC12)
        self.assertEqual(res["reason"], "http_500")
        self.assertEqual(len(fh.http.calls), 1)


if __name__ == "__main__":
    unittest.main()
