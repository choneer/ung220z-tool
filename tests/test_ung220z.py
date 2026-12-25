import types
import unittest
from unittest.mock import patch

import ung220z


class EnableTelnetTimeoutTests(unittest.TestCase):
    def test_enable_telnet_accepts_and_forwards_timeout(self):
        seen_timeouts = []

        def fake_http_get(url, timeout=8):
            seen_timeouts.append(timeout)
            return "TelnetSet Success!"

        with patch.object(ung220z, "http_get", side_effect=fake_http_get):
            ok = ung220z.enable_telnet(
                "192.0.2.1", "user", "pass", open_browser=False, timeout=12.5
            )

        self.assertTrue(ok)
        self.assertEqual(seen_timeouts, [12.5])

    def test_enable_telnet_default_timeout(self):
        seen_timeouts = []

        def fake_http_get(url, timeout=8):
            seen_timeouts.append(timeout)
            return "TelnetSet Success!"

        with patch.object(ung220z, "http_get", side_effect=fake_http_get):
            ok = ung220z.enable_telnet(
                "192.0.2.1", "user", "pass", open_browser=False
            )

        self.assertTrue(ok)
        self.assertEqual(seen_timeouts, [8])


class RunHuaweiTests(unittest.TestCase):
    def test_try_defaults_without_creds_skips_login(self):
        from ontkit import huawei

        calls = {"login": 0, "defaults": 0}

        class Fake:
            def __init__(self, *a, **k):
                pass

            def fingerprint(self):
                pass

            def detect_entry(self, user=None):
                return "/", "user"

            def login(self, *a):
                calls["login"] += 1
                return "bad"

            def try_default_accounts(self):
                calls["defaults"] += 1
                return None

        args = types.SimpleNamespace(user=None, password=None, try_defaults=True)
        with patch.object(huawei, "HuaweiWeb", Fake), \
             patch.object(ung220z, "_huawei_native_port", return_value=80):
            rc = ung220z.run_huawei("192.0.2.1", args)

        self.assertEqual(rc, 4)
        self.assertEqual(calls["login"], 0, "空账号不应发登录请求")
        self.assertEqual(calls["defaults"], 1)


if __name__ == "__main__":
    unittest.main()


class HuaweiNativePortTests(unittest.TestCase):
    """issue #64：e8-c 原生界面在 8080，80 只是电信 LuCI 门户。"""

    def test_returns_8080_only_with_hex_token_and_luci_portal(self):
        with patch.object(ung220z, "probe_port", return_value=True), \
             patch.object(ung220z, "http_post",
                          return_value=(200, "4f1e900a" * 5)):
            self.assertEqual(ung220z._huawei_native_port("192.0.2.1"), 8080)

    def test_returns_80_when_8080_closed(self):
        with patch.object(ung220z, "probe_port", return_value=False):
            self.assertEqual(ung220z._huawei_native_port("192.0.2.1"), 80)

    def test_returns_80_when_token_endpoint_not_hex(self):
        with patch.object(ung220z, "probe_port", return_value=True), \
             patch.object(ung220z, "http_post", return_value=(404, "not found")):
            self.assertEqual(ung220z._huawei_native_port("192.0.2.1"), 80)


class DetectFamilyTests(unittest.TestCase):
    def test_sha256_login_is_flagged(self):
        with patch.object(ung220z, "probe_port",
                          side_effect=lambda ip, p, t=8: p == 80), \
             patch.object(ung220z, "http_get",
                          return_value="getpage.gch sha256.min.js"):
            fam, detail, _port = ung220z.detect_family("192.0.2.1")
        self.assertEqual(fam, "zte")
        self.assertIn("SHA256", detail)

    def test_cu_ajax_family(self):
        with patch.object(ung220z, "probe_port",
                          side_effect=lambda ip, p, t=8: p == 80), \
             patch.object(ung220z, "http_get",
                          return_value="<html>中国联通智能网关</html>"), \
             patch("ontkit.tewa.probe_status", return_value=False), \
             patch("ontkit.fiberhome_cu.probe_ajax",
                   return_value=(True, "HG6142A-C", "S1")):
            fam, detail, _port = ung220z.detect_family("192.0.2.1")
        self.assertEqual(fam, "fiberhome_cu")
        self.assertIn("HG6142A-C", detail)


class TewaFamilyTests(unittest.TestCase):
    def test_tewa_hgs_family(self):
        with patch.object(ung220z, "probe_port",
                          side_effect=lambda ip, p, t=8: p == 80), \
             patch.object(ung220z, "http_get", return_value="<html>hgs</html>"), \
             patch("ontkit.tewa.probe_status", return_value=True):
            fam, detail, _port = ung220z.detect_family("192.0.2.1")
        self.assertEqual(fam, "tewa")
        self.assertIn("HGS", detail)


class SctyFamilyTests(unittest.TestCase):
    def test_scty_family_reports_hit_port(self):
        with patch.object(ung220z, "probe_port",
                          side_effect=lambda ip, p, t=8: p == 8080), \
             patch.object(ung220z, "http_get",
                          return_value="<html>login.cgi</html>"), \
             patch("ontkit.fiberhome_pro.probe_session_status",
                   return_value="miss"), \
             patch("ontkit.scty.probe_http", return_value=True):
            fam, detail, port = ung220z.detect_family("192.0.2.1")
        self.assertEqual(fam, "scty")
        self.assertEqual(port, 8080)
        self.assertIn("SCTY", detail)
