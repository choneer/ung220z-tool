# -*- coding: utf-8 -*-
"""命令行入口：probe / zte / huawei。"""
import argparse
import getpass
import json
import os
import re
import socket
import sys
import time

from .core import Http, Telnet, log


def tcp_open(host, port, timeout=2):
    s = socket.socket()
    s.settimeout(timeout)
    try:
        s.connect((host, port))
        return True
    except Exception:
        return False
    finally:
        s.close()


# ─────────────────────────── probe ───────────────────────────
def cmd_probe(a):
    log("INFO", "探测 %s" % a.host)
    found = []
    for port in (80, 8080, 443):
        if tcp_open(a.host, port):
            found.append(port)
            log("PROBE", "端口 %d 开放" % port)
    if not found:
        log("WARN", "80/8080/443 均不可达，检查网线或 IP")
        return 2

    verdict = []
    fh_pro_port = None
    scty_port = None
    for port in [p for p in found if p != 443]:
        try:
            scheme = "http"
            base = "%s://%s:%d" % (scheme, a.host, port)
            h = Http(base)
            body, st = h.get("/")
        except Exception as e:
            log("WARN", "%d 端口 HTTP 异常：%s" % (port, e))
            continue
        title = re.search(r"<title>([^<]*)</title>", body, re.I)
        log("HTTP", ":%d → %d  title=%s  size=%d" % (port, st, title.group(1) if title else "-", len(body)))
        low = body.lower()
        if "getpage.gch" in low or "frm_logintoken" in low:
            verdict.append("zte(.gch)")
            log("DATA", "  特征：中兴 .gch 框架")
        if "ssmp" in low or "cu.html" in low or "getrandcount" in low:
            verdict.append("huawei(ssmp)")
            log("DATA", "  特征：华为 ssmp / 联通 CU 登录页")
        # 天邑 SCTY 电信博通（TEWA-768G/708E）：ty_httpd 首页特征（任意被探测端口）
        try:
            from . import scty as _scty
            if _scty.probe_http(a.host, port, timeout=5):
                verdict.append("scty")
                if scty_port is None:
                    scty_port = port
                log("DATA", "  特征：天邑 SCTY 电信博通（ty_httpd / login.cgi）")
        except Exception:
            pass
        if "unionman" in low:
            verdict.append("unionman")
        if "fiberhome" in low or "fhdata" in low:
            verdict.append("fiberhome")
            log("DATA", "  特征：烽火（页面自带 fiberhome/fhdata 字样）")
        elif ("get_factory_mode" in low or "login_cm.html" in low
              or "util_global_vars.js" in low):
            verdict.append("fiberhome")
            log("DATA", "  特征：烽火 thttpd + cgi-bin/ajax 框架（首页只有 get_factory_mode 跳转）")
        if "cgi-bin/luci" in low or "luci-static" in low:
            verdict.append("luci")
            log("DATA", "  特征：LuCI（电信天翼网关常见，原生界面多在 8080）")
        if "mini web server" in low and "zte" in low:
            verdict.append("zte(mini)")
            log("DATA", "  特征：中兴 Mini web server（可能无 telnet.gch）")
        if "boaform" in low or "webcmcc" in low:
            hit = False
            try:
                import ung953h1
                hit = ung953h1.probe(a.host, timeout=5)
            except Exception:
                pass
            if hit:
                verdict.append("hsan")
                log("DATA", "  特征：九联 HSAN webcmcc（web_gen_dh_key.cgi 返回 auc_private）")
            else:
                log("DATA", "  页面含 boaform/webcmcc 字样，但 web_gen_dh_key.cgi 无 auc_private，"
                            "不是 HSAN（issue #66 的误判）")
        # 天邑 TEWA / 移动 HGS：GET /getLogStatus 返回 login/isAdmin 字段
        if port == 80:
            try:
                from . import tewa
                if tewa.probe_status(a.host, 80):
                    verdict.append("tewa")
                    log("DATA", "  特征：天邑 TEWA / 移动 HGS（/getObjs、/getLogStatus）")
            except Exception:
                pass

        # 烽火联通 CU 平台：/cgi-bin/ajax?ajaxmethod=get_login_user 返回 sessionid + ModelName
        if port == 80:
            try:
                from . import fiberhome_cu
                hit, model, _sid = fiberhome_cu.probe_ajax(a.host, 80)
                if hit:
                    verdict.append("fiberhome-cu")
                    log("DATA", "  特征：烽火联通 CU 平台（/cgi-bin/ajax，ModelName=%s）"
                        % (model or "?"))
            except Exception:
                pass

        # 烽火 Pro 平台（/fh_api + /fh_tool/api）：get_refresh_sessionid 免认证返回 sessionid
        if port in (80, 8080):
            try:
                from . import fiberhome_pro
                pst = fiberhome_pro.probe_session_status(a.host, port)
                if pst == "hit":
                    verdict.append("fiberhome-pro")
                    if fh_pro_port is None:
                        fh_pro_port = port
                    log("DATA", "  特征：烽火 Pro 平台（/fh_api/tmp/FHNCAPIS，免认证 get_refresh_sessionid）")
                elif pst == "rate_limited":
                    log("WARN", "  烽火 Pro 探测被限流（HTTP 204/429），本次未确认；稍后重试")
            except ImportError as e:
                # 以前这里是 except Exception: pass，缺包时烽火 Pro 设备会被
                # 静默判成「未匹配到已知框架」，看着像设备不支持，其实是自己缺依赖
                log("WARN", "  烽火 Pro 探测跳过：缺少依赖（%s）" % e)
            except Exception as e:
                log("DEBUG", "  烽火 Pro 探测异常：%s" % e)

        try:
            wf, wst = h.post("/webFac", "SendSq.gch", raw=False)
            wf = (wf or "").strip()
            # 有些固件的 8080 上是通用 JSON 服务（Jetty 等），对任意路径都回 200
            # + no_cmd_match，不能据此判定成 webFac 协议。
            if wf == "no_cmd_match" or wf.startswith("no_cmd"):
                log("DATA", "  /webFac → %s（通用 JSON 应答，非 webFac 协议）" % wst)
            else:
                log("DATA", "  /webFac → %s" % wst)
                if wst in (200, 400):
                    verdict.append("zte-factory")
        except Exception:
            pass

    family = "unknown"
    # 烽火的页面特征比「8080 上有 JSON 服务」这类弱信号可靠，优先判烽火
    if "fiberhome-cu" in verdict:
        family = "fiberhome_cu"      # 注意：不能用子串匹配，否则会被算成 fiberhome
    elif "fiberhome-pro" in verdict:
        family = "fiberhome_pro"
    elif any("fiberhome" in v for v in verdict):
        family = "fiberhome"
    elif any("zte" in v for v in verdict):
        family = "zte"
    elif any("huawei" in v for v in verdict):
        family = "huawei"
    elif any("hsan" in v for v in verdict):
        family = "hsan"
    elif any(v == "scty" for v in verdict):
        family = "scty"
    elif any(v == "tewa" for v in verdict):
        family = "tewa"
    log("INFO", "判定家族：%s" % family)

    _e8c_cache = {}

    def _e8c_token():
        """8080 是否为华为 e8-c 原生界面（/asp/GetRandCount.asp 返回十六进制 token）。"""
        if "v" in _e8c_cache:
            return _e8c_cache["v"]
        hit = False
        if 8080 in found:
            try:
                from . import huawei
                hw = huawei.HuaweiWeb(a.host, 8080)
                body, st = hw.http.post("/asp/GetRandCount.asp", b"")
                tok = re.sub(r"\s+", "", (body or "").lstrip("\ufeff"))
                hit = st == 200 and bool(re.fullmatch(r"[0-9A-Fa-f]{8,256}", tok or ""))
            except Exception:
                hit = False
        _e8c_cache["v"] = hit
        return hit

    if "scty" in verdict:
        port_opt = " --http-port %d" % scty_port if scty_port not in (None, 8080) else ""
        log("HINT", "天邑 SCTY 电信博通（TEWA-768G / 708E 等，ty_httpd）：")
        log("HINT", "  确认直连 192.168.1.x、关掉代理 TUN，再执行：")
        log("HINT", "  python3 -m ontkit scty -H %s%s" % (a.host, port_opt))
        return 0
    if "tewa" in verdict:
        log("HINT", "天邑 TEWA / 移动 HGS 平台：先在浏览器用贴纸账号登录，")
        log("HINT", "  F12 → Application/存储 → Cookies → 复制 token，然后：")
        log("HINT", "  python3 -m ontkit tewa -H %s --token <token> --enable-telnet" % a.host)
        return 0
    if "hsan" in verdict:
        log("HINT", "九联 HSAN webcmcc：")
        log("HINT", "  python3 ung953h1.py -i %s" % a.host)
        return 0
    if "fiberhome-cu" in verdict:
        log("HINT", "这是烽火联通 CU 平台（/cgi-bin/ajax 后端），与 telnetenable.cgi 那套不同：")
        log("HINT", "  python3 -m ontkit fiberhome-cu -H %s -u user -P '贴纸密码'" % a.host)
        return 0
    if "fiberhome-pro" in verdict:
        port_opt = " -p %d" % fh_pro_port if fh_pro_port not in (None, 80) else ""
        log("HINT", "这是烽火 Pro 平台（/fh_api + /fh_tool/api，如 HG5585F-C）：")
        log("HINT", "  python3 -m ontkit fiberhome-pro -H %s -m <MAC>%s" % (a.host, port_opt))
        return 0
    if "luci" in verdict:
        # 80 是电信门户壳时，8080 可能是华为 e8-c（issue #64）
        if _e8c_token():
            log("HINT", "80 是电信门户壳，8080 是华为 e8-c 原生界面（issue #64）：")
            log("HINT", "  python3 -m ontkit huawei -H %s -p 8080 -u useradmin" % a.host)
        else:
            log("HINT", "这是电信天翼网关的 LuCI 界面，中兴原生界面通常在 :8080：")
            log("HINT", "  python3 -m ontkit zte -H %s -p 8080 -u useradmin" % a.host)
        return 0
    if family == "huawei" and _e8c_token():
        log("HINT", "华为 e8-c 原生界面在 8080（issue #64）：")
        log("HINT", "  python3 -m ontkit huawei -H %s -p 8080 -u useradmin" % a.host)
        return 0
    if "zte(mini)" in verdict and family == "unknown":
        log("WARN", "中兴 Mini web server 但没有 .gch 特征，可能是不带 telnet.gch 的定制固件")
    if family == "unknown":
        log("WARN", "未匹配到已知光猫框架：可能是路由器、或非常规定制的固件")
        log("INFO", "可以手工试一遍：python3 -m ontkit zte -H %s -p 8080 --mode factory" % a.host)
    else:
        log("INFO", "下一步：python3 -m ontkit %s -H %s" % (family, a.host))
    return 0


# ─────────────────────────── zte ───────────────────────────
def cmd_zte(a):
    from . import zte_factory, zte_web

    log("INFO", "中兴系流程  目标 %s:%d" % (a.host, a.port))
    if a.mode in ("factory", "both") and a.factory_pass == "nE7jA%5m":
        log("WARN", "正在使用厂商默认工厂口令；若设备已改，请用 --factory-pass 或环境变量 UNG220Z_FACTORY_PASS")

    telnet_user = telnet_pw = None
    if a.mode in ("factory", "both"):
        try:
            f = zte_factory.Factory(a.host, a.port, a.factory_user, a.factory_pass)
            macs = _local_macs()
            telnet_user, telnet_pw = f.run(macs)
        except Exception as e:
            log("WARN", "工厂模式失败：%s" % e)
            if a.mode == "factory":
                return 3

    if a.mode in ("web", "both"):
        w = zte_web.ZteWeb(a.host, a.port, a.user, a.password)
        if w.login():
            pages = w.pages()
            log("DATA", "枚举页面 %d 个" % len(pages))
            for p in pages[: a.limit or len(pages)]:
                body = w.page(p)
                if body:
                    vals = w.values(body)
                    log("DATA", "%-40s values=%d rows=%d" % (p, len(vals), len(w.rows(body))))

    if telnet_user and a.enable_telnet:
        try:
            zte_factory.enable_permanent_telnet(a.host, telnet_user, telnet_pw, a.telnet_port)
            log("INFO", "已固化 TelnetCfg（重启后仍可用，且不会被 OLT 关闭）")
        except Exception as e:
            log("WARN", "永久 Telnet 失败：%s" % e)

    if a.set_admin and telnet_user:
        user_part, _, pass_part = a.set_admin.partition(":")
        if not user_part or not pass_part:
            log("WARN", "--set-admin 格式应为 USER:PASS")
        else:
            try:
                zte_factory.set_super_admin(a.host, telnet_user, telnet_pw,
                                            user_part, pass_part, a.telnet_port)
            except Exception as e:
                log("WARN", "设置超管失败：%s" % e)

    if telnet_user and a.extract:
        t = Telnet(a.host, a.telnet_port)
        if t.login(telnet_user, [telnet_pw]):
            log("AUTH", "Telnet 登录成功")
            if zte_web.decrypt_config(t):
                zte_web.extract_credentials(t)
            t.close()
        else:
            log("WARN", "Telnet 登录失败")
    return 0


# ─────────────────────────── fiberhome ───────────────────────────
def cmd_fiberhome(a):
    from . import fiberhome

    mac = a.mac
    if not mac:
        mac = input("光猫 MAC（背面标签，如 AA:BB:CC:DD:EE:FF）: ").strip()
    fh = fiberhome.FiberHome(a.host, a.port)
    try:
        name, pwd = fh.run(mac) or (None, None)
    except Exception as e:
        log("WARN", "%s: %s" % (e.__class__.__name__, e))
        return 1
    if pwd:
        log("INFO", "超管账号：%s  密码：%s" % (name or "telecomadmin", pwd))
        return 0
    return 4


# ─────────────────────────── fiberhome-cu ───────────────────────────
def cmd_fiberhome_cu(a):
    """烽火联通 CU 平台（/cgi-bin/ajax 后端，issue #46）。"""
    from . import fiberhome_cu

    password = a.password
    if not password:
        if sys.stdin.isatty():
            password = getpass.getpass("Web 密码: ")
        else:
            password = input("Web 密码: ").rstrip("\r\n")
    c = fiberhome_cu.CuAjax(a.host, a.port)
    try:
        res = c.run(a.user, password)
    except Exception as e:
        log("WARN", "%s: %s" % (e.__class__.__name__, e))
        return 1
    if not res.get("ok"):
        return 4 if res.get("reason") == "login_failed" else 3
    return 0


# ─────────────────────────── scty (天邑 电信博通) ───────────────────────────
def _scty_exit_code(res):
    if res.get("ok"):
        return 0
    reason = res.get("reason", "")
    if reason in ("http_unreachable", "unreachable"):
        return 2
    if reason in ("entelnet_failed", "telnet_login_failed",
                  "telnet_relogin_failed", "telnet_unreachable"):
        return 3
    if reason in ("su_failed", "su_candidates_empty", "super_verify_failed",
                  "no_telecom_password"):
        return 4
    if reason in ("psi_missing", "export_failed", "decode_failed",
                  "pc_ip_unknown", "mac_not_found"):
        return 5
    return 1


def cmd_scty(a):
    """天邑 SCTY 电信博通（TEWA-768G / 708E）：entelnet → su → psi → 超管口令。"""
    from . import scty

    def errlog(tag, msg):
        print("[%s] %-6s %s" % (time.strftime("%H:%M:%S"), tag, msg),
              file=sys.stderr, flush=True)

    res = scty.extract(
        a.host, http_port=a.http_port, telnet_port=a.telnet_port,
        export_method=a.export, pc_ip=a.pc_ip, listen_port=a.listen_port,
        su_wait=a.su_wait, keep_telnet=a.keep_telnet,
        verify=not a.no_verify, timeout=a.timeout,
        log=errlog if a.json else None)

    if a.json:
        print(json.dumps(res, ensure_ascii=False))
    else:
        if res.get("ok"):
            log("DATA", "超管账号 %s / %s" % (res.get("super_user"), res.get("super_password")))
            if res.get("verified"):
                log("DATA", "验证通过（%s 登录 + MU_User_Management.html 含 telecomadmin）"
                    % str(res.get("verify_method") or "").upper())
            elif res.get("verified") is None:
                log("WARN", "已跳过 8080 验证（--no-verify）")
            if res.get("telnet_user") or res.get("telnet_password"):
                log("DATA", "Telnet 账号 %s / %s" % (res.get("telnet_user"), res.get("telnet_password")))
            if res.get("local_login"):
                log("DATA", "本地登录口令 %s" % res.get("local_login"))
            for p in res.get("pppoe") or []:
                log("DATA", "PPPoE %s / %s (%s)" % (p.get("user"), p.get("password"), p.get("connection_type")))
            for i, k in enumerate(res.get("wifi") or []):
                log("DATA", "WiFi 口令[%d] %s" % (i + 1, k))
            if res.get("acs_url"):
                log("DATA", "TR-069 ACS %s" % res.get("acs_url"))
        else:
            log("WARN", "未取到超管口令：%s" % res.get("reason"))
    return _scty_exit_code(res)

# ─────────────────────────── fiberhome-pro ───────────────────────────
def cmd_fiberhome_pro(a):
    """烽火 Pro 平台（/fh_api + /fh_tool/api）：MAC 派生密钥读超管口令。"""
    try:
        from . import fiberhome_pro
    except ImportError as e:
        log("WARN", "缺少依赖，无法处理烽火 Pro 设备：%s" % e)
        return 8

    mac = a.mac
    if not mac:
        mac = fiberhome_pro.discover_mac(a.host)
        if mac:
            log("INFO", "从本机邻居表读出 MAC %s" % mac)
        else:
            mac = input("光猫 MAC（背面标签，如 AA:BB:CC:DD:EE:FF）: ").strip()
    try:
        res = fiberhome_pro.extract(
            a.host, mac, port=a.port, timeout=a.timeout,
            enable_telnet=a.enable_telnet, restore=not a.no_restore)
    except Exception as e:
        log("WARN", "%s: %s" % (e.__class__.__name__, e))
        return 1
    dev = res.get("device") or {}
    if dev:
        log("DATA", "设备 %s  %s  HW %s  SN %s  %s/%s" % (
            dev.get("model") or dev.get("devicetype") or "?",
            dev.get("softwareversion") or "?", dev.get("hardwareversion") or "?",
            dev.get("serialnum") or "?", dev.get("operator_name") or "?",
            dev.get("area_code") or "?"))
    tel = res.get("telnet") or {}
    parts = ["%s=%s" % (k, tel.get(k)) for k in
             ("info1", "info2", "info3", "info4") if tel.get(k)]
    if parts:
        log("DATA", "GetTelnetInfo  " + "  ".join(parts))
    if not res.get("ok"):
        detail = ("（%s）" % res["detail"]) if res.get("detail") else ""
        log("WARN", "未取到超管口令：%s%s" % (res.get("reason") or "unknown", detail))
        reason = res.get("reason") or ""
        if reason == "no_admin_password":
            return 4
        if reason in ("timeout", "network_error"):
            return 2
        return 3
    log("DATA", "超管账号：%s  密码：%s" % (
        res.get("adminname") or "?", res.get("adminpwd")))
    if a.enable_telnet:
        log("DATA", "23 端口：运行前=%s → 运行后=%s" % (
            res.get("telnet_state_before") or "?",
            res.get("telnet_state_after") or "?"))
        if res.get("telnet_note"):
            log("INFO", res["telnet_note"])
        if res.get("telnet_enable") is not None:
            log("DATA", "TelnetEnable(1) → result=%r" % res["telnet_enable"].get("result"))
        if res.get("telnet_enable_error"):
            log("WARN", "TelnetEnable(1) 失败：%s（%s）" % (
                res["telnet_enable_error"], res.get("telnet_enable_detail") or ""))
        if res.get("telnet_enable_observed_open") is False:
            log("WARN", "TelnetEnable(1) 已返回成功，但 23 未观察到开放（可能被过滤）")
        if res.get("telnet_disable") is not None:
            log("DATA", "TelnetEnable(0) → result=%r" % res["telnet_disable"].get("result"))
        if res.get("telnet_disable_error"):
            log("WARN", "TelnetEnable(0) 失败：%s（%s）" % (
                res["telnet_disable_error"], res.get("telnet_disable_detail") or ""))
        if res.get("telnet_enable") is not None:
            if res.get("telnet_state_after") == "open":
                if a.no_restore:
                    log("INFO", "Telnet 保持开启（--no-restore）")
                else:
                    log("WARN", "TelnetEnable(0) 后 23 仍开放，请手动确认")
            elif not a.no_restore and res.get("telnet_state_before") == "closed":
                log("INFO", "已恢复初始状态（23 关闭）")
    return 0


# ─────────────────────────── tewa ───────────────────────────
def cmd_tewa(a):
    """天邑 TEWA / 移动 HGS：getObjs 取 Telnet 凭据 → 开 Telnet → 读 lastgood。"""
    from . import tewa

    token = (a.token or os.environ.get("TEWA_TOKEN", "")).strip()
    if not token:
        log("ERROR", "缺少 token：TEWA/HGS 的登录接口未公开，需先在浏览器登录")
        log("HINT", "F12 → Application/存储 → Cookies → 复制 token 的值，再传给 --token")
        return 1

    res = tewa.extract(
        a.host, token, port=a.port,
        enable_telnet=a.enable_telnet, restore=not a.no_restore,
        telnet_port=a.telnet_port, timeout=a.timeout)
    if res.get("ok"):
        return 0
    reason = res.get("reason", "")
    if reason == "not_logged_in":
        return 4
    if reason in ("telnet_disabled", "telnet_login_failed", "set_telnet_failed"):
        return 3
    return 1


# ─────────────────────────── hg6201t ───────────────────────────
def cmd_hg6201t(a):
    from . import fiberhome_hg6201t

    password = a.password
    if not password:
        if sys.stdin.isatty():
            password = getpass.getpass("useradmin 密码: ")
        else:
            password = input("useradmin 密码: ").rstrip("\r\n")
    fh = fiberhome_hg6201t.HG6201T(a.host, a.port, timeout=a.timeout,
                                   ftp_port=a.ftp_port, telnet_port=a.telnet_port)
    try:
        creds = fh.run(a.user, password, choice=a.backup_choice,
                       enable_telnet=a.enable_telnet)
    except fiberhome_hg6201t.AuthError as e:
        log("WARN", "%s" % e)
        return 4
    except Exception as e:
        log("WARN", "%s: %s" % (e.__class__.__name__, e))
        return 1
    if not creds:
        return 4
    log("DATA", "超管账号 %s / %s" % (creds["super_user"], creds["super_pwd"]))
    log("DATA", "Telnet 账号 %s / %s" % (creds["telnet_user"], creds["telnet_pwd"]))
    return 0


# ─────────────────────────── huawei ───────────────────────────
def cmd_huawei(a):
    from . import huawei

    log("INFO", "华为系流程  目标 %s:%d" % (a.host, a.port))
    w = huawei.HuaweiWeb(a.host, a.port)
    w.fingerprint()
    entry, kind = w.detect_entry(a.user)

    got = None
    if a.user and a.password:
        res = w.login(a.user, a.password, entry)
        if res == "denied_entry":
            other = "/" if entry == "/cu.html" else "/cu.html"
            log("INFO", "该账号不允许从 %s 登录，换 %s 再试一次" % (entry, other))
            res = w.login(a.user, a.password, other)
            if res == "ok":
                entry = other
        if res == "ok":
            got = (a.user, a.password, entry)

    if not got and a.try_defaults:
        got = w.try_default_accounts()
    if not got:
        log("WARN", "Web 未登录成功，后续步骤可能受限")
        log("HINT", "联通系超管入口是 http://%s/cu.html（/ 是普通用户页），默认 CUAdmin/CUAdmin" % a.host)
        log("HINT", "普通账号请显式指定 -u user -P '密码'；默认口令不会自动尝试（避免触发锁定）")
        if not a.password:
            log("HINT", "确认账号后可用 --try-defaults 显式尝试默认口令表")
    else:
        log("DATA", "可用账号 %s / %s（入口 %s）" % got)

    if a.audit:
        _print_audit(w.audit())

    if a.enable_telnet:
        w.enable_telnet()

    if a.mode in ("telnet", "both"):
        t = huawei.telnet_shell(a.host)
        if t:
            log("SHELL", "id → %s" % t.run("id"))
            t.close()
        else:
            log("WARN", "Telnet 未开放或凭据不符")
            print(huawei.SU_HINT)
    return 0


def _print_audit(info):
    log("DATA", "登录状态：%s（入口 %s）" % (
        "已登录" if info.get("authenticated") else "未登录", info.get("entry") or "-"))
    menu = info.get("menu") or []
    log("DATA", "菜单 %d 项" % len(menu))
    for p in info.get("pages") or []:
        log("DATA", "  %-24s %s %6d 字节  控件=%d  %s" % (
            p.get("name", "")[:24], p.get("status", 0), p.get("size", 0),
            p.get("controls", 0), p.get("url", "")))


def _local_macs():
    """尽量拿到本机网卡 MAC；Linux 用 ioctl，其它平台退到 uuid.getnode()。"""
    macs = []
    try:
        import fcntl
        import struct
        for name in ("wlan0", "eth0", "enp0s3", "enp0s8"):
            try:
                sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                info = fcntl.ioctl(sk.fileno(), 0x8927, struct.pack("256s", name.encode()[:15]))
                mac = bytes(info[18:24])
                sk.close()
                if len(mac) == 6 and mac != b"\x00" * 6:
                    macs.append(mac)
            except Exception:
                continue
    except ImportError:
        pass          # Windows / macOS 没有 fcntl
    if not macs and sys.platform == "win32":
        try:
            import subprocess
            out = subprocess.check_output(["getmac", "/fo", "csv", "/nh"], text=True, stderr=subprocess.DEVNULL)
            for m in re.findall(r"([0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){5})", out):
                b = bytes.fromhex(m.replace("-", ""))
                if b != b"\x00" * 6 and b not in macs:
                    macs.append(b)
        except Exception:
            pass
    if not macs:
        try:
            import uuid
            node = uuid.getnode()
            mac = node.to_bytes(6, "big")
            if mac != b"\x00" * 6:
                macs.append(mac)
                log("WARN", "未能枚举网卡，使用 uuid.getnode() 猜测 MAC（可能不是面对光猫的网卡）")
        except Exception:
            pass
    return macs or [bytes.fromhex("000729553557")]


# ─────────────────────────── main ───────────────────────────
def main(argv=None):
    ap = argparse.ArgumentParser(prog="ontkit", description="多厂商光猫安全自查工具")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("probe", help="识别设备固件家族")
    p.add_argument("-H", "--host", required=True)
    p.set_defaults(func=cmd_probe)

    z = sub.add_parser("zte", help="中兴系：开 Telnet / 抓配置 / 提凭据")
    z.add_argument("-H", "--host", required=True)
    z.add_argument("-p", "--port", type=int, default=8080)
    z.add_argument("-u", "--user", default="user", help="Web 普通账号")
    z.add_argument("-P", "--password", default="", help="Web 密码")
    z.add_argument("--factory-user",
                   default=os.environ.get("UNG220Z_FACTORY_USER", "telecomadmin"),
                   help="工厂模式账号（默认 telecomadmin，可用 UNG220Z_FACTORY_USER 覆盖）")
    z.add_argument("--factory-pass",
                   default=os.environ.get("UNG220Z_FACTORY_PASS", "nE7jA%5m"),
                   help="工厂模式口令（厂商默认值，可用 UNG220Z_FACTORY_PASS 覆盖）")
    z.add_argument("--mode", choices=["factory", "web", "both"], default="both")
    z.add_argument("--limit", type=int, default=0)
    z.add_argument("--telnet-port", type=int, default=23)
    z.add_argument("--enable-telnet", action="store_true", help="写入 TelnetCfg 使 Telnet 自启")
    z.add_argument("--extract", action="store_true", help="解密配置并提取凭据")
    z.add_argument("--set-admin", metavar="USER:PASS",
                   help="把超管账号（DevAuthInfo 0）改为指定值，会改变设备凭据")
    z.set_defaults(func=cmd_zte)

    fh = sub.add_parser("fiberhome", help="烽火系：用 MAC 开 Telnet 并读超密")
    fh.add_argument("-H", "--host", required=True)
    fh.add_argument("-p", "--port", type=int, default=8080)
    fh.add_argument("-m", "--mac", default=None, help="设备 MAC，省略则交互输入")
    fh.set_defaults(func=cmd_fiberhome)

    hg = sub.add_parser("hg6201t", help="烽火 HG6201T：USB 配置备份取超管与 Telnet 口令")
    hg.add_argument("-H", "--host", required=True)
    hg.add_argument("-p", "--port", type=int, default=8080)
    hg.add_argument("-u", "--user", default="useradmin", help="Web 普通账号")
    hg.add_argument("-P", "--password", default="", help="Web 密码")
    hg.add_argument("--timeout", type=float, default=15.0)
    hg.add_argument("--ftp-port", type=int, default=21)
    hg.add_argument("--telnet-port", type=int, default=23)
    hg.add_argument("--enable-telnet", action="store_true", help="口令读取后开启 Telnet 并校验")
    bg = hg.add_mutually_exclusive_group()
    bg.add_argument("--reuse-backup", dest="backup_choice", action="store_const",
                    const="download", help="U 盘已有备份时直接下载")
    bg.add_argument("--refresh-backup", dest="backup_choice", action="store_const",
                    const="renew", help="U 盘已有备份时删除并重新备份")
    hg.set_defaults(func=cmd_hg6201t)

    cu = sub.add_parser("fiberhome-cu",
                        help="烽火联通 CU 平台（/cgi-bin/ajax 后端）：登录并只读读取超管账号名与 WAN 账号")
    cu.add_argument("-H", "--host", required=True)
    cu.add_argument("-p", "--port", type=int, default=80)
    cu.add_argument("-u", "--user", default="user", help="Web 普通账号")
    cu.add_argument("-P", "--password", default="", help="Web 密码")
    cu.set_defaults(func=cmd_fiberhome_cu)

    pr = sub.add_parser("fiberhome-pro",
                        help="烽火 Pro 平台（/fh_api + /fh_tool/api）：MAC 派生密钥读超管口令")
    pr.add_argument("-H", "--host", required=True)
    pr.add_argument("-p", "--port", type=int, default=80)
    pr.add_argument("-m", "--mac", default=None, help="设备 MAC（背面标签），省略则交互输入")
    pr.add_argument("--enable-telnet", action="store_true",
                    help="23 未开时调用 TelnetEnable(1)；原本已开则不动（写设备状态，默认只读）")
    pr.add_argument("--no-restore", action="store_true",
                    help="配合 --enable-telnet：读完不关回（默认只把本次开启的 23 关回）")
    pr.add_argument("--timeout", type=float, default=8.0)
    pr.set_defaults(func=cmd_fiberhome_pro)

    tw = sub.add_parser("tewa",
                        help="天邑 TEWA / 移动 HGS：getObjs 取 Telnet 凭据、开启 Telnet 并读取超管口令")
    tw.add_argument("-H", "--host", required=True)
    tw.add_argument("-p", "--port", type=int, default=80)
    tw.add_argument("--token", default="",
                    help="浏览器 Cookie 里的 token（未登录接口未公开；也可用环境变量 TEWA_TOKEN）")
    tw.add_argument("--enable-telnet", action="store_true",
                    help="Telnet 关闭时写入 TelnetEnable=1（默认只读）")
    tw.add_argument("--no-restore", action="store_true",
                    help="读完后不恢复 TelnetEnable=0（默认恢复）")
    tw.add_argument("--telnet-port", type=int, default=23)
    tw.add_argument("--timeout", type=float, default=8.0)
    tw.set_defaults(func=cmd_tewa)

    sc = sub.add_parser("scty",
                        help="天邑 SCTY 电信博通（TEWA-768G/708E）：开 Telnet → su → psi → 超管口令")
    sc.add_argument("-H", "--host", required=True)
    sc.add_argument("--http-port", type=int, default=8080, help="ty_httpd 端口（默认 8080）")
    sc.add_argument("--telnet-port", type=int, default=23)
    sc.add_argument("--export", choices=["auto", "nc", "curl"], default="auto",
                    help="psi 导出方式（默认 auto：先反向 nc，再 curl 上传）")
    sc.add_argument("--pc-ip", default="", help="本机在光猫网段的 IP（默认自动探测）")
    sc.add_argument("--listen-port", type=int, default=9001,
                    help="反向 nc / curl 上传的本机监听端口")
    sc.add_argument("--su-wait", type=float, default=60.0,
                    help="su 候选失败后的等待秒数（3 次错锁 60 秒，且与 Telnet 登录共用计数）")
    sc.add_argument("--keep-telnet", action="store_true",
                    help="完成后不关闭 Telnet（默认调用 /distelnet.cgi 关闭）")
    sc.add_argument("--no-verify", action="store_true",
                    help="跳过 8080 超管页验证（默认验证）")
    sc.add_argument("--timeout", type=float, default=8.0)
    sc.add_argument("--json", action="store_true",
                    help="stdout 只输出 JSON 结果，过程日志写 stderr")
    sc.set_defaults(func=cmd_scty)

    h = sub.add_parser("huawei", help="华为系：登录 / 开 Telnet / shell")
    h.add_argument("-H", "--host", required=True)
    h.add_argument("-p", "--port", type=int, default=80)
    h.add_argument("-u", "--user", default=None)
    h.add_argument("-P", "--password", default=None)
    h.add_argument("--mode", choices=["web", "telnet", "both"], default="both")
    h.add_argument("--audit", action="store_true",
                   help="只读枚举登录后的菜单与页面，不修改设备设置")
    h.add_argument("--try-defaults", action="store_true",
                   help="显式尝试默认口令表（每账号 1 次；部分设备 3 次失败即锁定）")
    h.add_argument("--enable-telnet", action="store_true",
                   help="尝试开启 Telnet（会写入设备配置，默认不做）")
    h.set_defaults(func=cmd_huawei)

    a = ap.parse_args(argv)
    return a.func(a)


if __name__ == "__main__":
    sys.exit(main())
