#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""天邑 TEWA-768G（电信 SCTY / Broadcom，ty_httpd + /data/psi）。

平台：中国电信天翼网关，8080 ty_httpd，80 是只认 useradmin 的 LuCI。
流程：GET /entelnet.cgi → telnetadmin 单次登录 → MAC（br0）→ su（MAC 派生）
      → /data/psi → 反向 nc / curl 导出 → LZW 解压 → 取 telecomadmin 口令
      → 8080 超管独占页验证。
注意：su / Telnet 失败共用「3 次错 60 秒」锁定，不要多口令轮试。
默认端口：8080
用法：python3 models/tewa768g.py -H 192.168.1.1
      python3 models/tewa768g.py -H 192.168.1.1 --json
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from models._base import run

if __name__ == "__main__":
    sys.exit(run("scty", 8080))
