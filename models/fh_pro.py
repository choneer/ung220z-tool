#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""烽火 Pro 平台通用入口（联通定制「中国联通智能网关」、HG5585F-C 等）

家族：烽火 Pro 平台（/fh_api + 未认证 /fh_tool/api）
默认端口：80（8080 一般未监听）
已确认（真机，联通定制智能网关）：首页 title=中国联通智能网关；
  GET /fh_api/tmp/FHNCAPIS?ajaxmethod=get_refresh_sessionid 免认证返回 sessionid，
  据此判定为 Pro 平台；/cgi-bin/ajax 与 /webFac 均 403（不是 /cgi-bin/ajax 后端）。
用法：python3 models/fh_pro.py -H 192.168.1.1 -m AA:BB:CC:DD:EE:FF
      （设备与本机同网段时可省略 -m，工具会从邻居表读 MAC）
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from models._base import run

if __name__ == "__main__":
    sys.exit(run("fiberhome-pro", 80))
