# ontkit

多厂商光猫（ONT）安全自查工具：识别固件家族 → 开启 Telnet → 读取配置 → 提取凭据。

## 型号对照

| 型号 | 厂商 | 固件家族 | 默认端口 | 主要入口 | 状态 |
|---|---|---|---|---|---|
| 九联 UNG853H | 九联（移动定制） | ZTE 系 | 80 | `.gch` + `lastgood.xml` | 推断，待真机验证 |
| 吉比特 H3-2 | 吉比特 | ZTE 系 | 80 | `.gch` + `sendcmd` | 推断，待真机验证 |
| 中兴 ZXHN G7615 | 中兴 | ZTE 系 | 8080 | `webFac` 工厂模式 | 协议已按公开实现移植 |
| 烽火 HG6042A1 / HG6543C1 | 烽火 | FiberHome | 8080 | `telnetenable.cgi?key=<MAC>` | 有公开案例，未复现 |
| 烽火 HG6145D1 | 烽火（移动定制） | FiberHome | 80 | `telnetenable.cgi?key=<br0 MAC>` | ✅ 真机验证 |
| 烽火 HG6201T | 烽火 | FiberHome | 8080 | USB 配置备份 → FTP 下载 | 真机验证 |
| 烽火 HG6142A-C | 烽火（联通） | FiberHome CU | 80 | `/cgi-bin/ajax` + sha256 登录，只读 | 按 issue #46 实现，未复现 |
| 烽火 HG5585F-C | 烽火（上海联通） | FiberHome Pro | 80 | `/fh_tool/api`（MAC 派生 AES）+ `GetAdminAccount` | ✅ 真机验证 |
| 中国联通智能网关（烽火 Pro 平台） | 烽火（上海联通定制） | FiberHome Pro | 80 | 同上；probe 靠 `/fh_api/tmp/FHNCAPIS` | ✅ 真机验证 |
| 华为 HN8141N | 华为（e8-c） | Huawei | 8080 | `/asp/GetRandCount.asp` + Cookie 头登录 | 按 issue #64 实现，未复现 |
| 天邑 TEWA-7100A | 天邑（移动） | TEWA HGS | 80 | `/getObjs` / `/setObjs` + `lastgood.xml`（需浏览器 token） | 按 issue #51 实现，未复现 |
| 天邑 TEWA-768G / 708E | 天邑（电信 SCTY / Broadcom） | SCTY | 8080 | `entelnet.cgi` + MAC 派生 `su` + `/data/psi`（LZW） | 按恩山实测帖与 C# 工具源码实现，**待真机验证** |
| 中兴 F7615UV3b / F673AV9a / F650 / G7611V2 / GS3202 | 中兴 | ZTE | 8080 | `webFac` 工厂模式 | 未验证 |
| 九联 UNG953H-S | 九联 | HSAN webcmcc | 80 | `web_gen_dh_key.cgi` 会话密钥 | 有公开脚本（PR #8） |
| 华为 HS8145X6 | 华为 | 华为 ssmp | 80 | Web 登录 → 开 Telnet | 实验性 |
| 华为 B866-L1 | 华为 | 华为 ssmp | 80 | 同上 | 实验性 |

> 判断依据：UNG853H 的超级密码社区方法围绕 `lastgood.xml` 展开，`sidbg`/`sendcmd`/`webFac` 是中兴方案的标志性组件；G7615 直接命中 zteOnu 的支持列表；HS8145X6 / B866-L1 为华为 ssmp 体系，登录与 Telnet 机制与中兴完全不同，因此单列一套引擎。

## 快速开始

```bash
# 1) 先识别
python3 -m ontkit probe -H 192.168.1.1

# 2) 中兴系：开 Telnet + 提凭据
python3 -m ontkit zte -H 192.168.1.1 -p 8080 --mode factory --enable-telnet

# 3) 华为系（普通账号走 /，超管走 /cu.html；--audit 只读枚举菜单）
python3 -m ontkit huawei -H 192.168.1.1 -u user -P '背面贴纸密码' --audit
```

按型号直接跑（入口脚本会自动补默认端口）：

```bash
python3 models/ung853h.py  -H 192.168.1.1 -u user -P '背面贴纸密码' --extract
python3 models/h3_2.py     -H 192.168.1.1 -u user -P '背面贴纸密码' --extract
python3 models/g7615.py    -H 192.168.1.1 --mode factory --enable-telnet
python3 models/hs8145x6.py -H 192.168.1.1
python3 models/b866l1.py   -H 192.168.1.1
python3 models/hg6201t.py  -H 192.168.1.1 -u useradmin -P '普通用户密码'
```

## 中兴系原理

### 1. webFac 工厂模式

设备在 `http://<ip>:8080` 暴露一个未鉴权的 `webFac` 接口，流程为：

```
POST webFac      SendSq.gch                  复位，返回 400 表示就绪
POST webFac      RequestFactoryMode.gch      申请进入工厂模式（设备主动断连，属正常）
POST webFac      SendSq.gch?rand=0           握手，响应决定协议版本
POST webFacEntry AES(SendInfo.gch?info=..|)  v2/v3 先发
POST webFacEntry AES(CheckLoginAuth.gch?..)  认证
POST webFacEntry AES(FactoryMode.gch?mode=2) 返回 telnet 账号密码
```

SendSq 的响应形态决定版本与密钥来源：

| 版本 | SendSq 响应 | 密钥池 | 索引 |
|---|---|---|---|
| v1 | 空 | `AES_KEY_POOL` | `rand` |
| v2 | `newrand=<n>` | `AES_KEY_POOL_NEW` | `((0x1000193*rand) & 0x3F ^ n) % 60` |
| v3 | `re_rand=<i>&<nonce>&<mac>` | `AES_KEY_POOL_RERAND` | `i`（nonce 与 mac 不参与派生） |

- 密钥统一为：从 96 字节池按索引切 24 字节，逐字节异或 `0xA5`
- 通信体为 **AES-ECB + 零填充**；长度恰为 16 的倍数时也要再补一整块（固件按 NUL 结尾取串）
- v2 的 `SendInfo.gch?info=12|` 后面跟 46 字节 MAC 魔数；v3 固定 `info=6|` 且不带魔数
- **v3 固件只接受 `rand=0`**：非零值会让后续 `webFacEntry` 直接断连（ZXHN G7615TV2 / V3.1.0P1T1 实测）
- 认证用的是设备**当前**的管理员口令。`CheckLoginAuth` 返回 401 就是口令不对，不是协议问题
- 拿到凭据不等于 Telnet 已放开：新固件还要过 `setTelnetPri`（按 PON MAC + 索引生成的授权串）和 `PortControl`，重启或重新拨号会清掉授权位

### 2. SendInfo 的数学

设备侧校验：把 payload 每 4 字节读成小端整数 `w`，计算 `w^1271 mod 2537`，取低 8 位；每 6 个结果与客户端 MAC 比对。

因此本工具反解：对每个 MAC 字节找 `v` 使 `(v^1271 mod 2537) & 0xff` 等于它，填入 payload。`magic_bytes()` 生成后可用 `verify_payload()` 自测（已在本地验证通过）。

### 3. 配置读取

```bash
sendcmd 1 DB set TelnetCfg 0 Lan_Enable 1
sendcmd 1 DB set TelnetCfg 0 TSLan_UName root
sendcmd 1 DB set TelnetCfg 0 TSLan_UPwd  Zte521
sendcmd 1 DB set TelnetCfg 0 Max_Con_Num 3
sendcmd 1 DB set TelnetCfg 0 InitSecLvl 3
sendcmd 1 DB save
sidbg 1 DB decry /userconfig/cfg/db_user_cfg.xml
```

解出的明文配置包含 `DevAuthInfo`（Web 账号）、`TelnetUser`、`WANCPPP`（PPPoE）、`WLANPSK`（WiFi 密钥）。

## 华为系原理（实验性）

- 默认超管：电信 `telecomadmin/nE7jA%5m`，移动 `CMCCAdmin/aDm8H%MdA`
- Telnet：`root/adminHW`，进入后常需 `su`
- 开启入口各固件不同，工具会依次尝试 `/onttelnet.cgi`、`/enableTelnet.cgi` 等，失败则提示在 Web「安全 → 设备访问控制」手动开启

华为的 `su` 密码由设备序列号推导，各版本算法不一，本工具**未内置**该算法，避免给出不可靠结果。

## 已知限制

- 除 G7615 的 webFac 协议外，其余型号均**未经真机验证**，请把运行日志反馈后再迭代
- 光猫升级固件后接口路径可能变化
- 部分运营商固件把 webFac 关闭，此时工厂模式不可用
- 华为系目前只能做「登录 + 尝试开启 Telnet」，不保证成功

## 免责声明

仅限对你**自有设备**进行维护与自查。未经授权访问他人设备违反法律。

## 安全提醒

- 华为/中兴的 Web 登录都有失败计数（通常 3 次），本工具已把尝试上限设为 3 次并在达到后停止
- 若设备已因多次失败进入延时校验，请静默等待 10~30 分钟再试，不要继续重试
- 首次在真机上运行时建议加 `--mode web` 只做只读探测，确认流程后再开启 `--enable-telnet`

## 华为（ssmp / CtcApp）流程

依据 issue #18 的实测（联通 WO-27s）与 WO-37 / OptiXstar V175 实测：

```bash
python3 -m ontkit huawei -H 192.168.1.1 -u user -P '背面贴纸密码' --audit
```

1. 入口按**账号类型**选：普通账号 `/`，超管 `/cu.html`。
   WO-37 的 `/` 与 `/cu.html` 返回同一张合并登录页，按页面特征猜会永远选错。
2. `POST /asp/GetRandCount.asp` 取 token
3. `POST /login.cgi`：`UserName` + `PassWord=base64(明文)` + `x.X_HW_Token`
4. 用 `/index.asp`、`/frame.asp` 是否可读判断成败；
   `/CtcApp/preindex.asp` 与 `/html/ssmp/common/status.asp` 在 WO-37 已登录时仍返回 403，
   不能用来判定。
5. 联通默认：`CUAdmin / CUAdmin` @ `/cu.html`。默认口令表只在 `--try-defaults`
   时尝试（WO-37 失败 3 次即锁定）。

`--audit` 会读取 `frame.asp` 的 `menuArray`，逐页 GET 并报告状态码/控件数，
不提交任何表单，也不开启 Telnet。

## 烽火（FiberHome）流程

公开实操来源：[阿凡博客 · 烽火光猫 HG6042A1](https://blog.iafan.com/post-6.html)

```bash
python3 -m ontkit fiberhome -H 192.168.1.1 -m AA:BB:CC:DD:EE:FF
```

1. `GET http://<ip>/cgi-bin/telnetenable.cgi?telnetenable=1&key=<MAC大写12位>`
   —— `enable_telnet()` 会自动在 **80 / 8080** 之间试，并对 **标签 MAC、+1、-1** 三个候选各试一遍；
   成功判定只看页面里的 `if( '1' == '1' )`，HTTP 200 不代表成功
2. Telnet：`admin` / `Fh@<开启成功那个 MAC 的后六位大写>`
3. `load_cli factory` → `show admin_name` / `show admin_pwd`
4. 需要 su 时：`root` / `hg2x0`（部分固件）

HG6145D1（移动定制，RP0301）实测差异：

| 项 | 老机型（HG6042A1/HG6543C1） | HG6145D1 |
|---|---|---|
| 管理页端口 | 8080 | **80**（8080 是 Jetty 的另一个 JSON 服务，对任意路径回 `no_cmd_match`） |
| telnetenable 的 key | 标签 MAC | **br0 MAC = 标签 MAC +1**（`show all` 里 `onu_mac` 与 `br0_mac` 差 1） |
| Web 登录 | — | `POST /cgi-bin/ajax`（`ajaxmethod=do_login`，密码 base64，带 `sessionid`），**只吃 HTTP/1.0** |
| 权限账户 | — | Web 超管 `telecomadmin`；普通用户 `user`（口令印在设备标签） |

## 烽火 Pro 平台（HG5585F-C，真机验证）

```bash
python3 -m ontkit fiberhome-pro -H 192.168.1.1 -m AA:BB:CC:DD:EE:FF
```

- probe：`GET /fh_api/tmp/FHNCAPIS?ajaxmethod=get_refresh_sessionid` → `{"sessionid": "..."}`（免认证；204/429 限流会退避重试并单独报 `rate_limited`，不当成“不是 Pro”）
- `POST /fh_tool/api`（未认证）：body = `Base64(AES-128-CBC-PKCS7({"index":"1","func":"..."}))`
- 密钥派生：`d = sha256(MAC 12 位大写).hexdigest()`；`key = d[2i+2]`、`iv = d[3i+3]`（i=0..15，ASCII）
- `GetDevInfo` 设备信息；`GetAdminAccount` → `adminname` / `adminpwd`；`GetTelnetInfo` → `info4`（su 口令）
- `TelnetEnable`（`telnet=1/0`）可开关 23：`--enable-telnet` 只在 23 未开时调用（原本已开不动）；默认读完只把本次开启的关回 0，并重探 23 确认最终状态
- RPC 错误不吞：`http_403` / `decrypt_failed` / `rpc_result_nonzero` / `timeout` / `network_error` 等与 `no_admin_password` 分开报
- 实测 HG5585F-C（上海联通 V03.00.M0000）：80 端口可用，8080 未监听；`/cgi-bin/ajax` 与 `web_get_brmad` 均 403，MAC 由 `-m` 提供

依赖与 MAC：

- **只用标准库**。AES-128-CBC 由 `ontkit/aes.py` 纯 Python 实现（向量取自 FIPS-197 附录 C，
  `tests/test_aes.py`）；装了 `cryptography` 会走它，只是快一点。以前缺 `cryptography` 时
  `probe` 会把烽火 Pro 设备误判成「未匹配到已知框架」，现在不会了。
- **MAC 可以自动找**：`discover_mac()` 从本机邻居表（`ip neigh` / `arp -n` /
  Windows `arp -a`、`ipconfig /arp`）读设备 MAC，同网段时不用翻背签；
  设备在路由后面读不到是正常的，会退回到交互输入。
- **±1 兜底**：标签 MAC 与 br0 常差 1，解不开密钥（`http_403` / `decrypt_failed`）时
  自动换 `+1` / `-1` 再试，命中哪个会在日志里说明（`mac_used`）。

联通定制「中国联通智能网关」实测：`probe` 命中 `/fh_api/tmp/FHNCAPIS?ajaxmethod=get_refresh_sessionid`，
判为 `fiberhome_pro`；`/cgi-bin/ajax` 与 `/webFac` 均 403（**不是** `/cgi-bin/ajax` 后端），
8080 未监听，`/fh_api/long/FHNCAPIS` 恒回 204。

真机实测结果（上海联通，`CH_CU/Shanghai`，`V03.00.M0000` / `WKE2.094.906`，与 HG5585F-C 同硬件版本）：

```
$ python3 -m ontkit fiberhome-pro -H 192.168.1.1 -m F0:AB:F3:4D:C4:A0
[21:50:54] DATA   设备 ?  V03.00.M0000  HW WKE2.094.906  SN 01FFFFFFFF010FFF25F0ABF34DC4A054  CH_CU/Shanghai
[21:50:54] DATA   GetTelnetInfo  info4=PRiXkKRcR@$yiQD!
[21:50:54] DATA   超管账号：CUAdmin  密码：CUAdmin62487337
```

背签 MAC 一次命中（SN 里就带着同一段 MAC），±1 回退没有触发；
`--enable-telnet` 验证过：`TelnetEnable(1)` → `result=0` 且 23 真的监听了，
读完 `TelnetEnable(0)` 复位，事后端口探测确认 23 仍是关闭状态。

## 其他机型的公开案例

| 机型 | 关键点 | 来源 |
|---|---|---|
| 九联 UNG953h1-S | Telnet 默认 `useradmin/useradmin`；超密在加密的 `lastgood.xml` | [cnblogs](https://www.cnblogs.com/Prego/p/22631311) |
| 移动 GM232 | `telnet.gch` 中 `%` 必须写成 `%25`；Telnet 口令在 `config.bin`（RouterPassView 搜 `TS_UPwd`） | [萝卜头论坛](https://bbs.luobotou.org/forum.php?mod=viewthread&tid=49623) |

```bash
# 烽火联通 CU 平台（/cgi-bin/ajax 后端，只读）
python3 -m ontkit fiberhome-cu -H 192.168.1.1 -u user -P '贴纸密码'

# 华为 e8-c（原生界面在 8080）
python3 -m ontkit huawei -H 192.168.1.1 -p 8080 -u useradmin -P '贴纸密码'
```

```bash
# 天邑 TEWA / 移动 HGS：先浏览器登录取 token，再读超管口令
python3 -m ontkit tewa -H 192.168.1.1 --token <浏览器 Cookie 里的 token> --enable-telnet

# 天邑 SCTY 电信博通（TEWA-768G / 708E）：开 Telnet → su → psi → LZW → 超管口令
python3 -m ontkit scty -H 192.168.1.1 --json
# 强制走某一种导出方式 / 保留 Telnet：
python3 -m ontkit scty -H 192.168.1.1 --export nc --pc-ip 192.168.1.2 --keep-telnet
```

SCTY 收尾关闭 Telnet 时会重探 Telnet 端口确认真的关掉（不只看 `/distelnet.cgi` 的 HTTP 码）；
若端口仍开放会打印明确警告。su 候选只收录公开参考实现 5 张表的前 3 张（CT1–CT3），
命中第 4/5 张表的机型会在 su 阶段失败。`probe_http()` 不再限定 8080，自定义 `--http-port` 也能被探测；
主脚本 `ung220z.py` 也已接入 `scty` 分发（`detect_family` 可识别）。
