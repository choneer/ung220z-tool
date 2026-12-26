# -*- coding: utf-8 -*-
"""纯标准库实现的 AES-128-CBC（PKCS7 填充）。

存在的理由：`ontkit/fiberhome_pro.py` 原先硬依赖第三方 `cryptography`，
但仓库对外承诺「标准库即可，无需 pip 安装」。缺包时
`from . import fiberhome_pro` 会抛 ImportError，而 probe 里又是
`except Exception: pass`，于是烽火 Pro 平台（`/fh_api` + `/fh_tool/api`）
设备被静默误判成「未匹配到已知框架」。

本模块按 FIPS-197 实现 AES-128，测试向量见 `tests/test_aes.py`。
`ontkit.fiberhome_pro` 优先用 `cryptography`（有就更快），没有则退回这里，
两条路径的输出必须逐字节一致。
"""

BLOCK_SIZE = 16


def _gmul(a, b):
    """GF(2^8) 乘法，模多项式 0x11B。"""
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


def _gf_inv(a):
    """GF(2^8) 乘法逆元；0 的逆元按约定取 0。"""
    if a == 0:
        return 0
    out = 1
    for _ in range(254):
        out = _gmul(out, a)
    return out


def _rotr8(x, s):
    """循环右旋 s 位：结果第 i 位 = 原字节第 (i+s)%8 位。"""
    return ((x >> s) | (x << (8 - s))) & 0xFF


def _build_sbox():
    """S 盒 = 乘法逆元 + 仿射变换 + 0x63 异或。"""
    sbox = [0] * 256
    for i in range(256):
        inv = _gf_inv(i)
        s = inv
        for r in (4, 5, 6, 7):
            s ^= _rotr8(inv, r)
        sbox[i] = s ^ 0x63
    return sbox


SBOX = _build_sbox()
INV_SBOX = [0] * 256
for _i, _v in enumerate(SBOX):
    INV_SBOX[_v] = _i


def _expand_key(key):
    """AES-128 密钥扩展：4 个字 → 11 组 16 字节轮密钥。"""
    if len(key) != 16:
        raise ValueError("AES-128 需要 16 字节密钥，收到 %d" % len(key))
    words = [list(key[i * 4:(i + 1) * 4]) for i in range(4)]
    rcon = 1
    for i in range(4, 44):
        t = list(words[i - 1])
        if i % 4 == 0:
            t = t[1:] + t[:1]
            t = [SBOX[b] for b in t]
            t[0] ^= rcon
            rcon = _gmul(rcon, 2)
        words.append([a ^ b for a, b in zip(words[i - 4], t)])
    return [bytes(b for w in words[r * 4:r * 4 + 4] for b in w) for r in range(11)]


def _add_round_key(state, rk):
    return [s ^ k for s, k in zip(state, rk)]


def _sub_bytes(state, box):
    return [box[b] for b in state]


def _shift_rows(state):
    """行 r 循环左移 r 位；状态按列主序存放（index = r + 4*c）。"""
    out = list(state)
    for r in range(1, 4):
        for c in range(4):
            out[r + 4 * c] = state[r + 4 * ((c + r) % 4)]
    return out


def _inv_shift_rows(state):
    out = list(state)
    for r in range(1, 4):
        for c in range(4):
            out[r + 4 * c] = state[r + 4 * ((c - r) % 4)]
    return out


def _mix_columns(state):
    out = list(state)
    for c in range(4):
        i = 4 * c
        a0, a1, a2, a3 = state[i], state[i + 1], state[i + 2], state[i + 3]
        out[i] = _gmul(a0, 2) ^ _gmul(a1, 3) ^ a2 ^ a3
        out[i + 1] = a0 ^ _gmul(a1, 2) ^ _gmul(a2, 3) ^ a3
        out[i + 2] = a0 ^ a1 ^ _gmul(a2, 2) ^ _gmul(a3, 3)
        out[i + 3] = _gmul(a0, 3) ^ a1 ^ a2 ^ _gmul(a3, 2)
    return out


def _inv_mix_columns(state):
    out = list(state)
    for c in range(4):
        i = 4 * c
        a0, a1, a2, a3 = state[i], state[i + 1], state[i + 2], state[i + 3]
        out[i] = _gmul(a0, 14) ^ _gmul(a1, 11) ^ _gmul(a2, 13) ^ _gmul(a3, 9)
        out[i + 1] = _gmul(a0, 9) ^ _gmul(a1, 14) ^ _gmul(a2, 11) ^ _gmul(a3, 13)
        out[i + 2] = _gmul(a0, 13) ^ _gmul(a1, 9) ^ _gmul(a2, 14) ^ _gmul(a3, 11)
        out[i + 3] = _gmul(a0, 11) ^ _gmul(a1, 13) ^ _gmul(a2, 9) ^ _gmul(a3, 14)
    return out


def encrypt_block(block, round_keys):
    """单块 AES-128 加密。"""
    if len(block) != BLOCK_SIZE:
        raise ValueError("分组长度必须为 16，收到 %d" % len(block))
    state = _add_round_key(list(block), round_keys[0])
    for rnd in range(1, 10):
        state = _sub_bytes(state, SBOX)
        state = _shift_rows(state)
        state = _mix_columns(state)
        state = _add_round_key(state, round_keys[rnd])
    state = _sub_bytes(state, SBOX)
    state = _shift_rows(state)
    return bytes(_add_round_key(state, round_keys[10]))


def decrypt_block(block, round_keys):
    """单块 AES-128 解密（等价于逆密码变换）。"""
    if len(block) != BLOCK_SIZE:
        raise ValueError("分组长度必须为 16，收到 %d" % len(block))
    state = _add_round_key(list(block), round_keys[10])
    for rnd in range(9, 0, -1):
        state = _inv_shift_rows(state)
        state = _sub_bytes(state, INV_SBOX)
        state = _add_round_key(state, round_keys[rnd])
        state = _inv_mix_columns(state)
    state = _inv_shift_rows(state)
    state = _sub_bytes(state, INV_SBOX)
    return bytes(_add_round_key(state, round_keys[0]))


def pkcs7_pad(data, block_size=BLOCK_SIZE):
    """按 PKCS#7 补齐；输入刚好整块时也要补一整块。"""
    pad = block_size - (len(data) % block_size)
    return data + bytes([pad]) * pad


def pkcs7_unpad(data, block_size=BLOCK_SIZE):
    """去掉 PKCS#7 填充；填充不合法时原样返回。"""
    if not data:
        return data
    pad = data[-1]
    if not (1 <= pad <= block_size) or pad > len(data):
        return data
    if data[-pad:] != bytes([pad]) * pad:
        return data
    return data[:-pad]


def cbc_encrypt(data, key, iv):
    """AES-128-CBC 加密（自带 PKCS7 填充）。"""
    round_keys = _expand_key(key)
    padded = pkcs7_pad(bytes(data))
    out = bytearray()
    prev = bytes(iv)
    for i in range(0, len(padded), BLOCK_SIZE):
        block = bytes(a ^ b for a, b in zip(padded[i:i + BLOCK_SIZE], prev))
        enc = encrypt_block(block, round_keys)
        out += enc
        prev = enc
    return bytes(out)


def cbc_decrypt(data, key, iv):
    """AES-128-CBC 解密并去 PKCS7 填充。"""
    round_keys = _expand_key(key)
    out = bytearray()
    prev = bytes(iv)
    for i in range(0, len(data), BLOCK_SIZE):
        chunk = bytes(data[i:i + BLOCK_SIZE])
        if len(chunk) < BLOCK_SIZE:
            break
        dec = decrypt_block(chunk, round_keys)
        out += bytes(a ^ b for a, b in zip(dec, prev))
        prev = chunk
    return pkcs7_unpad(bytes(out))
