# -*- coding: utf-8 -*-
"""ontkit.aes（纯标准库 AES-128-CBC）自测，不联网。

向量来自 FIPS-197 附录 C；另外和 `cryptography` 的实现逐字节比对，
保证「有 cryptography 用 cryptography、没有就用纯 Python」两条路完全一致。
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ontkit import aes


class SboxTests(unittest.TestCase):
    def test_known_entries(self):
        # FIPS-197 图 7 的前几个 S 盒值
        self.assertEqual(aes.SBOX[0x00], 0x63)
        self.assertEqual(aes.SBOX[0x01], 0x7C)
        self.assertEqual(aes.SBOX[0x53], 0xED)
        self.assertEqual(aes.SBOX[0xFF], 0x16)

    def test_inverse_is_inverse(self):
        for i in range(256):
            self.assertEqual(aes.INV_SBOX[aes.SBOX[i]], i)


class BlockTests(unittest.TestCase):
    """FIPS-197 附录 C.1：AES-128 单块。"""

    KEY = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    PT = bytes.fromhex("00112233445566778899aabbccddeeff")
    CT = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")

    def test_encrypt(self):
        rk = aes._expand_key(self.KEY)
        self.assertEqual(aes.encrypt_block(self.PT, rk), self.CT)

    def test_decrypt(self):
        rk = aes._expand_key(self.KEY)
        self.assertEqual(aes.decrypt_block(self.CT, rk), self.PT)

    def test_bad_key_length(self):
        with self.assertRaises(ValueError):
            aes._expand_key(b"short")


class CbcTests(unittest.TestCase):
    """FIPS-197 附录 C.3：AES-128-CBC。

    注意：C.3 给的向量是 64 字节（4 整块）明文的**裸 CBC**，不带填充；
    本模块的 cbc_encrypt 会再补一个 PKCS7 块，所以只比前 64 字节。
    """

    KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    IV = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    PLAIN = bytes.fromhex(
        "6bc1bee22e409f96e93d7e117393172a"
        "ae2d8a571e03ac9c9eb76fac45af8e51"
        "30c81c46a35ce411e5fbc1191a0a52ef"
        "f69f2445df4f9b17ad2b417be66c3710")
    CIPHER = bytes.fromhex(
        "7649abac8119b246cee98e9b12e9197d"
        "5086cb9b507219ee95db113a917678b2"
        "73bed6b8e3c1743b7116e69e22229516"
        "3ff1caa1681fac09120eca307586e1a7")

    def test_cbc_encrypt(self):
        enc = aes.cbc_encrypt(self.PLAIN, self.KEY, self.IV)
        self.assertEqual(enc[:64], self.CIPHER)
        # 整块明文还要再补一个 0x10 填充块
        self.assertEqual(len(enc), 80)

    def test_cbc_decrypt(self):
        # 解密时填充块会被去掉，得到的仍是原明文
        enc = aes.cbc_encrypt(self.PLAIN, self.KEY, self.IV)
        self.assertEqual(aes.cbc_decrypt(enc, self.KEY, self.IV), self.PLAIN)

    def test_raw_cbc_matches_fips_vector(self):
        """不带填充的裸 CBC，直接对上 FIPS C.3 的四个密文块。"""
        round_keys = aes._expand_key(self.KEY)
        prev = self.IV
        out = b""
        for i in range(0, len(self.PLAIN), aes.BLOCK_SIZE):
            block = bytes(a ^ b for a, b in zip(self.PLAIN[i:i + aes.BLOCK_SIZE], prev))
            prev = aes.encrypt_block(block, round_keys)
            out += prev
        self.assertEqual(out, self.CIPHER)

    def test_roundtrip_non_block_aligned(self):
        data = b"hello ung220z"
        enc = aes.cbc_encrypt(data, self.KEY, self.IV)
        self.assertEqual(aes.cbc_decrypt(enc, self.KEY, self.IV), data)

    def test_roundtrip_unicode(self):
        data = "中文凭据 éè".encode("utf-8")
        enc = aes.cbc_encrypt(data, self.KEY, self.IV)
        self.assertEqual(aes.cbc_decrypt(enc, self.KEY, self.IV), data)


class PaddingTests(unittest.TestCase):
    def test_pad_adds_full_block_when_aligned(self):
        padded = aes.pkcs7_pad(b"0123456789abcdef")
        self.assertEqual(len(padded), 32)
        self.assertEqual(padded[-16:], bytes([16]) * 16)

    def test_unpad(self):
        self.assertEqual(aes.pkcs7_unpad(aes.pkcs7_pad(b"abc")), b"abc")

    def test_unpad_keeps_invalid_padding(self):
        self.assertEqual(aes.pkcs7_unpad(b"abcd\x05"), b"abcd\x05")

    def test_unpad_empty(self):
        self.assertEqual(aes.pkcs7_unpad(b""), b"")


class BackendParityTests(unittest.TestCase):
    """纯 Python 与 cryptography 必须给出同样的字节。"""

    def setUp(self):
        from ontkit import fiberhome_pro
        self.fp = fiberhome_pro
        if not fiberhome_pro.HAVE_CRYPTOGRAPHY:
            self.skipTest("未安装 cryptography，跳过一致性比对")

    def test_encrypt_payload_matches(self):
        key, iv = self.fp.derive("AABBCCDDEEFF")
        payload = {"index": "1", "func": "GetAdminAccount"}
        pure = self.fp.encrypt_payload(payload, key, iv, backend="aes")
        native = self.fp.encrypt_payload(payload, key, iv, backend="cryptography")
        self.assertEqual(pure, native)

    def test_decrypt_body_matches(self):
        key, iv = self.fp.derive("AABBCCDDEEFF")
        payload = {"index": "1", "func": "GetAdminAccount"}
        body = self.fp.encrypt_payload(payload, key, iv, backend="cryptography")
        self.assertEqual(self.fp.decrypt_body(body, key, iv, backend="aes"),
                         self.fp.decrypt_body(body, key, iv, backend="cryptography"))


if __name__ == "__main__":
    unittest.main()
