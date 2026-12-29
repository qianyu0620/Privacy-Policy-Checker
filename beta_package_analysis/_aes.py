# -*- coding: utf-8 -*-
"""纯标准库 FIPS-197 AES-256-CBC 实现（专用于 PC 微信 V1MMWX 小程序包离线解密）。"""
from __future__ import annotations

_SBOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)

_INV_SBOX = [0] * 256
for _i, _v in enumerate(_SBOX):
    _INV_SBOX[_v] = _i
_INV_SBOX = tuple(_INV_SBOX)

_RCON = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40)


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1)


def _gmul(a: int, b: int) -> int:
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        a = _xtime(a)
        b >>= 1
    return p


_MUL9 = tuple(_gmul(i, 9) for i in range(256))
_MUL11 = tuple(_gmul(i, 11) for i in range(256))
_MUL13 = tuple(_gmul(i, 13) for i in range(256))
_MUL14 = tuple(_gmul(i, 14) for i in range(256))
_MUL2 = tuple(_xtime(i) for i in range(256))
_MUL3 = tuple(_xtime(i) ^ i for i in range(256))


def _expand_key_256(key: bytes) -> list:
    if len(key) != 32:
        raise ValueError("AES-256 key must be 32 bytes")
    w = [list(key[i:i + 4]) for i in range(0, 32, 4)]
    for i in range(8, 60):
        temp = list(w[i - 1])
        if i % 8 == 0:
            temp = [
                _SBOX[temp[1]] ^ _RCON[i // 8],
                _SBOX[temp[2]],
                _SBOX[temp[3]],
                _SBOX[temp[0]],
            ]
        elif i % 8 == 4:
            # FIPS-197 AES-256 特有步骤：Nk > 6 且 i mod Nk == 4 时必须执行 SubWord
            temp = [_SBOX[b] for b in temp]
        prev = w[i - 8]
        w.append([prev[j] ^ temp[j] for j in range(4)])
    return [bytes(b for word in w[r * 4:(r + 1) * 4] for b in word) for r in range(15)]


def _xor_block(a: bytes, b: bytes) -> list:
    return [a[i] ^ b[i] for i in range(16)]


def _decrypt_block(block: bytes, round_keys: list) -> bytes:
    s = _xor_block(block, round_keys[14])
    for r in range(13, 0, -1):
        # InvShiftRows
        s = [
            s[0], s[13], s[10], s[7],
            s[4], s[1], s[14], s[11],
            s[8], s[5], s[2], s[15],
            s[12], s[9], s[6], s[3],
        ]
        # InvSubBytes
        s = [_INV_SBOX[b] for b in s]
        # AddRoundKey
        rk = round_keys[r]
        s = [s[i] ^ rk[i] for i in range(16)]
        # InvMixColumns
        ns = [0] * 16
        for c in range(0, 16, 4):
            a0, a1, a2, a3 = s[c], s[c + 1], s[c + 2], s[c + 3]
            ns[c] = _MUL14[a0] ^ _MUL11[a1] ^ _MUL13[a2] ^ _MUL9[a3]
            ns[c + 1] = _MUL9[a0] ^ _MUL14[a1] ^ _MUL11[a2] ^ _MUL13[a3]
            ns[c + 2] = _MUL13[a0] ^ _MUL9[a1] ^ _MUL14[a2] ^ _MUL11[a3]
            ns[c + 3] = _MUL11[a0] ^ _MUL13[a1] ^ _MUL9[a2] ^ _MUL14[a3]
        s = ns
    # Final round
    s = [
        s[0], s[13], s[10], s[7],
        s[4], s[1], s[14], s[11],
        s[8], s[5], s[2], s[15],
        s[12], s[9], s[6], s[3],
    ]
    rk0 = round_keys[0]
    return bytes(_INV_SBOX[s[i]] ^ rk0[i] for i in range(16))


def _encrypt_block(block: bytes, round_keys: list) -> bytes:
    s = _xor_block(block, round_keys[0])
    for r in range(1, 14):
        s = [_SBOX[b] for b in s]
        s = [
            s[0], s[5], s[10], s[15],
            s[4], s[9], s[14], s[3],
            s[8], s[13], s[2], s[7],
            s[12], s[1], s[6], s[11],
        ]
        ns = [0] * 16
        for c in range(0, 16, 4):
            a0, a1, a2, a3 = s[c], s[c + 1], s[c + 2], s[c + 3]
            ns[c] = _MUL2[a0] ^ _MUL3[a1] ^ a2 ^ a3
            ns[c + 1] = a0 ^ _MUL2[a1] ^ _MUL3[a2] ^ a3
            ns[c + 2] = a0 ^ a1 ^ _MUL2[a2] ^ _MUL3[a3]
            ns[c + 3] = _MUL3[a0] ^ a1 ^ a2 ^ _MUL2[a3]
        rk = round_keys[r]
        s = [ns[i] ^ rk[i] for i in range(16)]
    s = [_SBOX[b] for b in s]
    s = [
        s[0], s[5], s[10], s[15],
        s[4], s[9], s[14], s[3],
        s[8], s[13], s[2], s[7],
        s[12], s[1], s[6], s[11],
    ]
    rk14 = round_keys[14]
    return bytes(s[i] ^ rk14[i] for i in range(16))


def aes256_cbc_decrypt_raw(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    """无去填充 AES-256-CBC 解密（ciphertext 长度须为 16 的倍数）。"""
    if len(iv) != 16:
        raise ValueError("AES-CBC IV must be 16 bytes")
    if len(ciphertext) % 16 != 0:
        raise ValueError("AES-CBC ciphertext length must be a multiple of 16")
    rks = _expand_key_256(key)
    out = bytearray()
    prev = bytes(iv)
    for off in range(0, len(ciphertext), 16):
        blk = ciphertext[off:off + 16]
        dec = _decrypt_block(blk, rks)
        out.extend(dec[i] ^ prev[i] for i in range(16))
        prev = blk
    return bytes(out)


def aes256_cbc_encrypt_raw(plaintext: bytes, key: bytes, iv: bytes) -> bytes:
    """无填充 AES-256-CBC 加密（供单元测试与向量校验使用）。"""
    if len(iv) != 16:
        raise ValueError("AES-CBC IV must be 16 bytes")
    if len(plaintext) % 16 != 0:
        raise ValueError("AES-CBC plaintext length must be a multiple of 16")
    rks = _expand_key_256(key)
    out = bytearray()
    prev = bytes(iv)
    for off in range(0, len(plaintext), 16):
        x = bytes(plaintext[off + i] ^ prev[i] for i in range(16))
        enc = _encrypt_block(x, rks)
        out.extend(enc)
        prev = enc
    return bytes(out)


__all__ = ["aes256_cbc_decrypt_raw", "aes256_cbc_encrypt_raw"]
