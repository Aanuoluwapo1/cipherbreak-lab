"""Pure-Python FIPS 197 AES-128 block primitive with optional cryptography backend.

Provides a zero-dependency, offline-reproducible AES-128 single-block encrypt/decrypt
engine verified against NIST FIPS 197 Appendix B and Appendix C.1 test vectors.
If ``cryptography`` is installed locally, single-block calls can optionally delegate
to it, while the pure-Python implementation ensures deterministic offline execution.
"""

from __future__ import annotations

try:
    from cryptography.hazmat.primitives.ciphers import Cipher as _CryptoCipher
    from cryptography.hazmat.primitives.ciphers import algorithms as _crypto_algorithms
    from cryptography.hazmat.primitives.ciphers import modes as _crypto_modes

    HAS_CRYPTOGRAPHY = True
except ImportError:
    HAS_CRYPTOGRAPHY = False

BLOCK_SIZE = 16

# FIPS 197 Figure 7: Substitution box (S-box)
# fmt: off
_SBOX: tuple[int, ...] = (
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
# fmt: on

# FIPS 197 Figure 14: Inverse S-box
_INV_SBOX: tuple[int, ...] = tuple(_SBOX.index(i) for i in range(256))

_RCON: tuple[int, ...] = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1)


def _gmul(a: int, b: int) -> int:
    result = 0
    for _ in range(8):
        if b & 1:
            result ^= a
        a = _xtime(a)
        b >>= 1
    return result


# Precomputed GF(2^8) multiplication tables for fast MixColumns / InvMixColumns
_MUL2 = tuple(_xtime(i) for i in range(256))
_MUL3 = tuple(_xtime(i) ^ i for i in range(256))
_MUL9 = tuple(_gmul(i, 9) for i in range(256))
_MUL11 = tuple(_gmul(i, 11) for i in range(256))
_MUL13 = tuple(_gmul(i, 13) for i in range(256))
_MUL14 = tuple(_gmul(i, 14) for i in range(256))


def _expand_key_128(key: bytes) -> list[bytes]:
    if len(key) != 16:
        raise ValueError("AES-128 requires a 16-byte key.")
    words: list[list[int]] = [list(key[i : i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        temp = words[i - 1].copy()
        if i % 4 == 0:
            temp = [_SBOX[temp[1]] ^ _RCON[i // 4], _SBOX[temp[2]], _SBOX[temp[3]], _SBOX[temp[0]]]
        prev = words[i - 4]
        words.append([prev[j] ^ temp[j] for j in range(4)])
    return [
        bytes(words[r * 4] + words[r * 4 + 1] + words[r * 4 + 2] + words[r * 4 + 3])
        for r in range(11)
    ]


class AES128:
    """FIPS 197 AES-128 single-block cipher (ECB primitive)."""

    def __init__(self, key: bytes, *, prefer_native: bool = True) -> None:
        if len(key) != 16:
            raise ValueError("AES-128 key must be exactly 16 bytes.")
        self._key = key
        self._use_native = prefer_native and HAS_CRYPTOGRAPHY
        self._round_keys = _expand_key_128(key) if not self._use_native else []

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != BLOCK_SIZE:
            raise ValueError("AES block must be exactly 16 bytes.")
        if self._use_native:
            cipher = _CryptoCipher(_crypto_algorithms.AES(self._key), _crypto_modes.ECB())
            enc = cipher.encryptor()
            return enc.update(block) + enc.finalize()
        return self._encrypt_block_pure(block)

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != BLOCK_SIZE:
            raise ValueError("AES block must be exactly 16 bytes.")
        if self._use_native:
            cipher = _CryptoCipher(_crypto_algorithms.AES(self._key), _crypto_modes.ECB())
            dec = cipher.decryptor()
            return dec.update(block) + dec.finalize()
        return self._decrypt_block_pure(block)

    def _encrypt_block_pure(self, block: bytes) -> bytes:
        rk = self._round_keys
        s = [b ^ k for b, k in zip(block, rk[0], strict=True)]

        for rnd in range(1, 10):
            # SubBytes + ShiftRows
            t0 = _SBOX[s[0]]
            t1 = _SBOX[s[5]]
            t2 = _SBOX[s[10]]
            t3 = _SBOX[s[15]]

            t4 = _SBOX[s[4]]
            t5 = _SBOX[s[9]]
            t6 = _SBOX[s[14]]
            t7 = _SBOX[s[3]]

            t8 = _SBOX[s[8]]
            t9 = _SBOX[s[13]]
            t10 = _SBOX[s[2]]
            t11 = _SBOX[s[7]]

            t12 = _SBOX[s[12]]
            t13 = _SBOX[s[1]]
            t14 = _SBOX[s[6]]
            t15 = _SBOX[s[11]]

            # MixColumns + AddRoundKey
            k = rk[rnd]
            s = [
                _MUL2[t0] ^ _MUL3[t1] ^ t2 ^ t3 ^ k[0],
                t0 ^ _MUL2[t1] ^ _MUL3[t2] ^ t3 ^ k[1],
                t0 ^ t1 ^ _MUL2[t2] ^ _MUL3[t3] ^ k[2],
                _MUL3[t0] ^ t1 ^ t2 ^ _MUL2[t3] ^ k[3],
                _MUL2[t4] ^ _MUL3[t5] ^ t6 ^ t7 ^ k[4],
                t4 ^ _MUL2[t5] ^ _MUL3[t6] ^ t7 ^ k[5],
                t4 ^ t5 ^ _MUL2[t6] ^ _MUL3[t7] ^ k[6],
                _MUL3[t4] ^ t5 ^ t6 ^ _MUL2[t7] ^ k[7],
                _MUL2[t8] ^ _MUL3[t9] ^ t10 ^ t11 ^ k[8],
                t8 ^ _MUL2[t9] ^ _MUL3[t10] ^ t11 ^ k[9],
                t8 ^ t9 ^ _MUL2[t10] ^ _MUL3[t11] ^ k[10],
                _MUL3[t8] ^ t9 ^ t10 ^ _MUL2[t11] ^ k[11],
                _MUL2[t12] ^ _MUL3[t13] ^ t14 ^ t15 ^ k[12],
                t12 ^ _MUL2[t13] ^ _MUL3[t14] ^ t15 ^ k[13],
                t12 ^ t13 ^ _MUL2[t14] ^ _MUL3[t15] ^ k[14],
                _MUL3[t12] ^ t13 ^ t14 ^ _MUL2[t15] ^ k[15],
            ]

        # Final round (no MixColumns)
        k = rk[10]
        return bytes(
            [
                _SBOX[s[0]] ^ k[0],
                _SBOX[s[5]] ^ k[1],
                _SBOX[s[10]] ^ k[2],
                _SBOX[s[15]] ^ k[3],
                _SBOX[s[4]] ^ k[4],
                _SBOX[s[9]] ^ k[5],
                _SBOX[s[14]] ^ k[6],
                _SBOX[s[3]] ^ k[7],
                _SBOX[s[8]] ^ k[8],
                _SBOX[s[13]] ^ k[9],
                _SBOX[s[2]] ^ k[10],
                _SBOX[s[7]] ^ k[11],
                _SBOX[s[12]] ^ k[12],
                _SBOX[s[1]] ^ k[13],
                _SBOX[s[6]] ^ k[14],
                _SBOX[s[11]] ^ k[15],
            ]
        )

    def _decrypt_block_pure(self, block: bytes) -> bytes:
        rk = self._round_keys
        s = [b ^ k for b, k in zip(block, rk[10], strict=True)]

        for rnd in range(9, 0, -1):
            # InvShiftRows + InvSubBytes
            t0 = _INV_SBOX[s[0]]
            t1 = _INV_SBOX[s[13]]
            t2 = _INV_SBOX[s[10]]
            t3 = _INV_SBOX[s[7]]

            t4 = _INV_SBOX[s[4]]
            t5 = _INV_SBOX[s[1]]
            t6 = _INV_SBOX[s[14]]
            t7 = _INV_SBOX[s[11]]

            t8 = _INV_SBOX[s[8]]
            t9 = _INV_SBOX[s[5]]
            t10 = _INV_SBOX[s[2]]
            t11 = _INV_SBOX[s[15]]

            t12 = _INV_SBOX[s[12]]
            t13 = _INV_SBOX[s[9]]
            t14 = _INV_SBOX[s[6]]
            t15 = _INV_SBOX[s[3]]

            # AddRoundKey
            k = rk[rnd]
            a0, a1, a2, a3 = t0 ^ k[0], t1 ^ k[1], t2 ^ k[2], t3 ^ k[3]
            a4, a5, a6, a7 = t4 ^ k[4], t5 ^ k[5], t6 ^ k[6], t7 ^ k[7]
            a8, a9, a10, a11 = t8 ^ k[8], t9 ^ k[9], t10 ^ k[10], t11 ^ k[11]
            a12, a13, a14, a15 = t12 ^ k[12], t13 ^ k[13], t14 ^ k[14], t15 ^ k[15]

            # InvMixColumns
            s = [
                _MUL14[a0] ^ _MUL11[a1] ^ _MUL13[a2] ^ _MUL9[a3],
                _MUL9[a0] ^ _MUL14[a1] ^ _MUL11[a2] ^ _MUL13[a3],
                _MUL13[a0] ^ _MUL9[a1] ^ _MUL14[a2] ^ _MUL11[a3],
                _MUL11[a0] ^ _MUL13[a1] ^ _MUL9[a2] ^ _MUL14[a3],
                _MUL14[a4] ^ _MUL11[a5] ^ _MUL13[a6] ^ _MUL9[a7],
                _MUL9[a4] ^ _MUL14[a5] ^ _MUL11[a6] ^ _MUL13[a7],
                _MUL13[a4] ^ _MUL9[a5] ^ _MUL14[a6] ^ _MUL11[a7],
                _MUL11[a4] ^ _MUL13[a5] ^ _MUL9[a6] ^ _MUL14[a7],
                _MUL14[a8] ^ _MUL11[a9] ^ _MUL13[a10] ^ _MUL9[a11],
                _MUL9[a8] ^ _MUL14[a9] ^ _MUL11[a10] ^ _MUL13[a11],
                _MUL13[a8] ^ _MUL9[a9] ^ _MUL14[a10] ^ _MUL11[a11],
                _MUL11[a8] ^ _MUL13[a9] ^ _MUL9[a10] ^ _MUL14[a11],
                _MUL14[a12] ^ _MUL11[a13] ^ _MUL13[a14] ^ _MUL9[a15],
                _MUL9[a12] ^ _MUL14[a13] ^ _MUL11[a14] ^ _MUL13[a15],
                _MUL13[a12] ^ _MUL9[a13] ^ _MUL14[a14] ^ _MUL11[a15],
                _MUL11[a12] ^ _MUL13[a13] ^ _MUL9[a14] ^ _MUL14[a15],
            ]

        k = rk[0]
        return bytes(
            [
                _INV_SBOX[s[0]] ^ k[0],
                _INV_SBOX[s[13]] ^ k[1],
                _INV_SBOX[s[10]] ^ k[2],
                _INV_SBOX[s[7]] ^ k[3],
                _INV_SBOX[s[4]] ^ k[4],
                _INV_SBOX[s[1]] ^ k[5],
                _INV_SBOX[s[14]] ^ k[6],
                _INV_SBOX[s[11]] ^ k[7],
                _INV_SBOX[s[8]] ^ k[8],
                _INV_SBOX[s[5]] ^ k[9],
                _INV_SBOX[s[2]] ^ k[10],
                _INV_SBOX[s[15]] ^ k[11],
                _INV_SBOX[s[12]] ^ k[12],
                _INV_SBOX[s[9]] ^ k[13],
                _INV_SBOX[s[6]] ^ k[14],
                _INV_SBOX[s[3]] ^ k[15],
            ]
        )


def xor_bytes(a: bytes, b: bytes) -> bytes:
    """Return the byte-wise XOR of two equal-length byte strings."""
    if len(a) != len(b):
        raise ValueError(f"XOR length mismatch: {len(a)} != {len(b)}")
    return bytes(x ^ y for x, y in zip(a, b, strict=True))
