"""Module 01: AES-CBC PKCS#7 Padding Validation & Oracle Leakage Analysis.

Demonstrates how distinguishable padding errors (``InvalidPaddingError`` vs
``InvalidPlaintextError``) in unauthenticated AES-CBC decryption create a
side-channel oracle that permits full byte-by-byte plaintext recovery without
knowing the secret key.

Pairs the local in-memory vulnerable oracle and analytical solver with a
hardened ``AuthenticatedAES`` reference implementation (Encrypt-then-MAC using
AES-128-CBC + HMAC-SHA256 with RFC 5869 HKDF-SHA256 subkey derivation, or
AES-GCM when ``cryptography`` is available).
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass

from cipherbreak._aes import AES128, BLOCK_SIZE, HAS_CRYPTOGRAPHY, xor_bytes

if HAS_CRYPTOGRAPHY:
    from cryptography.exceptions import InvalidTag as _CryptoInvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _CryptoAESGCM


class InvalidPaddingError(ValueError):
    """Raised when PKCS#7 padding validation fails."""


class InvalidPlaintextError(ValueError):
    """Raised when unpadded plaintext fails application-level parsing (e.g. UTF-8)."""


class AuthenticationError(ValueError):
    """Raised when AEAD / MAC verification fails prior to decryption."""


def hkdf_sha256(
    ikm: bytes,
    *,
    length: int,
    salt: bytes = b"",
    info: bytes = b"",
) -> bytes:
    """Derive ``length`` bytes of key material using RFC 5869 HKDF-SHA256."""
    hash_len = 32
    if not ikm:
        raise ValueError("HKDF input keying material (ikm) must be non-empty.")
    if not 1 <= length <= 255 * hash_len:
        raise ValueError(f"HKDF length must be in [1, {255 * hash_len}].")

    effective_salt = salt if salt else (b"\x00" * hash_len)
    prk = hmac.new(effective_salt, ikm, hashlib.sha256).digest()

    okm = bytearray()
    t_prev = b""
    blocks = (length + hash_len - 1) // hash_len
    for counter in range(1, blocks + 1):
        t_prev = hmac.new(prk, t_prev + info + bytes([counter]), hashlib.sha256).digest()
        okm.extend(t_prev)
    return bytes(okm[:length])


def pkcs7_pad(data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    """Apply PKCS#7 padding to ``data``."""
    if (
        isinstance(block_size, bool)
        or not isinstance(block_size, int)
        or not 1 <= block_size <= 255
    ):
        raise ValueError("Block size must be an integer in [1, 255].")
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len] * pad_len)


def pkcs7_unpad(padded: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    """Validate and remove PKCS#7 padding without data-dependent early exit."""
    if (
        isinstance(block_size, bool)
        or not isinstance(block_size, int)
        or not 1 <= block_size <= 255
    ):
        raise ValueError("Block size must be an integer in [1, 255].")
    if not padded or len(padded) % block_size != 0:
        raise InvalidPaddingError("Invalid PKCS#7 padding.")

    pad_len = padded[-1]
    # Check 1 <= pad_len <= block_size and verify trailing bytes over a fixed
    # block_size window so validation work does not depend on pad_len.
    valid_range = 1 <= pad_len <= block_size
    tail = padded[-block_size:]
    mismatch = 0
    for idx in range(block_size):
        # Byte at tail[idx] is part of padding iff idx >= block_size - pad_len
        in_pad = valid_range and (idx >= block_size - pad_len)
        if in_pad:
            mismatch |= tail[idx] ^ pad_len

    if not valid_range or mismatch != 0:
        raise InvalidPaddingError("Invalid PKCS#7 padding.")
    return padded[:-pad_len]


def aes_cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    """Encrypt ``plaintext`` using AES-128-CBC with PKCS#7 padding."""
    if len(iv) != BLOCK_SIZE:
        raise ValueError("CBC IV must be 16 bytes.")
    cipher = AES128(key)
    padded = pkcs7_pad(plaintext, BLOCK_SIZE)
    prev = iv
    blocks: list[bytes] = []
    for offset in range(0, len(padded), BLOCK_SIZE):
        block = padded[offset : offset + BLOCK_SIZE]
        ct_block = cipher.encrypt_block(xor_bytes(block, prev))
        blocks.append(ct_block)
        prev = ct_block
    return b"".join(blocks)


def aes_cbc_decrypt_raw(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    """Decrypt ``ciphertext`` using AES-128-CBC without removing padding."""
    if len(iv) != BLOCK_SIZE:
        raise ValueError("CBC IV must be 16 bytes.")
    if not ciphertext or len(ciphertext) % BLOCK_SIZE != 0:
        raise InvalidPaddingError("Ciphertext must be a positive multiple of 16 bytes.")
    cipher = AES128(key)
    prev = iv
    blocks: list[bytes] = []
    for offset in range(0, len(ciphertext), BLOCK_SIZE):
        ct_block = ciphertext[offset : offset + BLOCK_SIZE]
        pt_block = xor_bytes(cipher.decrypt_block(ct_block), prev)
        blocks.append(pt_block)
        prev = ct_block
    return b"".join(blocks)


class VulnerableCBCOracle:
    """Local in-memory unauthenticated CBC service that leaks PKCS#7 padding validity.

    This simulates a classic architectural flaw: decrypting an unauthenticated
    ciphertext and raising distinct errors for PKCS#7 unpadding failure vs.
    application-level UTF-8 decoding failure.
    """

    def __init__(self, key: bytes) -> None:
        if len(key) != 16:
            raise ValueError("AES-128 key must be 16 bytes.")
        self._key = key
        self.query_count = 0

    def encrypt_secret(self, plaintext: bytes, *, iv: bytes | None = None) -> tuple[bytes, bytes]:
        """Encrypt a secret under the oracle's key, returning ``(iv, ciphertext)``."""
        iv_bytes = iv if iv is not None else secrets.token_bytes(BLOCK_SIZE)
        return iv_bytes, aes_cbc_encrypt(self._key, iv_bytes, plaintext)

    def decrypt_and_parse(self, iv: bytes, ciphertext: bytes) -> str:
        """Decrypt and decode UTF-8, leaking padding errors before plaintext errors."""
        self.query_count += 1
        padded = aes_cbc_decrypt_raw(self._key, iv, ciphertext)
        unpadded = pkcs7_unpad(padded, BLOCK_SIZE)
        try:
            return unpadded.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise InvalidPlaintextError("Valid padding, but plaintext is not valid UTF-8.") from exc

    def has_valid_padding(self, iv: bytes, ciphertext: bytes) -> bool:
        """Boolean oracle wrapper reflecting the distinguishable exception channel."""
        try:
            self.decrypt_and_parse(iv, ciphertext)
            return True
        except InvalidPaddingError:
            return False
        except InvalidPlaintextError:
            # Application-layer error proves PKCS#7 padding succeeded!
            return True


@dataclass(frozen=True)
class PaddingRecoveryResult:
    """Outcome of analytical CBC padding-oracle byte recovery."""

    recovered_plaintext: bytes
    padded_plaintext: bytes
    oracle_queries: int
    blocks_recovered: int


def _recover_single_block(
    oracle: VulnerableCBCOracle,
    prev_block: bytes,
    target_block: bytes,
) -> bytes:
    """Recover one 16-byte plaintext block P_i given C_{i-1} and C_i.

    Using the CBC decryption equation:
        P_i = D_K(C_i) ^ C_{i-1}
    Let I_i = D_K(C_i) be the intermediate decryption state. By choosing a crafted
    previous block C'_{i-1} such that I_i ^ C'_{i-1} ends with valid PKCS#7 padding
    [pad_val, ..., pad_val], we deduce each byte of I_i from right to left:
        I_i[idx] = C'_{i-1}[idx] ^ pad_val
        P_i[idx] = I_i[idx] ^ C_{i-1}[idx]
    """
    intermediate = bytearray(BLOCK_SIZE)
    plaintext = bytearray(BLOCK_SIZE)

    for pad_val in range(1, BLOCK_SIZE + 1):
        idx = BLOCK_SIZE - pad_val
        crafted = bytearray(BLOCK_SIZE)

        # Force trailing bytes [idx+1 .. 15] to decrypt to pad_val
        for j in range(idx + 1, BLOCK_SIZE):
            crafted[j] = intermediate[j] ^ pad_val

        found_guess: int | None = None
        for guess in range(256):
            crafted[idx] = guess
            if oracle.has_valid_padding(bytes(crafted), target_block):
                # Guard against false-positive multi-byte padding when pad_val == 1
                # (e.g., if I_i[14] == 0x02 and guess produces 0x02 at idx 15).
                # For pad_val >= 2, byte 15 is already fixed to pad_val, so PKCS#7
                # strictly requires pad_len == pad_val and no ambiguity can arise.
                if pad_val == 1 and idx > 0:
                    verify = bytearray(crafted)
                    verify[idx - 1] ^= 0x01
                    if not oracle.has_valid_padding(bytes(verify), target_block):
                        continue
                found_guess = guess
                break

        if found_guess is None:
            raise RuntimeError(f"Failed to recover byte at offset {idx} (pad_val={pad_val}).")

        intermediate[idx] = found_guess ^ pad_val
        plaintext[idx] = intermediate[idx] ^ prev_block[idx]

    return bytes(plaintext)


def recover_plaintext_from_oracle(
    oracle: VulnerableCBCOracle,
    iv: bytes,
    ciphertext: bytes,
) -> PaddingRecoveryResult:
    """Recover the full plaintext of a multi-block CBC ciphertext using only the padding oracle."""
    if len(iv) != BLOCK_SIZE or not ciphertext or len(ciphertext) % BLOCK_SIZE != 0:
        raise ValueError("Invalid IV or ciphertext block alignment.")

    start_queries = oracle.query_count
    blocks = [iv] + [ciphertext[i : i + BLOCK_SIZE] for i in range(0, len(ciphertext), BLOCK_SIZE)]

    recovered_blocks: list[bytes] = []
    for i in range(1, len(blocks)):
        recovered_blocks.append(_recover_single_block(oracle, blocks[i - 1], blocks[i]))

    padded_plaintext = b"".join(recovered_blocks)
    unpadded_plaintext = pkcs7_unpad(padded_plaintext, BLOCK_SIZE)
    return PaddingRecoveryResult(
        recovered_plaintext=unpadded_plaintext,
        padded_plaintext=padded_plaintext,
        oracle_queries=oracle.query_count - start_queries,
        blocks_recovered=len(recovered_blocks),
    )


class AuthenticatedAES:
    """Hardened AEAD / Encrypt-then-MAC reference implementation.

    Supports two authenticated modes:
    - ``"etm"`` (default, zero-dependency): AES-128-CBC + HMAC-SHA256 in
      Encrypt-then-MAC order with RFC 5869 HKDF-SHA256 domain-separated
      encryption and MAC subkeys, canonical length-framed associated data, and
      constant-time tag verification strictly before decryption or unpadding.
    - ``"gcm"`` (when ``cryptography`` is installed): AES-128-GCM AEAD.
    """

    def __init__(
        self,
        master_key: bytes,
        *,
        mode: str = "etm",
        hkdf_salt: bytes = b"cipherbreak-hkdf-salt-v1",
    ) -> None:
        if len(master_key) != 16:
            raise ValueError("Master key must be 16 bytes.")
        if mode not in {"etm", "gcm"}:
            raise ValueError("Mode must be 'etm' or 'gcm'.")
        if mode == "gcm" and not HAS_CRYPTOGRAPHY:
            raise RuntimeError("AES-GCM mode requires the 'cryptography' package; use mode='etm'.")

        self.mode = mode
        # RFC 5869 HKDF-SHA256 domain-separated subkeys across all modes
        self._enc_key = hkdf_sha256(
            master_key,
            length=16,
            salt=hkdf_salt,
            info=b"cipherbreak-etm-aes128-cbc-enc-v1",
        )
        self._mac_key = hkdf_sha256(
            master_key,
            length=32,
            salt=hkdf_salt,
            info=b"cipherbreak-etm-hmac-sha256-mac-v1",
        )
        self._gcm_key = hkdf_sha256(
            master_key,
            length=16,
            salt=hkdf_salt,
            info=b"cipherbreak-aead-aes128-gcm-v1",
        )

    def _compute_tag(self, iv: bytes, ciphertext: bytes, associated_data: bytes) -> bytes:
        mac = hmac.new(self._mac_key, digestmod=hashlib.sha256)
        mac.update(len(associated_data).to_bytes(8, "big"))
        mac.update(associated_data)
        mac.update(len(iv).to_bytes(8, "big"))
        mac.update(iv)
        mac.update(len(ciphertext).to_bytes(8, "big"))
        mac.update(ciphertext)
        return mac.digest()

    def encrypt(
        self,
        plaintext: bytes,
        *,
        associated_data: bytes = b"",
        nonce: bytes | None = None,
    ) -> bytes:
        """Encrypt and authenticate ``plaintext``; returns ``nonce || ciphertext || tag``."""
        if self.mode == "gcm":
            iv = nonce if nonce is not None else secrets.token_bytes(12)
            if len(iv) != 12:
                raise ValueError("AES-GCM nonce must be 12 bytes.")
            ct_and_tag = _CryptoAESGCM(self._gcm_key).encrypt(iv, plaintext, associated_data)
            return iv + ct_and_tag

        iv = nonce if nonce is not None else secrets.token_bytes(BLOCK_SIZE)
        if len(iv) != BLOCK_SIZE:
            raise ValueError("Encrypt-then-MAC IV must be 16 bytes.")
        ciphertext = aes_cbc_encrypt(self._enc_key, iv, plaintext)
        tag = self._compute_tag(iv, ciphertext, associated_data)
        return iv + ciphertext + tag

    def decrypt(self, token: bytes, *, associated_data: bytes = b"") -> bytes:
        """Verify authentication tag in constant time before any decryption or unpadding."""
        if self.mode == "gcm":
            if len(token) < 12 + 16:
                raise AuthenticationError("Authentication failed.")
            iv, ct_and_tag = token[:12], token[12:]
            try:
                return _CryptoAESGCM(self._gcm_key).decrypt(iv, ct_and_tag, associated_data)
            except _CryptoInvalidTag as exc:
                raise AuthenticationError("Authentication failed.") from exc

        min_len = BLOCK_SIZE + BLOCK_SIZE + 32
        if len(token) < min_len:
            raise AuthenticationError("Authentication failed.")

        iv = token[:BLOCK_SIZE]
        tag = token[-32:]
        ciphertext = token[BLOCK_SIZE:-32]

        # Verify MAC first over arbitrary token bytes so unaligned ciphertexts
        # never leak InvalidPaddingError vs AuthenticationError.
        expected_tag = self._compute_tag(iv, ciphertext, associated_data)
        tag_ok = hmac.compare_digest(tag, expected_tag)
        aligned_ok = len(ciphertext) >= BLOCK_SIZE and (len(ciphertext) % BLOCK_SIZE == 0)
        if not (tag_ok and aligned_ok):
            raise AuthenticationError("Authentication failed.")

        padded = aes_cbc_decrypt_raw(self._enc_key, iv, ciphertext)
        return pkcs7_unpad(padded, BLOCK_SIZE)
