"""Module 02: AES-CTR Stream Cipher Keystream Reuse Analysis & Remediation.

Demonstrates why reusing a ``(key, nonce)`` pair in AES-CTR completely breaks
confidentiality:
    C_1 = P_1 ^ KS,   C_2 = P_2 ^ KS  ==>  C_1 ^ C_2 = P_1 ^ P_2

Provides:
- Deterministic AES-128-CTR encryption/decryption with 64-bit block-counter
  overflow protection.
- Crib-dragging analysis across ``C_1 ^ C_2`` to locate plausible ASCII matches.
- Known-plaintext keystream recovery that decrypts a target ciphertext given a known
  header or substring in a sibling ciphertext encrypted under the same ``(key, nonce)``.
- ``HardenedCTR``: an intra-session unique-nonce generator combining a random 32-bit
  session prefix with a strictly monotonic 32-bit message counter (8-byte nonce
  paired with an 8-byte block counter) and duplicate-nonce rejection.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass

from cipherbreak._aes import AES128, BLOCK_SIZE

_MAX_COUNTER_64 = 1 << 64
_MAX_NONCE_COUNTER_32 = 1 << 32


def _aes_ctr_keystream(key: bytes, nonce: bytes, length: int, *, initial_counter: int = 0) -> bytes:
    """Generate ``length`` bytes of AES-128-CTR keystream.

    Nonce format: 8-byte nonce prefix || 8-byte big-endian block counter (16-byte counter block).
    Raises ``OverflowError`` rather than wrapping around if the 64-bit counter would overflow.
    """
    if len(nonce) != 8:
        raise ValueError("CTR nonce must be 8 bytes (paired with an 8-byte counter).")
    if length < 0:
        raise ValueError("Keystream length must be non-negative.")
    if initial_counter < 0:
        raise ValueError("Initial counter must be non-negative.")

    blocks_needed = (length + BLOCK_SIZE - 1) // BLOCK_SIZE
    if initial_counter + blocks_needed > _MAX_COUNTER_64:
        raise OverflowError("CTR 64-bit block counter overflow; refusing to wrap keystream.")

    cipher = AES128(key)
    chunks: list[bytes] = []
    for i in range(blocks_needed):
        counter_val = initial_counter + i
        counter_block = nonce + counter_val.to_bytes(8, "big")
        chunks.append(cipher.encrypt_block(counter_block))
    return b"".join(chunks)[:length]


def aes_ctr_crypt(key: bytes, nonce: bytes, data: bytes, *, initial_counter: int = 0) -> bytes:
    """Encrypt or decrypt ``data`` using deterministic AES-128-CTR."""
    keystream = _aes_ctr_keystream(key, nonce, len(data), initial_counter=initial_counter)
    return bytes(d ^ k for d, k in zip(data, keystream, strict=True))


def xor_ciphertexts(c1: bytes, c2: bytes) -> bytes:
    """Return ``C_1 ^ C_2`` over the overlapping prefix ``min(len(c1), len(c2))``."""
    overlap = min(len(c1), len(c2))
    return bytes(a ^ b for a, b in zip(c1[:overlap], c2[:overlap], strict=True))


@dataclass(frozen=True)
class CribMatch:
    """Candidate plaintext fragment produced by sliding a crib over ``C_1 ^ C_2``."""

    offset: int
    recovered_fragment: bytes
    printable_ratio: float


def _printable_ascii_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    printable = sum(1 for b in data if 32 <= b <= 126 or b in (9, 10, 13))
    return printable / len(data)


def crib_drag(
    c1: bytes,
    c2: bytes,
    crib: bytes,
    *,
    min_printable_ratio: float = 0.9,
) -> list[CribMatch]:
    """Slide ``crib`` across ``C_1 ^ C_2`` and return offsets yielding printable ASCII.

    Note: Because ``C_1 ^ C_2 == P_1 ^ P_2`` is symmetric, a match indicates that ``crib``
    aligns with *either* ``P_1`` or ``P_2`` (yielding the other's substring), and the
    printable-ASCII heuristic does not apply to compressed or random binary payloads.
    """
    if not crib:
        raise ValueError("Crib must be non-empty.")
    if not 0.0 <= min_printable_ratio <= 1.0:
        raise ValueError("min_printable_ratio must be between 0.0 and 1.0.")

    xored = xor_ciphertexts(c1, c2)
    if len(crib) > len(xored):
        return []

    matches: list[CribMatch] = []
    for offset in range(len(xored) - len(crib) + 1):
        window = xored[offset : offset + len(crib)]
        candidate = bytes(w ^ c for w, c in zip(window, crib, strict=True))
        ratio = _printable_ascii_ratio(candidate)
        if ratio >= min_printable_ratio:
            matches.append(
                CribMatch(offset=offset, recovered_fragment=candidate, printable_ratio=ratio)
            )
    return matches


@dataclass(frozen=True)
class CTRRecoveryResult:
    """Result of known-plaintext keystream recovery under CTR nonce reuse."""

    recovered_keystream: bytes
    recovered_target_plaintext: bytes
    bytes_recovered: int


def recover_keystream_from_known_plaintext(
    known_ciphertext: bytes,
    known_plaintext: bytes,
    target_ciphertext: bytes,
    *,
    offset: int = 0,
) -> CTRRecoveryResult:
    """Reconstruct shared CTR keystream from ``(C_known, P_known)`` and decrypt ``C_target``.

    Given ``KS[offset : offset + L] = C_known[offset : offset + L] ^ P_known``,
    the target plaintext slice is recovered directly as:
        ``P_target[offset : offset + L] = C_target[offset : offset + L] ^ KS[...]``
    """
    if offset < 0:
        raise ValueError("Offset must be non-negative.")
    end = offset + len(known_plaintext)
    if end > len(known_ciphertext):
        raise ValueError("Known plaintext exceeds known ciphertext bounds.")

    ks_slice = bytes(
        c ^ p
        for c, p in zip(
            known_ciphertext[offset:end],
            known_plaintext,
            strict=True,
        )
    )
    target_end = min(end, len(target_ciphertext))
    if target_end <= offset:
        return CTRRecoveryResult(
            recovered_keystream=ks_slice,
            recovered_target_plaintext=b"",
            bytes_recovered=0,
        )

    target_slice = target_ciphertext[offset:target_end]
    recovered_target = bytes(
        c ^ k for c, k in zip(target_slice, ks_slice[: len(target_slice)], strict=True)
    )
    return CTRRecoveryResult(
        recovered_keystream=ks_slice,
        recovered_target_plaintext=recovered_target,
        bytes_recovered=len(recovered_target),
    )


class NonceReuseError(ValueError):
    """Raised when a caller attempts to reuse a nonce under the same key."""


class HardenedCTR:
    """Hardened AES-128-CTR wrapper enforcing intra-session unique nonces.

    Generates 8-byte nonces as ``4-byte random session prefix || 4-byte monotonic counter``
    and tracks all used nonces in memory to reject duplicate nonces under this instance.

    Security boundary:
    - State is tracked in memory per ``HardenedCTR`` instance; process restarts must rotate
      the encryption key (or use a wider 96/192-bit AEAD nonce) to avoid birthday collisions
      across >2^16 random 32-bit session prefixes under a static long-term key.
    - CTR provides confidentiality only (stream cipher malleability still applies); pair
      with an authentication tag (Encrypt-then-MAC or AES-GCM) when integrity is required.
    """

    def __init__(self, key: bytes, *, session_prefix: bytes | None = None) -> None:
        if len(key) != 16:
            raise ValueError("AES-128 key must be 16 bytes.")
        self._key = key
        self._prefix = session_prefix if session_prefix is not None else secrets.token_bytes(4)
        if len(self._prefix) != 4:
            raise ValueError("Session prefix must be 4 bytes.")
        self._counter = 0
        self._used_nonces: set[bytes] = set()

    def next_nonce(self) -> bytes:
        """Issue and reserve the next unused 8-byte nonce for this session."""
        while self._counter < _MAX_NONCE_COUNTER_32:
            nonce = self._prefix + self._counter.to_bytes(4, "big")
            self._counter += 1
            if nonce not in self._used_nonces:
                self._used_nonces.add(nonce)
                return nonce
        raise OverflowError("CTR 32-bit message counter exhausted; rotate key immediately.")

    def encrypt(self, plaintext: bytes, *, nonce: bytes | None = None) -> tuple[bytes, bytes]:
        """Encrypt ``plaintext`` with a unique nonce, rejecting any duplicate nonce."""
        if nonce is not None:
            if len(nonce) != 8:
                raise ValueError("CTR nonce must be 8 bytes.")
            if nonce in self._used_nonces:
                raise NonceReuseError(
                    "Refusing to encrypt: CTR nonce reuse detected under this key."
                )
            self._used_nonces.add(nonce)
            chosen_nonce = nonce
        else:
            chosen_nonce = self.next_nonce()

        return chosen_nonce, aes_ctr_crypt(self._key, chosen_nonce, plaintext)

    def decrypt(self, nonce: bytes, ciphertext: bytes) -> bytes:
        """Decrypt ``ciphertext`` using the supplied 8-byte nonce."""
        return aes_ctr_crypt(self._key, nonce, ciphertext)
