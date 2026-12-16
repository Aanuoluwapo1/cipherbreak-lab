"""Module 04: RSA Parameter Weakness Audit, Factorization & OAEP Remediation.

Covers two classic RSA implementation vulnerabilities and their mathematical solvers:
1. Close Primes (Fermat Factorization): When ``|p - q| < 2 * n^(1/4)``, ``n = a^2 - b^2``
   factors in a single step (and in small ``O(|p - q|^2 / sqrt(n))`` steps when
   ``|p - q| << n^(1/4)``), immediately exposing ``phi(n)`` and ``d``.
2. Unpadded Small Public Exponent (``e = 3``, ``m^3 < n``): When textbook RSA encrypts
   a short message without randomized padding, ``c = m^3`` never wraps modulo ``n``,
   allowing exact integer cube-root recovery.

Pairs these checks with:
- ``validate_prime_gap``: Enforces both the NIST SP 800-56B bound
  ``|p - q| > 2^(nlen/2 - 100)`` and Fermat's ``2 * ceil(n^(1/4))`` floor across all
  modulus sizes.
- ``audit_rsa_parameters``: Flags moduli below 2048 bits, close primes, and ``e < 65537``.
- ``oaep_encrypt`` / ``oaep_decrypt``: RFC 8017 RSAES-OAEP with SHA-256, MGF1, and
  uniform non-early-exiting padding validation (RFC 8017 Section 7.1.2).
"""

from __future__ import annotations

import hashlib
import hmac
import math
import secrets
from dataclasses import dataclass


@dataclass(frozen=True)
class RSAKeyPair:
    """RSA keypair representation."""

    n: int
    e: int
    d: int
    p: int
    q: int

    @property
    def bit_length(self) -> int:
        return self.n.bit_length()

    @property
    def byte_length(self) -> int:
        return (self.n.bit_length() + 7) // 8

    @property
    def phi(self) -> int:
        return (self.p - 1) * (self.q - 1)


def is_probable_prime(n: int, *, rounds: int = 24) -> bool:
    """Deterministic-witness Miller-Rabin primality test for offline key construction."""
    if isinstance(n, bool) or n < 2:
        return False
    small_primes = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
    for sp in small_primes:
        if n == sp:
            return True
        if n % sp == 0:
            return False

    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1

    bases = (
        2,
        3,
        5,
        7,
        11,
        13,
        17,
        19,
        23,
        29,
        31,
        37,
        41,
        43,
        47,
        53,
        59,
        61,
        67,
        71,
        73,
        79,
        83,
        89,
    )
    for a in bases[:rounds]:
        if a >= n:
            continue
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def next_prime(start: int) -> int:
    """Return the smallest probable prime ``>= start``."""
    if start <= 2:
        return 2
    candidate = start | 1
    while not is_probable_prime(candidate):
        candidate += 2
    return candidate


def construct_rsa_keypair(p: int, q: int, *, e: int = 65537) -> RSAKeyPair:
    """Build an ``RSAKeyPair`` from distinct odd primes ``p`` and ``q``."""
    if (
        isinstance(p, bool)
        or isinstance(q, bool)
        or p == q
        or p <= 2
        or q <= 2
        or not (is_probable_prime(p) and is_probable_prime(q))
    ):
        raise ValueError("p and q must be distinct odd primes.")
    n = p * q
    phi = (p - 1) * (q - 1)
    if isinstance(e, bool) or not (3 <= e < phi) or e % 2 == 0:
        raise ValueError("Public exponent e must be an odd integer in [3, phi(n) - 1].")
    if math.gcd(e, phi) != 1:
        raise ValueError("Public exponent e must be coprime to phi(n).")
    d = pow(e, -1, phi)
    return RSAKeyPair(n=n, e=e, d=d, p=p, q=q)


def generate_close_prime_rsa_key(
    *,
    half_bits: int = 256,
    gap_offset: int = 2**16,
    seed: bytes = b"cipherbreak-fermat-seed-v1",
    e: int = 65537,
) -> RSAKeyPair:
    """Deterministically generate a vulnerable RSA key with close primes ``|p - q|``."""
    if isinstance(half_bits, bool) or half_bits < 16:
        raise ValueError("half_bits must be >= 16.")
    if isinstance(gap_offset, bool) or gap_offset < 2:
        raise ValueError("gap_offset must be >= 2.")

    # Use SHAKE-256 so arbitrary half_bits (including >= 1024) receive full pseudo-random bits,
    # and set the top two bits (base >= 1.5 * 2^(half_bits - 1)) so p * q is exact 2 * half_bits.
    byte_len = (half_bits + 7) // 8
    digest = hashlib.shake_256(seed).digest(byte_len)
    base = int.from_bytes(digest, "big")
    base &= (1 << half_bits) - 1
    base |= 3 << (half_bits - 2)

    p = next_prime(base)
    while math.gcd(e, p - 1) != 1:
        p = next_prime(p + 2)
    q = next_prime(p + gap_offset)
    while q == p or math.gcd(e, q - 1) != 1:
        q = next_prime(q + 2)
    return construct_rsa_keypair(p, q, e=e)


@dataclass(frozen=True)
class FermatResult:
    """Result of Fermat factorization on a close-prime RSA modulus."""

    p: int
    q: int
    private_exponent_d: int | None
    steps: int


def fermat_factorize(n: int, *, e: int | None = None, max_steps: int = 1_000_000) -> FermatResult:
    """Factor ``n = p * q`` using Fermat's difference-of-squares method.

    Searches for integers ``a, b`` such that ``a^2 - n = b^2``, yielding
    ``p = a - b`` and ``q = a + b``.
    """
    if isinstance(n, bool) or n <= 3 or n % 2 == 0:
        raise ValueError("Modulus n must be an odd composite integer > 3.")
    if max_steps < 1:
        raise ValueError("max_steps must be >= 1.")
    if is_probable_prime(n):
        raise ValueError(
            "Modulus n appears to be prime; Fermat factorization requires a composite."
        )

    a = math.isqrt(n)
    if a * a < n:
        a += 1

    for step in range(1, max_steps + 1):
        b2 = a * a - n
        b = math.isqrt(b2)
        if b * b == b2:
            p = a - b
            q = a + b
            if p * q == n and p > 1 and q > 1:
                d = None
                if e is not None:
                    phi = (p - 1) * (q - 1)
                    if e < 3 or math.gcd(e, phi) != 1:
                        raise ValueError("Public exponent e is not invertible modulo phi(n).")
                    d = pow(e, -1, phi)
                return FermatResult(p=p, q=q, private_exponent_d=d, steps=step)
        a += 1

    raise RuntimeError(f"Fermat factorization did not converge within {max_steps} steps.")


def integer_cube_root(value: int) -> tuple[int, bool]:
    """Compute exact integer cube root ``floor(value^(1/3))`` and whether it is exact."""
    if isinstance(value, bool) or value < 0:
        raise ValueError("Value must be a non-negative integer.")
    if value < 2:
        return value, True

    lo = 1
    hi = 1 << ((value.bit_length() + 2) // 3 + 1)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid * mid * mid <= value:
            lo = mid
        else:
            hi = mid - 1
    return lo, (lo * lo * lo == value)


@dataclass(frozen=True)
class SmallExponentResult:
    """Result of unpadded e=3 cube-root recovery."""

    recovered_int: int
    recovered_bytes: bytes
    exact_root: bool


def textbook_rsa_encrypt(plaintext: bytes, n: int, e: int) -> int:
    """Vulnerable unpadded textbook RSA encryption: ``c = m^e mod n``.

    Note: Standard big-endian ``OS2IP`` conversion (``int.from_bytes(..., 'big')``)
    does not preserve leading ``0x00`` bytes without a framing/padding scheme.
    """
    if isinstance(n, bool) or n <= 3 or n % 2 == 0:
        raise ValueError("Modulus n must be an odd integer > 3.")
    if isinstance(e, bool) or e < 3 or e % 2 == 0:
        raise ValueError("Public exponent e must be an odd integer >= 3.")
    m = int.from_bytes(plaintext, "big")
    if m >= n:
        raise ValueError("Message integer must be smaller than modulus n.")
    return pow(m, e, n)


def recover_small_exponent_plaintext(
    ciphertext_int: int,
    *,
    e: int = 3,
    n: int | None = None,
) -> SmallExponentResult:
    """Recover plaintext from unpadded ``e=3`` RSA when ``m^3 < n`` (no modular wrap).

    Raises ``ValueError`` if ``ciphertext_int`` is outside ``[0, n - 1]`` or is not
    an exact integer cube (which holds w.h.p. whenever ``m^3 >= n`` wraps modulo ``n``
    or randomized OAEP padding is applied).
    """
    if e != 3:
        raise ValueError("This solver targets e = 3 unpadded RSA.")
    if isinstance(ciphertext_int, bool) or ciphertext_int < 0:
        raise ValueError("Ciphertext integer must be non-negative.")
    if n is not None and (n <= 3 or ciphertext_int >= n):
        raise ValueError("Ciphertext integer must lie in [0, n - 1].")

    root, exact = integer_cube_root(ciphertext_int)
    if not exact:
        raise ValueError(
            "Ciphertext is not a perfect cube (modular wrap-around m^3 >= n or padding present)."
        )
    byte_len = max(1, (root.bit_length() + 7) // 8)
    return SmallExponentResult(
        recovered_int=root,
        recovered_bytes=root.to_bytes(byte_len, "big"),
        exact_root=exact,
    )


class WeakRSAParameterError(ValueError):
    """Raised when RSA parameters fail security policy validation."""


def validate_prime_gap(p: int, q: int, *, min_gap_shift: int = 100) -> bool:
    """Validate prime separation against both NIST SP 800-56B and Fermat's bound.

    Requires ``|p - q| > max(2^(nlen/2 - min_gap_shift), 2 * ceil(n^(1/4)))`` so
    close primes are rejected across both production (>=2048-bit) and small test moduli.
    """
    if isinstance(p, bool) or isinstance(q, bool) or p <= 1 or q <= 1 or p == q:
        return False
    n = p * q
    n_bits = n.bit_length()
    nist_exp = (n_bits // 2) - min_gap_shift
    nist_threshold = (1 << nist_exp) if nist_exp > 0 else 0
    fermat_bound = 2 * (math.isqrt(math.isqrt(n)) + 1)
    threshold = max(nist_threshold, fermat_bound)
    return abs(p - q) > threshold


@dataclass(frozen=True)
class RSAAuditReport:
    """Summary of RSA parameter security checks."""

    modulus_bits: int
    public_exponent: int
    prime_gap_safe: bool
    exponent_safe: bool
    findings: tuple[str, ...]

    @property
    def passed(self) -> bool:
        return self.prime_gap_safe and self.exponent_safe and not self.findings


def audit_rsa_parameters(keypair: RSAKeyPair, *, min_modulus_bits: int = 2048) -> RSAAuditReport:
    """Audit an RSA keypair for weak modulus size (<2048 bits), close primes, and small e."""
    findings: list[str] = []
    if keypair.bit_length < min_modulus_bits:
        findings.append(f"Modulus too small ({keypair.bit_length} bits < {min_modulus_bits}).")

    prime_gap_safe = validate_prime_gap(keypair.p, keypair.q)
    if not prime_gap_safe:
        findings.append(
            "Primes p and q are dangerously close (vulnerable to Fermat factorization)."
        )

    exponent_safe = keypair.e >= 65537 and (keypair.e % 2 == 1)
    if not exponent_safe:
        findings.append(
            f"Public exponent e={keypair.e} is below 65537 or even (risk of small-e attacks if unpadded)."
        )

    return RSAAuditReport(
        modulus_bits=keypair.bit_length,
        public_exponent=keypair.e,
        prime_gap_safe=prime_gap_safe,
        exponent_safe=exponent_safe,
        findings=tuple(findings),
    )


# --- Hardened Remediation: RFC 8017 RSAES-OAEP (SHA-256 + MGF1) ---


def _mgf1_sha256(seed: bytes, mask_len: int) -> bytes:
    """MGF1 mask generation function using SHA-256 (RFC 8017 Appendix B.2.1)."""
    hlen = 32
    output = bytearray()
    for counter in range((mask_len + hlen - 1) // hlen):
        c = counter.to_bytes(4, "big")
        output.extend(hashlib.sha256(seed + c).digest())
    return bytes(output[:mask_len])


def oaep_encrypt(
    plaintext: bytes,
    n: int,
    e: int,
    *,
    label: bytes = b"",
    seed: bytes | None = None,
) -> bytes:
    """Encrypt ``plaintext`` using RFC 8017 RSAES-OAEP-SHA256."""
    if isinstance(n, bool) or isinstance(e, bool) or n <= 3 or n % 2 == 0 or e < 3 or e % 2 == 0:
        raise WeakRSAParameterError("Invalid RSA modulus n or public exponent e.")
    k = (n.bit_length() + 7) // 8
    hlen = 32
    max_msg_len = k - 2 * hlen - 2
    if max_msg_len < 0:
        raise WeakRSAParameterError("Modulus too small for OAEP-SHA256.")
    if len(plaintext) > max_msg_len:
        raise ValueError(f"Plaintext too long for OAEP ({len(plaintext)} > {max_msg_len} bytes).")

    lhash = hashlib.sha256(label).digest()
    ps = b"\x00" * (k - len(plaintext) - 2 * hlen - 2)
    db = lhash + ps + b"\x01" + plaintext

    oaep_seed = secrets.token_bytes(hlen) if seed is None else seed
    if len(oaep_seed) != hlen:
        raise ValueError("OAEP seed must be 32 bytes for SHA-256.")

    db_mask = _mgf1_sha256(oaep_seed, k - hlen - 1)
    masked_db = bytes(a ^ b for a, b in zip(db, db_mask, strict=True))

    seed_mask = _mgf1_sha256(masked_db, hlen)
    masked_seed = bytes(a ^ b for a, b in zip(oaep_seed, seed_mask, strict=True))

    em = b"\x00" + masked_seed + masked_db
    m_int = int.from_bytes(em, "big")
    c_int = pow(m_int, e, n)
    return c_int.to_bytes(k, "big")


def oaep_decrypt(
    ciphertext: bytes,
    keypair: RSAKeyPair,
    *,
    label: bytes = b"",
) -> bytes:
    """Decrypt ``ciphertext`` using RFC 8017 RSAES-OAEP-SHA256.

    Evaluates ``Y == 0x00``, ``lHash' == lHash``, and the ``0x00* || 0x01`` padding
    structure without early-exit branches in the DB scan (mitigating Manger-style
    error/timing side channels per RFC 8017 Section 7.1.2).
    """
    k = keypair.byte_length
    hlen = 32
    if len(ciphertext) != k or k < 2 * hlen + 2:
        raise ValueError("Decryption error.")

    c_int = int.from_bytes(ciphertext, "big")
    if c_int >= keypair.n:
        raise ValueError("Decryption error.")

    m_int = pow(c_int, keypair.d, keypair.n)
    em = m_int.to_bytes(k, "big")

    y = em[0]
    masked_seed = em[1 : 1 + hlen]
    masked_db = em[1 + hlen :]

    seed_mask = _mgf1_sha256(masked_db, hlen)
    seed = bytes(a ^ b for a, b in zip(masked_seed, seed_mask, strict=True))

    db_mask = _mgf1_sha256(seed, k - hlen - 1)
    db = bytes(a ^ b for a, b in zip(masked_db, db_mask, strict=True))

    expected_lhash = hashlib.sha256(label).digest()
    lhash_prime = db[:hlen]
    lhash_ok = hmac.compare_digest(lhash_prime, expected_lhash)

    # Uniform full-length scan of DB[hLen:] for 0x00...0x00 || 0x01 || M without early exit
    rest = db[hlen:]
    seen_delimiter = False
    invalid_padding = False
    sep_idx = 0
    for i, byte in enumerate(rest):
        if not seen_delimiter:
            if byte == 0x01:
                seen_delimiter = True
                sep_idx = i
            elif byte != 0x00:
                invalid_padding = True

    if y != 0x00 or not lhash_ok or not seen_delimiter or invalid_padding:
        raise ValueError("Decryption error.")

    return rest[sep_idx + 1 :]
