"""Module 03: ECDSA Repeated-Nonce (k) Algebraic Key Recovery & RFC 6979 Remediation.

Implements pure-Python prime-field elliptic curve arithmetic over ``secp256k1``
(``y^2 = x^3 + 7 (mod p)``), ECDSA signing and verification, exact algebraic
private-key recovery when two distinct messages share an ephemeral nonce ``k``,
and RFC 6979 deterministic nonce generation (HMAC-SHA256) as the remediation.

Side-channel note:
    Pure-Python big-integer modular inversion and double-and-add scalar
    multiplication are educational reference implementations and are *not*
    constant-time against local hardware/process timing observers. Production
    systems must delegate curve arithmetic to constant-time native libraries
    (e.g., ``libsecp256k1`` or OpenSSL/``cryptography``).
"""

from __future__ import annotations

import hashlib
import hmac
import math
from dataclasses import dataclass


@dataclass(frozen=True)
class EllipticCurve:
    """Short Weierstrass prime elliptic curve: y^2 = x^3 + a*x + b (mod p)."""

    name: str
    p: int
    a: int
    b: int
    gx: int
    gy: int
    n: int

    @property
    def generator(self) -> Point:
        return Point(self, self.gx, self.gy)

    @property
    def infinity(self) -> Point:
        return Point(self, None, None)

    def is_on_curve(self, x: int | None, y: int | None) -> bool:
        if x is None and y is None:
            return True
        if x is None or y is None:
            return False
        if not (0 <= x < self.p and 0 <= y < self.p):
            return False
        return (y * y - (x * x * x + self.a * x + self.b)) % self.p == 0


# Standard SECG secp256k1 domain parameters
SECP256K1 = EllipticCurve(
    name="secp256k1",
    p=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F,
    a=0,
    b=7,
    gx=0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    gy=0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
    n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
)


@dataclass(frozen=True)
class Point:
    """Affine point on an elliptic curve (or point at infinity when x=y=None)."""

    curve: EllipticCurve
    x: int | None
    y: int | None

    def __post_init__(self) -> None:
        if not self.curve.is_on_curve(self.x, self.y):
            raise ValueError(f"Point ({self.x}, {self.y}) is not on {self.curve.name}.")

    @property
    def is_infinity(self) -> bool:
        return self.x is None and self.y is None

    def __neg__(self) -> Point:
        if self.is_infinity:
            return self
        if self.x is None or self.y is None:
            raise ValueError("Malformed curve point coordinates.")
        return Point(self.curve, self.x, (-self.y) % self.curve.p)

    def __add__(self, other: Point) -> Point:
        if self.curve != other.curve:
            raise ValueError("Cannot add points on different curves.")
        if self.is_infinity:
            return other
        if other.is_infinity:
            return self

        if self.x is None or self.y is None or other.x is None or other.y is None:
            raise ValueError("Malformed curve point coordinates.")
        p = self.curve.p

        if self.x == other.x:
            if (self.y + other.y) % p == 0:
                return self.curve.infinity
            # Point doubling: lam = (3*x^2 + a) / (2*y) mod p
            lam = ((3 * self.x * self.x + self.curve.a) * pow(2 * self.y, -1, p)) % p
        else:
            # Point addition: lam = (y2 - y1) / (x2 - x1) mod p
            lam = ((other.y - self.y) * pow(other.x - self.x, -1, p)) % p

        x3 = (lam * lam - self.x - other.x) % p
        y3 = (lam * (self.x - x3) - self.y) % p
        return Point(self.curve, x3, y3)

    def __sub__(self, other: Point) -> Point:
        if not isinstance(other, Point):
            return NotImplemented
        return self + (-other)

    def __mul__(self, scalar: int) -> Point:
        return self.__rmul__(scalar)

    def __rmul__(self, scalar: int) -> Point:
        """Double-and-add scalar multiplication k * P (educational, non-constant-time)."""
        if not isinstance(scalar, int) or isinstance(scalar, bool):
            return NotImplemented
        k = scalar % self.curve.n
        if k == 0 or self.is_infinity:
            return self.curve.infinity

        result = self.curve.infinity
        addend = self
        while k:
            if k & 1:
                result = result + addend
            addend = addend + addend
            k >>= 1
        return result


@dataclass(frozen=True)
class ECDSASignature:
    """ECDSA signature tuple ``(r, s)``."""

    r: int
    s: int


@dataclass(frozen=True)
class ECDSARecoveryResult:
    """Result of algebraic private-key recovery from repeated ECDSA nonce ``k``."""

    recovered_k: int
    recovered_private_key: int
    public_key_matches: bool


def hash_message_to_int(message: bytes, curve: EllipticCurve = SECP256K1) -> int:
    """Compute SHA-256 digest of ``message`` truncated/reduced to curve bit length."""
    digest = hashlib.sha256(message).digest()
    z = int.from_bytes(digest, "big")
    n_bits = curve.n.bit_length()
    digest_bits = len(digest) * 8
    if digest_bits > n_bits:
        z >>= digest_bits - n_bits
    return z % curve.n


def derive_public_key(private_key: int, curve: EllipticCurve = SECP256K1) -> Point:
    """Compute public key point ``Q = d * G``."""
    if isinstance(private_key, bool) or not 1 <= private_key < curve.n:
        raise ValueError("Private key scalar must be in [1, n - 1].")
    return private_key * curve.generator


def _bits2octets(b: bytes, n: int, qlen: int, rlen: int) -> bytes:
    z1 = int.from_bytes(b, "big")
    if len(b) * 8 > qlen:
        z1 >>= len(b) * 8 - qlen
    z2 = z1 - n if z1 >= n else z1
    return z2.to_bytes(rlen, "big")


def rfc6979_generate_k(
    private_key: int,
    message: bytes,
    curve: EllipticCurve = SECP256K1,
) -> int:
    """RFC 6979 Section 3.2 deterministic nonce generator using HMAC-SHA256.

    Eliminates catastrophic RNG failures and nonce reuse by deriving ``k``
    deterministically from ``(private_key, H(message))``.
    """
    if isinstance(private_key, bool) or not 1 <= private_key < curve.n:
        raise ValueError("Private key scalar must be in [1, n - 1].")

    n = curve.n
    qlen = n.bit_length()
    rlen = (qlen + 7) // 8
    h1 = hashlib.sha256(message).digest()

    x_octets = private_key.to_bytes(rlen, "big")
    h1_octets = _bits2octets(h1, n, qlen, rlen)

    # Steps b & c
    v = b"\x01" * 32
    k_mac = b"\x00" * 32

    # Step d
    k_mac = hmac.new(k_mac, v + b"\x00" + x_octets + h1_octets, hashlib.sha256).digest()
    # Step e
    v = hmac.new(k_mac, v, hashlib.sha256).digest()
    # Step f
    k_mac = hmac.new(k_mac, v + b"\x01" + x_octets + h1_octets, hashlib.sha256).digest()
    # Step g
    v = hmac.new(k_mac, v, hashlib.sha256).digest()

    # Step h
    while True:
        t = b""
        while len(t) < rlen:
            v = hmac.new(k_mac, v, hashlib.sha256).digest()
            t += v
        candidate = int.from_bytes(t[:rlen], "big")
        if rlen * 8 > qlen:
            candidate >>= rlen * 8 - qlen
        if 1 <= candidate < n:
            return candidate
        k_mac = hmac.new(k_mac, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k_mac, v, hashlib.sha256).digest()


def sign_ecdsa(
    private_key: int,
    message: bytes,
    *,
    k: int | None = None,
    curve: EllipticCurve = SECP256K1,
) -> ECDSASignature:
    """Sign ``message`` with ECDSA. Uses RFC 6979 deterministic ``k`` when ``k`` is omitted."""
    if isinstance(private_key, bool) or not 1 <= private_key < curve.n:
        raise ValueError("Private key scalar must be in [1, n - 1].")

    z = hash_message_to_int(message, curve)
    nonce = rfc6979_generate_k(private_key, message, curve) if k is None else k
    if isinstance(nonce, bool) or not 1 <= nonce < curve.n:
        raise ValueError("Ephemeral nonce k must be in [1, n - 1].")

    r_point = nonce * curve.generator
    if r_point.is_infinity or r_point.x is None:
        raise ValueError("Degenerate nonce produced point at infinity.")
    r = r_point.x % curve.n
    if r == 0:
        raise ValueError("Degenerate signature: r == 0.")

    s = (pow(nonce, -1, curve.n) * (z + r * private_key)) % curve.n
    if s == 0:
        raise ValueError("Degenerate signature: s == 0.")

    return ECDSASignature(r=r, s=s)


def verify_ecdsa(
    public_key: Point,
    message: bytes,
    signature: ECDSASignature,
    *,
    curve: EllipticCurve = SECP256K1,
) -> bool:
    """Verify an ECDSA signature ``(r, s)`` against ``public_key`` and ``message``."""
    if public_key.is_infinity or public_key.curve != curve:
        return False
    if not curve.is_on_curve(public_key.x, public_key.y):
        return False
    r, s = signature.r, signature.s
    if isinstance(r, bool) or isinstance(s, bool):
        return False
    if not (1 <= r < curve.n and 1 <= s < curve.n):
        return False

    z = hash_message_to_int(message, curve)
    w = pow(s, -1, curve.n)
    u1 = (z * w) % curve.n
    u2 = (r * w) % curve.n
    check_point = (u1 * curve.generator) + (u2 * public_key)
    if check_point.is_infinity or check_point.x is None:
        return False
    return (check_point.x % curve.n) == r


def _validate_signature_bounds(sig: ECDSASignature, n: int) -> None:
    if isinstance(sig.r, bool) or isinstance(sig.s, bool):
        raise ValueError("Signature components must be integers.")
    if not (1 <= sig.r < n and 1 <= sig.s < n):
        raise ValueError("Signature components r and s must lie in [1, n - 1].")


def recover_private_key_from_reused_nonce(
    message1: bytes,
    sig1: ECDSASignature,
    message2: bytes,
    sig2: ECDSASignature,
    *,
    expected_public_key: Point | None = None,
    curve: EllipticCurve = SECP256K1,
) -> ECDSARecoveryResult:
    """Algebraically recover ``k`` and private key ``d`` from two signatures sharing ``r``.

    Equations modulo ``n`` (identical nonce ``k_1 == k_2 == k``):
        s_1 = k^-1 (z_1 + r * d)
        s_2 = k^-1 (z_2 + r * d)
        ==> k = (z_1 - z_2) * (s_1 - s_2)^-1 (mod n)
        ==> d = (s_1 * k - z_1) * r^-1 (mod n)

    If ``expected_public_key`` is supplied and low-S normalization / negated nonces
    (``k_2 = -k_1 mod n``, which shares the same x-coordinate ``r``) occurred, also
    checks ``k_1 = (z_1 - z_2) * (s_1 + s_2)^-1 (mod n)``.
    """
    n = curve.n
    _validate_signature_bounds(sig1, n)
    _validate_signature_bounds(sig2, n)

    if sig1.r != sig2.r:
        raise ValueError("Signatures do not share the same r value (no nonce reuse detected).")
    if math.gcd(sig1.r, n) != 1:
        raise ValueError("r is not invertible modulo n.")

    z1 = hash_message_to_int(message1, curve)
    z2 = hash_message_to_int(message2, curve)
    if z1 == z2:
        raise ValueError("Message hashes are identical; distinct digests are required.")

    r_inv = pow(sig1.r, -1, n)
    s_diff = (sig1.s - sig2.s) % n
    primary_candidate: tuple[int, int] | None = None

    if s_diff != 0 and math.gcd(s_diff, n) == 1:
        k = ((z1 - z2) * pow(s_diff, -1, n)) % n
        d = ((sig1.s * k - z1) * r_inv) % n
        if 1 <= k < n and 1 <= d < n:
            primary_candidate = (k, d)
            if expected_public_key is None or derive_public_key(d, curve) == expected_public_key:
                return ECDSARecoveryResult(
                    recovered_k=k,
                    recovered_private_key=d,
                    public_key_matches=True,
                )

    # Check negated-nonce / low-S normalized twin: s_2 = (-k)^-1 (z_2 + r*d)
    if expected_public_key is not None:
        s_sum = (sig1.s + sig2.s) % n
        if s_sum != 0 and math.gcd(s_sum, n) == 1:
            k_neg = ((z1 - z2) * pow(s_sum, -1, n)) % n
            d_neg = ((sig1.s * k_neg - z1) * r_inv) % n
            if (
                1 <= k_neg < n
                and 1 <= d_neg < n
                and derive_public_key(d_neg, curve) == expected_public_key
            ):
                return ECDSARecoveryResult(
                    recovered_k=k_neg,
                    recovered_private_key=d_neg,
                    public_key_matches=True,
                )

    if primary_candidate is not None:
        return ECDSARecoveryResult(
            recovered_k=primary_candidate[0],
            recovered_private_key=primary_candidate[1],
            public_key_matches=False,
        )

    raise ValueError("s1 - s2 is not invertible modulo n; cannot recover nonce and private key.")
