"""Module 05: MT19937 Non-Cryptographic PRNG State Reconstruction & Remediation.

Demonstrates why Python's ``random`` module (Mersenne Twister MT19937) is completely
unsuitable for security tokens, session IDs, nonces, or cryptographic keys:
- MT19937's tempering transform is a bijection over 32-bit unsigned integers.
- Observing any 624 consecutive 32-bit outputs (even across a twist boundary at an
  arbitrary internal index offset) allows exact algebraic inversion of the tempering
  function and exact forward prediction of all subsequent outputs.

Pairs the exact bit-shift inversion solver with a hardened ``secrets``-based
CSPRNG token generator reference.
"""

from __future__ import annotations

import random
import secrets
from dataclasses import dataclass

# MT19937 standard constants (Matsumoto & Nishimura, 1998)
N = 624
M = 397
MATRIX_A = 0x9908B0DF
UPPER_MASK = 0x80000000
LOWER_MASK = 0x7FFFFFFF
MASK_32 = 0xFFFFFFFF

# Tempering shift and mask parameters
U = 11
S = 7
B = 0x9D2C5680
T = 15
C = 0xEFC60000
L = 18


def _validate_uint32(value: int, name: str = "value") -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= MASK_32:
        raise ValueError(f"{name} must be a 32-bit unsigned integer in [0, 0xFFFFFFFF].")
    return value


def temper(y: int) -> int:
    """Apply the MT19937 tempering transform to a 32-bit unsigned state word."""
    _validate_uint32(y, "y")
    y ^= y >> U
    y ^= (y << S) & B
    y ^= (y << T) & C
    y ^= y >> L
    return y & MASK_32


def invert_right_shift_xor(y: int, shift: int) -> int:
    """Invert ``y = x ^ (x >> shift)`` for a 32-bit unsigned integer ``x``.

    Because the top ``shift`` bits of ``y`` equal the top ``shift`` bits of ``x``,
    iteratively XORing ``x >> k`` for ``k = shift, 2*shift, 4*shift, ...`` recovers
    all 32 bits from MSB to LSB.
    """
    _validate_uint32(y, "y")
    if isinstance(shift, bool) or not isinstance(shift, int) or not 1 <= shift < 32:
        raise ValueError("Shift must be an integer in [1, 31].")
    x = y
    k = shift
    while k < 32:
        x ^= x >> k
        k <<= 1
    return x & MASK_32


def invert_left_shift_mask_xor(y: int, shift: int, mask: int) -> int:
    """Invert ``y = x ^ ((x << shift) & mask)`` for a 32-bit unsigned integer ``x``.

    Because the lowest ``shift`` bits of ``y`` equal the lowest ``shift`` bits of ``x``,
    we iteratively reconstruct ``shift`` bits at a time from LSB to MSB.
    """
    _validate_uint32(y, "y")
    _validate_uint32(mask, "mask")
    if isinstance(shift, bool) or not isinstance(shift, int) or not 1 <= shift < 32:
        raise ValueError("Shift must be an integer in [1, 31].")
    x = y
    for _ in range((32 + shift - 1) // shift):
        x = y ^ ((x << shift) & mask)
    return x & MASK_32


def untemper(y: int) -> int:
    """Exact algebraic inverse of the MT19937 tempering function."""
    _validate_uint32(y, "y")
    x = invert_right_shift_xor(y, L)
    x = invert_left_shift_mask_xor(x, T, C)
    x = invert_left_shift_mask_xor(x, S, B)
    x = invert_right_shift_xor(x, U)
    return x & MASK_32


class MT19937Predictor:
    """Pure-Python MT19937 generator initialized from a reconstructed 624-word window.

    Because MT19937 is a degree-624 twisted generalized feedback shift register
    ``x_{k+624} = x_{k+397} ^ twist(x_k, x_{k+1})``, loading *any* 624 consecutive
    untempered words ``[x_k, ..., x_{k+623}]`` with ``index = 624`` produces the
    exact forward stream ``[x_{k+624}, x_{k+625}, ...]`` via in-place twisting,
    regardless of the target generator's initial phase offset ``k mod 624``.
    """

    def __init__(self, state_words: list[int]) -> None:
        if len(state_words) != N:
            raise ValueError(f"MT19937 state requires exactly {N} 32-bit words.")
        self._mt = [_validate_uint32(w, "state word") for w in state_words]
        self._index = N

    def _twist(self) -> None:
        for i in range(N):
            y = (self._mt[i] & UPPER_MASK) | (self._mt[(i + 1) % N] & LOWER_MASK)
            self._mt[i] = self._mt[(i + M) % N] ^ (y >> 1) ^ (MATRIX_A if (y & 1) else 0)
        self._index = 0

    def next_uint32(self) -> int:
        """Generate the next predicted 32-bit unsigned integer."""
        if self._index >= N:
            self._twist()
        y = self._mt[self._index]
        self._index += 1
        return temper(y)

    def predict(self, count: int) -> list[int]:
        """Predict the next ``count`` consecutive 32-bit outputs."""
        if isinstance(count, bool) or count < 0:
            raise ValueError("Prediction count must be a non-negative integer.")
        return [self.next_uint32() for _ in range(count)]

    def to_python_random(self) -> random.Random:
        """Return a cloned ``random.Random`` instance producing identical future outputs."""
        cloned = random.Random()
        cloned.setstate((3, tuple(self._mt + [self._index]), None))
        return cloned


@dataclass(frozen=True)
class MT19937RecoveryResult:
    """Outcome of MT19937 state reconstruction and forward prediction verification."""

    recovered_state: tuple[int, ...]
    predicted_values: tuple[int, ...]
    actual_values: tuple[int, ...]
    exact_matches: int

    @property
    def full_match(self) -> bool:
        return self.exact_matches == len(self.actual_values)


def reconstruct_mt19937_state(observed_outputs: list[int]) -> MT19937Predictor:
    """Reconstruct an ``MT19937Predictor`` from 624 consecutive 32-bit outputs."""
    if len(observed_outputs) != N:
        raise ValueError(f"Exactly {N} consecutive 32-bit outputs are required.")
    state_words = [untemper(_validate_uint32(out, "observed output")) for out in observed_outputs]
    return MT19937Predictor(state_words)


def demonstrate_mt19937_recovery(
    *,
    seed: int = 0xC1FE4B12,
    predict_count: int = 50,
    burn_in: int = 0,
) -> MT19937RecoveryResult:
    """Observe 624 outputs from ``random.Random(seed)`` (after ``burn_in`` drops) and predict ahead."""
    if isinstance(predict_count, bool) or predict_count < 1:
        raise ValueError("predict_count must be >= 1.")
    if isinstance(burn_in, bool) or burn_in < 0:
        raise ValueError("burn_in must be >= 0.")

    rng = random.Random(seed)
    for _ in range(burn_in):
        rng.getrandbits(32)

    observed = [rng.getrandbits(32) for _ in range(N)]
    predictor = reconstruct_mt19937_state(observed)

    predicted = predictor.predict(predict_count)
    actual = [rng.getrandbits(32) for _ in range(predict_count)]
    matches = sum(1 for p, a in zip(predicted, actual, strict=True) if p == a)

    return MT19937RecoveryResult(
        recovered_state=tuple(untemper(x) for x in observed),
        predicted_values=tuple(predicted),
        actual_values=tuple(actual),
        exact_matches=matches,
    )


def generate_secure_token(nbytes: int = 32) -> str:
    """Hardened remediation: CSPRNG token generation backed by OS entropy (``secrets``)."""
    if isinstance(nbytes, bool) or nbytes < 16:
        raise ValueError("Security tokens should contain at least 128 bits (16 bytes) of entropy.")
    return secrets.token_urlsafe(nbytes)
