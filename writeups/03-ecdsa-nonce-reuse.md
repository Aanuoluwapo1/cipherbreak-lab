# 03 — ECDSA Repeated-Nonce ($k$) Algebraic Private Key Recovery

**Module:** `src/cipherbreak/ecdsa_nonce_reuse.py`

## 1. Threat Model, Assumptions & Root Cause

In ECDSA over a prime-order subgroup $\langle G \rangle$ of prime order $n$ (here `secp256k1`), each signature $(r, s)$ requires a fresh, secret, uniformly distributed ephemeral scalar $k \in [1, n - 1]$.

### Attacker Assumptions
- **Exact Ephemeral Nonce Reuse ($k_1 = k_2$ or $k_2 \equiv -k_1 \pmod n$):** The adversary observes two valid ECDSA signatures $(r, s_1)$ and $(r, s_2)$ under the same public key $Q = dG$ on two messages with **distinct** reduced SHA-256 digests $z_1 \not\equiv z_2 \pmod n$ that share identical $r = (kG)_x \bmod n$.
- **Public Domain Parameters & Messages Known:** The adversary knows the curve (`secp256k1`) and the two signed messages $m_1, m_2$ (to compute $z_1, z_2$).

### Limitations & Non-Claims
- **Identical Message Signed Twice Does Not Leak $d$:** If $z_1 \equiv z_2 \pmod n$ and $k_1 = k_2$, both signatures are identical ($s_1 = s_2$)—or BIP-62 malleable twins $(r, -s_1 \bmod n)$—yielding $s_1 - s_2 \equiv 0 \pmod n$, which carries zero linear independence and is rejected by `recover_private_key_from_reused_nonce`.
- **Partial Nonce Bias Requires Lattice Reduction (Out of Scope Here):** This module solves *exact* nonce reuse algebraically in $O(\log n)$. Partial bit leakage or biased nonces ($k_1 \neq k_2$ with known MSBs/LSBs) require Hidden Number Problem lattice attacks (LLL/BKZ) over dozens of signatures, not two-signature modular inversion.
- **Educational Python Curve Arithmetic Timing:** Pure-Python big-integer modular inversion (`pow(..., -1, p)`) and double-and-add scalar multiplication (`Point.__rmul__`) are variable-time; RFC 6979 eliminates RNG-failure nonce reuse, while production deployments must also use a constant-time native curve library (`libsecp256k1`, OpenSSL/`cryptography`) to prevent local timing/cache side channels during $kG$.

## 2. Mathematical Derivation

ECDSA signing over order-$n$ prime field computes:

$$r = (kG)_x \bmod n \in [1, n - 1]$$
$$s_1 \equiv k^{-1}(z_1 + r d) \pmod n, \qquad s_2 \equiv k^{-1}(z_2 + r d) \pmod n$$

Subtracting the two congruences eliminates $r d$:

$$s_1 - s_2 \equiv k^{-1}(z_1 - z_2) \pmod n$$

When $z_1 \not\equiv z_2 \pmod n$ and $s_1 \not\equiv s_2 \pmod n$, $(s_1 - s_2)$ is invertible modulo prime $n$:

$$k \equiv (z_1 - z_2)(s_1 - s_2)^{-1} \pmod n$$

Substituting $k$ back into $s_1 k \equiv z_1 + r d \pmod n$ recovers the private key $d$:

$$d \equiv (s_1 k - z_1) r^{-1} \pmod n$$

> **Low-$S$ / Negated-Nonce Variant ($k_2 \equiv -k_1 \pmod n$):** Because $(-k)G = (x, -y)$ has the same $x$-coordinate $r$, BIP-62 low-$S$ normalization (`s <- n - s`) or signing with $-k$ satisfies $s_2 \equiv -k^{-1}(z_2 + rd) \pmod n$. Adding instead of subtracting gives $k \equiv (z_1 - z_2)(s_1 + s_2)^{-1} \pmod n$, which `recover_private_key_from_reused_nonce` automatically checks against `expected_public_key` $Q = dG$.

## 3. Reproducible Verification Command

```bash
python -m cipherbreak.cli --module ecdsa
pytest -k "ecdsa or rfc6979" -v
```

## 4. Expected Output & Complexity

- **Target:** 256-bit `secp256k1` private scalar $d$ signing two distinct transfers with reused $k$.
- **Complexity:** $O(\log n)$ for modular inversions (~0.1 ms algebraic solve; ~37 ms including pure-Python $dG = Q$ and RFC 6979 curve verification).
- **Result:** Exact recovery of $k$ and $d$ verified against $Q = dG$ (including low-$S$ normalized signatures), rejection of degenerate/out-of-range $(r, s)$ pairs, and verification of RFC 6979 deterministic nonces.

## 5. Cryptographic Remediation

1. **RFC 6979 Deterministic Nonce Generation (`rfc6979_generate_k`):** Derives $k$ via HMAC-SHA256 DRBG over `(private_key, SHA256(message))`, guaranteeing distinct unpredictable nonces for distinct messages without runtime CSPRNG reliance.
2. **Hedged Deterministic Signatures & Constant-Time Native Arithmetic:** Production implementations (e.g., `libsecp256k1`, `Ed25519` RFC 8032) combine deterministic key+message hashing with optional auxiliary randomness (hedged RFC 6979) inside constant-time native scalar multiplication to defend against both RNG failure and fault-injection attacks.
