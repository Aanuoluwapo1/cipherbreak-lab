# 04 — RSA Parameter Weakness Audit: Close Primes & Unpadded Small Exponent

**Module:** `src/cipherbreak/rsa_parameter_audit.py`

## 1. Threat Model, Assumptions & Root Cause

RSA security depends simultaneously on **modulus bit length ($\ge 2048$ bits)**, **independent prime separation**, and **randomized padding**:

1. **Close Primes (Fermat Factorization):** If a faulty key generator chooses $q$ close to $p$ (e.g., $q = \text{next\_prime}(p + \delta)$ with $|p - q| \ll n^{1/4}$), $n = pq$ factors rapidly via Fermat's difference-of-squares search.
2. **Unpadded Small Public Exponent ($e = 3$, $m^3 < n$):** Textbook RSA ($c = m^e \bmod n$) without randomized padding fails completely when $e = 3$ and a short plaintext satisfies $m < n^{1/3}$: no modular reduction occurs, so $c = m^3$ over $\mathbb{Z}$.

### Attacker Assumptions
- **Public Key Known:** The adversary holds $(n, e)$ (and ciphertext $c$ for the $e = 3$ plaintext recovery check).
- **Specific Parameter Flaw Present:** Either $|p - q|$ lies within Fermat search budget ($\approx O(|p - q|^2 / \sqrt{n})$ steps), or textbook unpadded encryption was used with $e = 3$ and $m^3 < n$.

### Limitations & Non-Claims
- **Fermat Fails on Independently Random Primes:** For properly generated 2048-bit RSA keys where $|p - q| > 2^{924}$ (NIST SP 800-56B), Fermat's method requires $\approx 2^{821}$ steps—completely infeasible.
- **Direct Cube Root Fails When $m^3 \ge n$ or OAEP Is Used:** Once $m^3 \ge n$, $c = m^3 - k n$ wraps modulo $n$ and `recover_small_exponent_plaintext` raises `ValueError` because $c$ is no longer a perfect cube over $\mathbb{Z}$ (single-ciphertext recovery then fails unless multi-recipient broadcast Håstad CRT or Coppersmith short-pad conditions hold). Furthermore, raw big-endian `OS2IP` textbook RSA cannot preserve leading `0x00` bytes without framing.
- **Python Big-Integer Timing Note:** `oaep_decrypt` scans the `DB` padding delimiter in a uniform full-length pass without early-exit branches (mitigating Manger's RFC 8017 §7.1.2 error/timing oracle at the padding layer), while production RSA private-key exponentiation $c^d \bmod n$ should additionally use RSA blinding in native C libraries.

## 2. Mathematical Derivation

### A. Fermat Factorization ($|p - q| < 2n^{1/4}$)

Write odd composite $n = pq$ ($p < q$) as:

$$n = a^2 - b^2 = (a - b)(a + b), \qquad a = \frac{p + q}{2}, \quad b = \frac{q - p}{2}$$

Starting at $a_0 = \lceil \sqrt{n} \rceil$, increment $a$ until $b^2 = a^2 - n$ is a perfect square. The step count is bounded by:

$$a - \sqrt{n} = \frac{(\sqrt{q} - \sqrt{p})^2}{2} = \frac{(q - p)^2}{2(\sqrt{q} + \sqrt{p})^2} \approx \frac{|p - q|^2}{8\sqrt{n}}$$

When $|p - q| < 2n^{1/4}$, $a - \sqrt{n} < 1$, so $a_0 = (p + q)/2$ succeeds on **step 1**. From $p = a - b$ and $q = a + b$:

$$\phi(n) = (p - 1)(q - 1), \qquad d \equiv e^{-1} \pmod{\phi(n)}, \qquad e \cdot d \equiv 1 \pmod{\phi(n)}$$

### B. Unpadded $e = 3$ Integer Cube-Root Recovery

When $0 \le m < n^{1/3}$:

$$c = m^3 \bmod n = m^3 \implies m = \sqrt[3]{c}$$

Binary search (`integer_cube_root`) computes $\lfloor c^{1/3} \rfloor$ in $O(\log c)$ steps and verifies $m^3 = c$.

## 3. Reproducible Verification Command

```bash
python -m cipherbreak.cli --module rsa
pytest -k "rsa or cube_root" -v
```

## 4. Expected Output & Complexity

- **Part A (Close Primes):** 512-bit vulnerable demo modulus with $|p - q| \approx 2^{16}$ factors in **1 Fermat step**, recovering $p, q, d$ satisfying $e \cdot d \equiv 1 \pmod{\phi(n)}$.
- **Part B (Unpadded $e = 3$):** 2048-bit modulus with $e = 3$ and 19-byte secret `RSA-SMALL-E3-SECRET` ($m^3 \ll n$) is recovered instantaneously via `integer_cube_root`.
- **Remediation Check:** `audit_rsa_parameters` flags moduli $< 2048$ bits, close primes, and $e < 65537$, while `oaep_encrypt` / `oaep_decrypt` on a well-separated 2048-bit, $e = 65537$ key produces randomized ciphertexts and rejects tampered bytes or wrong labels.

## 5. Cryptographic Remediation

1. **Enforce Prime Separation (`validate_prime_gap`):** Require $|p - q| > \max(2^{\lfloor \text{nlen}/2 \rfloor - 100},\; 2\lceil n^{1/4} \rceil)$, enforcing both NIST SP 800-56B and Fermat's algebraic floor across all modulus sizes.
2. **Require $\ge 2048$-Bit Moduli & Odd $e \ge 65537$ (`audit_rsa_parameters`).**
3. **Mandatory Randomized Padding (RFC 8017 RSAES-OAEP-SHA256):** Masks the message with a fresh 256-bit `secrets` seed via MGF1-SHA256 so the encoded integer always spans the modulus width, preventing small-exponent wrap failures and chosen-ciphertext attacks.
