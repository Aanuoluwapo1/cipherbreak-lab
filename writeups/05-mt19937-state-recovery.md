# 05 — MT19937 Non-Cryptographic PRNG State Reconstruction

**Module:** `src/cipherbreak/mt19937_state_recovery.py`

## 1. Threat Model, Assumptions & Root Cause

Python's `random` module implements the 32-bit **Mersenne Twister (`MT19937`)**. Despite its $2^{19937} - 1$ period and statistical uniformity, MT19937 is **not a CSPRNG**:

- Its internal state comprises $N = 624$ 32-bit words (`19,968` bits).
- Its output **tempering** transform is an explicit $\mathbb{F}_2$-linear bijection over 32-bit words.
- Its state-update **twist** recurrence is a deterministic degree-624 twisted generalized feedback shift register (TGFSR).

### Attacker Assumptions
- **624 Consecutive Raw 32-Bit Outputs:** The adversary observes 624 consecutive 32-bit unsigned outputs `rng.getrandbits(32)` from a single `random.Random` instance (starting at *any* internal index offset, including windows that cross a 624-word twist boundary).

### Limitations & Non-Claims
- **Truncated, Non-Consecutive, or Hashed Outputs:** Direct word-by-word `untemper()` requires full 32-bit consecutive outputs. If the application hashes each PRNG output with SHA-256 (without leaking the raw integer), drops unknown numbers of outputs between observations, or exposes only 1–8 bits per call, direct untempering alone does not apply (truncated $\mathbb{F}_2$-linear outputs require solving a larger $19{,}968$-variable $\mathbb{F}_2$ linear system, while cryptographic hashing prevents state inversion if the seed had $\ge 128$ bits of entropy).
- **Forward vs Backward Prediction:** Loading 624 consecutive untempered words `[x_k, ..., x_{k+623}]` predicts all **future** outputs `[x_{k+624}, ...]` with 100% accuracy regardless of phase $k \bmod 624$; recovering the original seed or prior outputs (`x_{k-1}`) requires inverting the twist recurrence separately.
- **Inapplicable to `secrets` / `os.urandom`:** OS CSPRNGs (`BCryptGenRandom`, `getrandom`, ChaCha20/AES-CTR DRBGs) provide backtracking and prediction resistance even after arbitrary output observation.

## 2. Mathematical Derivation

MT19937 maps each 32-bit state word $x \in [0, 2^{32}-1]$ to a 32-bit output $y$ via four sequential $\mathbb{F}_2$-linear transformations:

1. $y_1 = x \oplus (x \gg 11)$
2. $y_2 = y_1 \oplus ((y_1 \ll 7) \mathbin{\&} \text{0x9D2C5680})$
3. $y_3 = y_2 \oplus ((y_2 \ll 15) \mathbin{\&} \text{0xEFC60000})$
4. $y = y_3 \oplus (y_3 \gg 18)$

`untemper(y)` inverts steps 4 → 1 in exact reverse order:

- **Right-shift XOR inversion (`invert_right_shift_xor` for $y = x \oplus (x \gg s)$):**
  The top $s$ MSBs of $y$ equal the top $s$ MSBs of $x$. Iteratively computing $x \leftarrow x \oplus (x \gg k)$ for $k = s, 2s, 4s, \dots < 32$ doubles the recovered MSB prefix each step, recovering all 32 bits in $\lceil \log_2(32/s) \rceil$ steps.

- **Left-shift masked XOR inversion (`invert_left_shift_mask_xor` for $y = x \oplus ((x \ll s) \mathbin{\&} m)$):**
  The lowest $s$ LSBs of $y$ equal the lowest $s$ LSBs of $x$. Iterating $x \leftarrow y \oplus ((x \ll s) \mathbin{\&} m)$ for $\lceil 32/s \rceil$ steps propagates known bits from LSB to MSB by $s$ bits per iteration.

Given any 624 consecutive untempered words $x_k, \dots, x_{k+623}$, every subsequent word follows the TGFSR recurrence:

$$u = (x_i \mathbin{\&} \text{0x80000000}) \mid (x_{i+1} \mathbin{\&} \text{0x7FFFFFFF})$$
$$x_{i+624} = x_{i+397} \oplus (u \gg 1) \oplus \begin{cases} \text{0x9908B0DF} & \text{if } (u \mathbin{\&} 1) = 1 \\ 0 & \text{otherwise} \end{cases}$$

Evaluating this recurrence in-place inside `MT19937Predictor._twist()` reproduces the exact future stream across arbitrary phase offsets (`burn_in`) and multiple subsequent twists.

## 3. Reproducible Verification Command

```bash
python -m cipherbreak.cli --module mt19937
pytest -k "mt19937 or secure_token" -v
```

## 4. Expected Output & Complexity

- **Target:** `random.Random(0xC1FE4B12)` after a non-zero phase offset (`burn_in=17`), observed for 624 consecutive 32-bit outputs.
- **Complexity:** $O(N)$ state recovery ($624$ untemper calls, $\approx 2\text{ ms}$ in pure Python) and $O(1)$ amortized per predicted output.
- **Result:** Exact `untemper(temper(x)) == x` bijection, **50/50 exact matches** on future outputs (and verified across $>700$ outputs spanning multiple twists), strict rejection of out-of-range non-uint32 inputs, and CSPRNG token generation via `generate_secure_token`.

## 5. Cryptographic Remediation

1. **Use `secrets` for All Security-Sensitive Randomness:** Always use `secrets.token_bytes()`, `secrets.token_urlsafe()`, or `secrets.randbelow()` (backed by OS CSPRNG entropy) for tokens, session IDs, nonces, salts, and keys.
2. **Enforce Static Analysis Rules:** Enable linter rules (such as Ruff `S311` / Bandit `B311`) in security-critical codebases to ban `random.*` in authentication or token-generation modules.
