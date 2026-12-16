# CipherBreak Lab

An offline-reproducible Python cryptographic analysis, verification, and remediation laboratory.

`cipherbreak-lab` implements five foundational cryptanalysis experiments from first principles—paired with deterministic test vectors, mathematical invariant checks, realistic threat-model write-ups, and hardened reference implementations—using **Python 3.12+** with **zero required third-party runtime dependencies** (including a pure-Python FIPS 197 AES-128 fallback that automatically uses `cryptography` when available).

## Architecture Overview

```text
cipherbreak-lab/
├── src/cipherbreak/
│   ├── _aes.py                     # Pure-Python FIPS 197 AES-128 block cipher (NIST-verified)
│   ├── aes_cbc_padding.py          # Module 01: CBC PKCS#7 padding oracle & HKDF Encrypt-then-MAC / AES-GCM
│   ├── ctr_nonce_reuse.py          # Module 02: AES-CTR keystream reuse, crib-dragging & HardenedCTR
│   ├── ecdsa_nonce_reuse.py        # Module 03: secp256k1 ECDSA repeated-nonce recovery & RFC 6979
│   ├── rsa_parameter_audit.py      # Module 04: Fermat factorization, e=3 cube root & 2048-bit RSAES-OAEP
│   ├── mt19937_state_recovery.py   # Module 05: MT19937 untempering state recovery & secrets CSPRNG
│   └── cli.py                      # Offline CLI benchmark and verification table runner
├── tests/
│   └── test_cipherbreak.py         # Pytest verification suite (recovery, invariants & negative tests)
├── writeups/
│   ├── 01-cbc-padding-oracle.md
│   ├── 02-ctr-nonce-reuse.md
│   ├── 03-ecdsa-nonce-reuse.md
│   ├── 04-rsa-weak-parameters.md
│   └── 05-mt19937-state-recovery.md
├── .github/workflows/ci.yml        # Automated CI (ruff lint/format, pytest, CLI benchmark)
└── pyproject.toml
```

## Mathematical Summary

| # | Module | Cryptographic Flaw | Core Mathematical Relation | Hardened Remediation | Write-Up |
|---|--------|--------------------|----------------------------|----------------------|----------|
| 01 | `aes_cbc_padding.py` | Unauthenticated CBC padding oracle | $P_i[j] = (g \oplus v) \oplus C_{i-1}[j]$ | RFC 5869 HKDF + Encrypt-then-MAC (`HMAC-SHA256`) / `AES-GCM` | [01-cbc-padding-oracle.md](writeups/01-cbc-padding-oracle.md) |
| 02 | `ctr_nonce_reuse.py` | AES-CTR `(key, nonce)` reuse | $C_1 \oplus C_2 = P_1 \oplus P_2$ | `HardenedCTR` monotonic nonce + overflow guard (pair with AEAD) | [02-ctr-nonce-reuse.md](writeups/02-ctr-nonce-reuse.md) |
| 03 | `ecdsa_nonce_reuse.py` | ECDSA repeated ephemeral nonce $k$ | $k = (z_1-z_2)(s_1-s_2)^{-1},\; d = (s_1 k - z_1)r^{-1} \bmod n$ | RFC 6979 deterministic nonce (`HMAC-SHA256`) | [03-ecdsa-nonce-reuse.md](writeups/03-ecdsa-nonce-reuse.md) |
| 04 | `rsa_parameter_audit.py` | Close primes / unpadded $e=3$ | $n = a^2 - b^2$ and $m = \sqrt[3]{c}$ when $m^3 < n$ | NIST + Fermat prime-gap check, $\ge 2048$-bit $n$, RFC 8017 OAEP | [04-rsa-weak-parameters.md](writeups/04-rsa-weak-parameters.md) |
| 05 | `mt19937_state_recovery.py` | Non-cryptographic PRNG (`random`) | Bijective bit-shift untempering over 624 words | OS CSPRNG (`secrets.token_urlsafe`) | [05-mt19937-state-recovery.md](writeups/05-mt19937-state-recovery.md) |

## Quickstart

### 1. Create a Local Virtual Environment

```bash
python -m venv .venv
# Windows (PowerShell)
.\.venv\Scripts\Activate.ps1
# Linux / macOS
source .venv/bin/activate
```

Install the package (and optional dev tools if online):

```bash
pip install -e ".[dev]"
```

For strictly offline execution using only the Python standard library:

```bash
PYTHONPATH=src python -m cipherbreak.cli --all
```

### 2. Run the Offline Verification Benchmark

```bash
python -m cipherbreak.cli --all
```

Or run an individual module (`cbc`, `ctr`, `ecdsa`, `rsa`, `mt19937`):

```bash
python -m cipherbreak.cli --module ecdsa
```

### 3. Run the Automated Test Suite

```bash
pytest -v
```

## Security & Scope Note

All experiments in `cipherbreak-lab` execute strictly **locally and in-memory** against deterministic test vectors for cryptographic education, verification, and defensive remediation engineering. Pure-Python big-integer elliptic curve and RSA implementations are provided for mathematical transparency; production deployments should delegate primitive execution to constant-time native libraries (`cryptography` / OpenSSL / `libsecp256k1`).
