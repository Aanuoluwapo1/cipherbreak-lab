# 01 — AES-CBC PKCS#7 Padding Validation & Oracle Leakage Analysis

**Module:** `src/cipherbreak/aes_cbc_padding.py`

## 1. Threat Model, Assumptions & Root Cause

Cipher Block Chaining (CBC) provides confidentiality only against passive observers when paired with an unpredictable Initialization Vector (IV). It provides **zero integrity or authenticity guarantees**.

### Attacker Assumptions
- **Chosen-Ciphertext Decryption Oracle:** The adversary can submit arbitrary `(IV, ciphertext)` pairs to an endpoint decrypting under a fixed secret key $K$, and observe a **1-bit distinction** between PKCS#7 padding failure (`InvalidPaddingError`) and post-unpadding application parsing failure (`InvalidPlaintextError`, e.g., invalid UTF-8 or malformed payload syntax).
- **Known Ciphertext & IV:** The adversary has captured a target `(IV, C_1 || ... || C_m)` encrypted under $K$.

### Limitations & Non-Claims
- **Inapplicable Against Authenticated Ciphertexts:** When a MAC or AEAD tag is verified in constant time *before* decryption (`AuthenticatedAES`), chosen-ciphertext queries fail tag verification with probability $1 - 2^{-256}$ (or $1 - 2^{-128}$ for 128-bit GCM tags) and never reach `pkcs7_unpad`.
- **Does Not Recover the AES Key $K$:** The oracle leaks $D_K(C_i)$ for queried blocks (and permits arbitrary plaintext forgery via CBC-R), not the raw 128-bit key $K$.
- **Query Volume & Rate Limiting:** Recovery requires $\approx 128 \cdot B$ adaptive queries per block; strict rate limiting, short key lifetimes, or uniform error responses coupled with constant-time execution disrupt online exploitation (though uniform errors alone do *not* fix timing-based padding oracles—only authentication before decryption does).

## 2. Mathematical Derivation

For AES-128-CBC with block size $B = 16$, decryption of block $C_i$ is defined as:

$$P_i = D_K(C_i) \oplus C_{i-1}$$

where $C_0 = \text{IV}$ and $I_i = D_K(C_i)$ denotes the secret intermediate decryption state.

To recover byte $P_i[j]$ from right to left ($j = 15, 14, \dots, 0$), let the target PKCS#7 padding length be $v = 16 - j \in \{1, \dots, 16\}$. Construct a crafted previous block $C'_{i-1}$ such that all already-solved trailing bytes satisfy:

$$C'_{i-1}[t] = I_i[t] \oplus v \quad \forall t \in \{j+1, \dots, 15\}$$

Now iterate $g \in \{0, \dots, 255\}$ at position $C'_{i-1}[j] = g$ and query the oracle on $(C'_{i-1}, C_i)$. When the oracle reports valid PKCS#7 padding:

$$I_i[j] \oplus g = v \implies I_i[j] = g \oplus v$$

The original plaintext byte follows immediately:

$$P_i[j] = I_i[j] \oplus C_{i-1}[j]$$

> **Ambiguity Proof ($v = 1$ vs $v \ge 2$):** When $v = 1$ ($j = 15$), $C'_{i-1}[0..14] = 0$. If $I_i[14] = \text{0x02}$ (or $I_i[13..14] = \text{0x03, 0x03}$, etc.), then $g = I_i[15] \oplus \text{0x02}$ produces a valid multi-byte pad `02 02`. Flipping $C'_{i-1}[14] \leftarrow C'_{i-1}[14] \oplus \text{0x01}$ and re-querying breaks every pad of length $\ge 2$ while preserving `0x01`, eliminating the false positive deterministically. For all $v \ge 2$, byte $15$ is already fixed to decrypt to $v$, fixing `pad_len == v` and preventing any further ambiguity.

## 3. Reproducible Verification Command

```bash
python -m cipherbreak.cli --module cbc
pytest -k "cbc or authenticated_aes or hkdf" -v
```

## 4. Expected Output & Complexity

- **Target:** Deterministic 2-block (26-byte) plaintext `TOP-SECRET:CBC-ORACLE-2BLK` encrypted under AES-128-CBC.
- **Query Complexity:** At most $256 \cdot B + 1$ queries per block ($O(B \cdot 256)$), averaging $\approx 128 \cdot B = 2{,}048$ queries per 16-byte block ($4{,}298$ queries on the deterministic CLI test vector).
- **Result:** Exact byte-for-byte plaintext recovery, plus verification that `AuthenticatedAES` rejects single-bit tampering in the IV, ciphertext, tag, associated data, or non-block-aligned truncation with a uniform `AuthenticationError`.

## 5. Cryptographic Remediation

1. **Use AEAD (`AES-GCM` / `ChaCha20-Poly1305`):** Authenticates ciphertext and associated data prior to releasing any decrypted bytes.
2. **Encrypt-then-MAC with RFC 5869 HKDF Subkeys (`AuthenticatedAES`):** Derive independent subkeys $K_{\text{enc}}$ (16 bytes) and $K_{\text{mac}}$ (32 bytes) from the master key via `hkdf_sha256` with distinct `info` labels, compute `HMAC-SHA256` over canonical length-framed `(len(AAD) || AAD || len(IV) || IV || len(C) || C)`, and verify with `hmac.compare_digest` **strictly before** calling `aes_cbc_decrypt_raw` or `pkcs7_unpad`.
3. **Data-Independent Unpadding & Uniform Errors:** `pkcs7_unpad` scans a fixed `block_size` tail without early-exit branches, and `AuthenticatedAES.decrypt` raises a single opaque `AuthenticationError`.
