# 02 — AES-CTR Stream Cipher Nonce / Keystream Reuse Analysis

**Module:** `src/cipherbreak/ctr_nonce_reuse.py`

## 1. Threat Model, Assumptions & Root Cause

Counter mode (AES-CTR) turns a block cipher into a synchronous stream cipher by encrypting incrementing 16-byte counter blocks `nonce (8B) || counter (8B)` to produce a keystream $\text{KS}$, then XORing it with the plaintext:

$$C = P \oplus \text{KS}$$

### Attacker Assumptions
- **Identical `(key, nonce, initial_counter)` Reuse:** Two or more distinct plaintexts $P_1, P_2$ are encrypted under the exact same key $K$ and 8-byte nonce $N$ (starting at overlapping block-counter offsets), due to counter reset on reboot, static hardcoded nonces, or VM snapshot rollback.
- **Prior Structure or Known Plaintext:** For crib-dragging, the plaintexts contain recognizable ASCII/protocol structure; for full keystream recovery (`recover_keystream_from_known_plaintext`), the attacker knows (or chooses) $P_1$ over an overlapping byte range.

### Limitations & Non-Claims
- **Unique Nonces Defeat Keystream Cancellation:** When every message under $K$ uses a distinct `(nonce, counter)` range, keystream blocks are distinct AES-PRP evaluations and $C_1 \oplus C_2$ leaks no relation between $P_1$ and $P_2$ (up to the AES PRP birthday bound after $2^{64}$ blocks).
- **Symmetry & High-Entropy Payloads:** Because $P_1 \oplus P_2 = P_2 \oplus P_1$, `crib_drag` alone cannot tell which of the two messages contained the crib without contextual grammar, and printable-ASCII scoring does not recover compressed, encrypted, or uniformly random binary plaintexts unless known plaintext is available.
- **Confidentiality vs Integrity (`HardenedCTR` Boundary):** `HardenedCTR` enforces **intra-session nonce uniqueness** in memory (`4-byte random session prefix || 4-byte monotonic counter`, max $2^{32}$ messages per instance). Across process restarts, the encryption key must be rotated (or a 96/192-bit nonce AEAD used) because random 32-bit prefixes face a $2^{16}$-restart birthday bound under a static key. Furthermore, raw CTR remains bit-flipping malleable ($C' = C \oplus \Delta \implies P' = P \oplus \Delta$) unless paired with a MAC or replaced by an AEAD (`AES-GCM` / `AES-GCM-SIV`).

## 2. Mathematical Derivation

Given two messages $P_1, P_2$ encrypted under the same key $K$ and nonce $N$:

$$C_1 = P_1 \oplus \text{KS}, \qquad C_2 = P_2 \oplus \text{KS}$$

XORing the two ciphertexts over their overlapping prefix $L = \min(|C_1|, |C_2|)$ cancels the keystream completely:

$$C_1[0:L] \oplus C_2[0:L] = P_1[0:L] \oplus P_2[0:L]$$

1. **Crib-Dragging (`crib_drag`):** Sliding a candidate substring $G$ across $X = C_1 \oplus C_2$ at offset $i$ computes $X[i : i+|G|] \oplus G$. Alignment with a true substring of $P_1$ outputs the corresponding slice of $P_2$ (and vice versa).
2. **Known-Plaintext Keystream Recovery (`recover_keystream_from_known_plaintext`):** Knowing $P_1[i : j]$ directly reconstructs $\text{KS}[i : j] = C_1[i : j] \oplus P_1[i : j]$ and decrypts $P_2[i : j] = C_2[i : j] \oplus \text{KS}[i : j]$.

## 3. Reproducible Verification Command

```bash
python -m cipherbreak.cli --module ctr
pytest -k "ctr" -v
```

## 4. Expected Output & Complexity

- **Target:** Two 44-byte protocol messages encrypted under AES-128-CTR with a reused 8-byte nonce.
- **Complexity:** $O(L)$ for known-plaintext keystream recovery; $O((L - |G| + 1) \cdot |G|)$ for crib-dragging.
- **Result:** Exact verification of $C_1 \oplus C_2 = P_1 \oplus P_2$, crib alignment at offset `0`, 44-byte recovery of $P_2$, 64-bit block-counter overflow rejection, and `HardenedCTR` duplicate-nonce rejection (`NonceReuseError`).

## 5. Cryptographic Remediation

1. **Enforce Monotonic Nonces & Counter Overflow Guards:** Never wrap block or message counters; raise `OverflowError` and rotate keys before counter exhaustion.
2. **Prefer Nonce-Misuse-Resistant AEAD:** Deploy `AES-GCM-SIV` (RFC 8452, which degrades gracefully to deterministic encryption if a nonce is accidentally repeated) or `XChaCha20-Poly1305` (192-bit random nonces).
