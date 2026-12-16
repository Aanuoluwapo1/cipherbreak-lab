"""Comprehensive offline verification and adversarial negative test suite for CipherBreak Lab."""

from __future__ import annotations

import random

import pytest

import cipherbreak.aes_cbc_padding as cbc_mod
from cipherbreak._aes import AES128, xor_bytes
from cipherbreak.aes_cbc_padding import (
    AuthenticatedAES,
    AuthenticationError,
    InvalidPaddingError,
    InvalidPlaintextError,
    VulnerableCBCOracle,
    hkdf_sha256,
    pkcs7_pad,
    pkcs7_unpad,
    recover_plaintext_from_oracle,
)
from cipherbreak.cli import main as cli_main
from cipherbreak.ctr_nonce_reuse import (
    HardenedCTR,
    NonceReuseError,
    aes_ctr_crypt,
    crib_drag,
    recover_keystream_from_known_plaintext,
    xor_ciphertexts,
)
from cipherbreak.ecdsa_nonce_reuse import (
    SECP256K1,
    ECDSASignature,
    Point,
    derive_public_key,
    recover_private_key_from_reused_nonce,
    rfc6979_generate_k,
    sign_ecdsa,
    verify_ecdsa,
)
from cipherbreak.mt19937_state_recovery import (
    MT19937Predictor,
    demonstrate_mt19937_recovery,
    generate_secure_token,
    invert_left_shift_mask_xor,
    invert_right_shift_xor,
    reconstruct_mt19937_state,
    temper,
    untemper,
)
from cipherbreak.rsa_parameter_audit import (
    WeakRSAParameterError,
    audit_rsa_parameters,
    construct_rsa_keypair,
    fermat_factorize,
    generate_close_prime_rsa_key,
    integer_cube_root,
    next_prime,
    oaep_decrypt,
    oaep_encrypt,
    recover_small_exponent_plaintext,
    textbook_rsa_encrypt,
    validate_prime_gap,
)

# ---------------------------------------------------------------------------
# Shared Deterministic 2048-Bit Safe RSA Prime Fixture
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def safe_2048_primes() -> tuple[int, int]:
    p = next_prime((3 << 1022) + 0x13579BDF02468ACE1357)
    while (p - 1) % 3 == 0:
        p = next_prime(p + 2)
    q = next_prime((3 << 1022) + (1 << 1021) + 0x2468ACE13579BDF02469)
    while (q - 1) % 3 == 0:
        q = next_prime(q + 2)
    return p, q


# ---------------------------------------------------------------------------
# Primitive Sanity: NIST FIPS 197 AES-128 & RFC 5869 HKDF-SHA256 Vectors
# ---------------------------------------------------------------------------


def test_fips_197_aes128_appendix_c1_vector() -> None:
    """Verify pure-Python AES-128 matches NIST FIPS 197 Appendix C.1."""
    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    pt = bytes.fromhex("00112233445566778899aabbccddeeff")
    expected_ct = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")

    cipher = AES128(key, prefer_native=False)
    ct = cipher.encrypt_block(pt)
    assert ct == expected_ct
    assert cipher.decrypt_block(ct) == pt

    with pytest.raises(ValueError):
        AES128(b"short-key")
    with pytest.raises(ValueError):
        cipher.encrypt_block(b"short-block")


def test_rfc5869_hkdf_sha256_appendix_a1_vector() -> None:
    """Verify hkdf_sha256 matches RFC 5869 Appendix A.1 Test Case 1."""
    ikm = bytes.fromhex("0b" * 22)
    salt = bytes.fromhex("000102030405060708090a0b0c")
    info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
    expected_okm = bytes.fromhex(
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    )
    assert hkdf_sha256(ikm, length=42, salt=salt, info=info) == expected_okm

    with pytest.raises(ValueError):
        hkdf_sha256(b"", length=16)
    with pytest.raises(ValueError):
        hkdf_sha256(ikm, length=0)
    with pytest.raises(ValueError):
        hkdf_sha256(ikm, length=255 * 32 + 1)


# ---------------------------------------------------------------------------
# Module 01: AES-CBC PKCS#7 Padding Oracle & Authenticated Encryption
# ---------------------------------------------------------------------------


def test_pkcs7_pad_unpad_edge_and_malformed_cases() -> None:
    # Full block boundary (16 bytes -> 32 bytes with 16 bytes of 0x10 padding)
    block_aligned = b"0123456789ABCDEF"
    padded = pkcs7_pad(block_aligned, 16)
    assert len(padded) == 32
    assert padded[-16:] == b"\x10" * 16
    assert pkcs7_unpad(padded, 16) == block_aligned

    # Empty message -> single block of 0x10
    assert pkcs7_unpad(pkcs7_pad(b"", 16), 16) == b""

    # Reject bool block_size (bool is a subclass of int in Python)
    with pytest.raises(ValueError):
        pkcs7_pad(b"abc", True)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        pkcs7_unpad(b"A" * 16, True)  # type: ignore[arg-type]

    # Malformed padding cases
    for bad in (
        b"",  # empty
        b"short",  # non-block-aligned (<16)
        b"A" * 17,  # non-block-aligned (>16)
        b"A" * 15 + b"\x00",  # zero pad byte
        b"A" * 15 + b"\x11",  # pad byte > block_size (17 > 16)
        b"A" * 14 + b"\x01\x02",  # inconsistent multi-byte pad
        b"\x10" * 15 + b"\x0f",  # 15-byte pad claims 0x0f but bytes are 0x10
    ):
        with pytest.raises(InvalidPaddingError):
            pkcs7_unpad(bad, 16)


def test_cbc_oracle_distinguishes_padding_vs_plaintext_errors() -> None:
    key = bytes.fromhex("0123456789abcdef0123456789abcdef")
    iv = bytes.fromhex("fedcba9876543210fedcba9876543210")
    oracle = VulnerableCBCOracle(key)

    with pytest.raises(ValueError):
        VulnerableCBCOracle(b"bad-key")

    # Valid padding, invalid UTF-8 bytes -> InvalidPlaintextError
    _, ct_bad_utf8 = oracle.encrypt_secret(b"\xff\xfe\xfd\xfc", iv=iv)
    with pytest.raises(InvalidPlaintextError):
        oracle.decrypt_and_parse(iv, ct_bad_utf8)
    assert oracle.has_valid_padding(iv, ct_bad_utf8) is True

    # Corrupt last byte of IV -> corrupts padding byte -> InvalidPaddingError
    bad_iv = bytearray(iv)
    bad_iv[-1] ^= 0xFF
    with pytest.raises(InvalidPaddingError):
        oracle.decrypt_and_parse(bytes(bad_iv), ct_bad_utf8)
    assert oracle.has_valid_padding(bytes(bad_iv), ct_bad_utf8) is False


def test_cbc_padding_oracle_recovers_two_block_secret_and_false_positive_trap() -> None:
    key = bytes.fromhex("00112233445566778899aabbccddeeff")
    iv = bytes.fromhex("0f1e2d3c4b5a69788796a5b4c3d2e1f0")
    secret = b"EXACT-TWO-BLOCK-CBC-SECRET"  # 26 bytes -> 2 blocks (32 bytes padded)

    oracle = VulnerableCBCOracle(key)
    iv_out, ciphertext = oracle.encrypt_secret(secret, iv=iv)
    assert len(ciphertext) == 32

    result = recover_plaintext_from_oracle(oracle, iv_out, ciphertext)
    assert result.recovered_plaintext == secret
    assert result.blocks_recovered == 2
    assert result.padded_plaintext == pkcs7_pad(secret)

    # Adversarial false-positive trap: construct C_1 whose intermediate state I_1 = D_K(C_1)
    # has I_1[14] == 0x02 (and I_1[13..14] == 0x03, 0x03) so pad_val=1 encounters valid
    # multi-byte padding 0x02,0x02 if not disambiguated!
    cipher = AES128(key)
    for trap_tail in (b"\x02\xaa", b"\x03\x03\xbb"):
        i1 = b"A" * (16 - len(trap_tail)) + trap_tail
        c1 = cipher.encrypt_block(i1)
        # Choose IV so P_1 = I_1 ^ IV has valid 1-byte padding 0x01
        desired_p1 = b"TRAP-BLOCK-DATA" + b"\x01"
        trap_iv = xor_bytes(i1, desired_p1)
        rec_trap = recover_plaintext_from_oracle(oracle, trap_iv, c1)
        assert rec_trap.recovered_plaintext == b"TRAP-BLOCK-DATA"

    # Non-block-aligned inputs rejected cleanly
    with pytest.raises(ValueError):
        recover_plaintext_from_oracle(oracle, iv, b"not-aligned")


def test_authenticated_aes_verifies_mac_before_decryption(monkeypatch: pytest.MonkeyPatch) -> None:
    key = bytes.fromhex("00112233445566778899aabbccddeeff")
    aead = AuthenticatedAES(key, mode="etm")
    plaintext = b"Authenticated payload protected by Encrypt-then-MAC"
    aad = b"session-id:42"

    token = aead.encrypt(plaintext, associated_data=aad)
    assert aead.decrypt(token, associated_data=aad) == plaintext

    # Prove aes_cbc_decrypt_raw is NEVER invoked when MAC verification fails
    decrypt_calls = 0
    orig_decrypt = cbc_mod.aes_cbc_decrypt_raw

    def tracked_decrypt(k: bytes, iv_b: bytes, ct_b: bytes) -> bytes:
        nonlocal decrypt_calls
        decrypt_calls += 1
        return orig_decrypt(k, iv_b, ct_b)

    monkeypatch.setattr(cbc_mod, "aes_cbc_decrypt_raw", tracked_decrypt)

    # 1. Flip bit in ciphertext
    tampered_ct = bytearray(token)
    tampered_ct[20] ^= 0x01
    with pytest.raises(AuthenticationError):
        aead.decrypt(bytes(tampered_ct), associated_data=aad)

    # 2. Flip bit in IV
    tampered_iv = bytearray(token)
    tampered_iv[0] ^= 0x80
    with pytest.raises(AuthenticationError):
        aead.decrypt(bytes(tampered_iv), associated_data=aad)

    # 3. Flip bit in tag
    tampered_tag = bytearray(token)
    tampered_tag[-1] ^= 0x01
    with pytest.raises(AuthenticationError):
        aead.decrypt(bytes(tampered_tag), associated_data=aad)

    # 4. Wrong associated data
    with pytest.raises(AuthenticationError):
        aead.decrypt(token, associated_data=b"session-id:99")

    # 5. Non-block-aligned tampered token (>= 64 bytes, 1 byte deleted) must raise
    # AuthenticationError, NEVER InvalidPaddingError
    unaligned_token = token[:-33] + token[-32:]
    assert len(unaligned_token) >= 64
    with pytest.raises(AuthenticationError):
        aead.decrypt(unaligned_token, associated_data=aad)

    # 6. Short token (< 64 bytes)
    with pytest.raises(AuthenticationError):
        aead.decrypt(b"too-short", associated_data=aad)

    assert decrypt_calls == 0


# ---------------------------------------------------------------------------
# Module 02: AES-CTR Nonce Reuse & Hardened Unique-Nonce CTR
# ---------------------------------------------------------------------------


def test_ctr_nonce_reuse_xor_invariant_and_edge_cases() -> None:
    key = bytes.fromhex("102132435465768798a9bacbdcedfe0f")
    nonce = bytes.fromhex("a1b2c3d4e5f60708")

    p1 = b"PROTO:v2|HOST=alpha.internal|STATUS=OK|SEQ=0001"
    p2 = b"PROTO:v2|HOST=vault.internal|SECRET=CTR-BROKEN!"
    c1 = aes_ctr_crypt(key, nonce, p1)
    c2 = aes_ctr_crypt(key, nonce, p2)

    assert xor_ciphertexts(c1, c2) == xor_ciphertexts(p1, p2)

    hits = crib_drag(c1, c2, b"PROTO:v2|HOST=")
    assert any(h.offset == 0 and h.recovered_fragment == b"PROTO:v2|HOST=" for h in hits)

    rec = recover_keystream_from_known_plaintext(c1, p1, c2)
    assert rec.recovered_target_plaintext == p2
    assert rec.bytes_recovered == len(p2)

    # Mismatched lengths & non-zero offset recovery
    short_target = c2[:20]
    rec_partial = recover_keystream_from_known_plaintext(c1, b"HOST=alpha", short_target, offset=9)
    assert rec_partial.recovered_target_plaintext == b"HOST=vault"

    # Offset beyond target ciphertext returns 0 recovered bytes without crashing
    rec_past_end = recover_keystream_from_known_plaintext(c1, b"SEQ=0001", c2[:10], offset=39)
    assert rec_past_end.bytes_recovered == 0
    assert rec_past_end.recovered_target_plaintext == b""

    # Crib longer than ciphertext overlap returns []
    assert crib_drag(b"\x01\x02", b"\x03\x04", b"LONG-CRIB") == []

    # Invalid parameters rejected
    with pytest.raises(ValueError):
        crib_drag(c1, c2, b"")
    with pytest.raises(ValueError):
        crib_drag(c1, c2, b"PROTO", min_printable_ratio=1.5)
    with pytest.raises(ValueError):
        recover_keystream_from_known_plaintext(c1, p1 + b"EXTRA", c2)
    with pytest.raises(ValueError):
        recover_keystream_from_known_plaintext(c1, b"PROTO", c2, offset=-1)

    # 64-bit block counter overflow rejected instead of wrapping
    with pytest.raises(OverflowError):
        aes_ctr_crypt(key, nonce, b"A" * 32, initial_counter=(1 << 64) - 1)


def test_hardened_ctr_enforces_unique_nonces_and_counter_bounds() -> None:
    key = bytes.fromhex("102132435465768798a9bacbdcedfe0f")
    prefix = b"\xde\xad\xbe\xef"
    ctr = HardenedCTR(key, session_prefix=prefix)

    # Supplying counter=0 manually first, then auto-allocating skips counter=0 cleanly
    manual_n0 = prefix + (0).to_bytes(4, "big")
    n_manual, ct_manual = ctr.encrypt(b"manual-zero", nonce=manual_n0)
    n_auto, ct_auto = ctr.encrypt(b"auto-next")
    assert n_manual == manual_n0
    assert n_auto == prefix + (1).to_bytes(4, "big")
    assert ctr.decrypt(n_manual, ct_manual) == b"manual-zero"
    assert ctr.decrypt(n_auto, ct_auto) == b"auto-next"

    # Reusing either manual or auto nonce raises NonceReuseError
    with pytest.raises(NonceReuseError):
        ctr.encrypt(b"replay-1", nonce=n_manual)
    with pytest.raises(NonceReuseError):
        ctr.encrypt(b"replay-2", nonce=n_auto)

    # Calling next_nonce() directly reserves the issued nonce so encrypt() cannot reuse it
    reserved_nonce = ctr.next_nonce()
    with pytest.raises(NonceReuseError):
        ctr.encrypt(b"replay-reserved", nonce=reserved_nonce)

    # Exhausted 32-bit message counter raises OverflowError
    ctr._counter = 1 << 32
    with pytest.raises(OverflowError):
        ctr.encrypt(b"overflow-msg")


# ---------------------------------------------------------------------------
# Module 03: ECDSA Repeated-Nonce Recovery & RFC 6979
# ---------------------------------------------------------------------------


def test_ecdsa_sign_verify_repeated_nonce_and_low_s_recovery() -> None:
    d_secret = 0x5E2D4C9A1B7F308E6A4D2F1C9B8E7A6543210FEDCBA9876543210ABCDE123456
    q_public = derive_public_key(d_secret, SECP256K1)
    assert SECP256K1.is_on_curve(q_public.x, q_public.y)
    # Verify symmetric Point * scalar and Point - Point operators
    assert SECP256K1.generator * d_secret == q_public
    assert (q_public - SECP256K1.generator) + SECP256K1.generator == q_public

    reused_k = 0xCAFEBABE11223344556677889900AABBCCDDEEFF102030405060708090A0B0C0
    m1 = b"approve:invoice:1001"
    m2 = b"approve:invoice:1002"

    sig1 = sign_ecdsa(d_secret, m1, k=reused_k)
    sig2 = sign_ecdsa(d_secret, m2, k=reused_k)
    assert sig1.r == sig2.r
    assert verify_ecdsa(q_public, m1, sig1) is True
    assert verify_ecdsa(q_public, m2, sig2) is True

    recovery = recover_private_key_from_reused_nonce(
        m1, sig1, m2, sig2, expected_public_key=q_public
    )
    assert recovery.recovered_k == reused_k
    assert recovery.recovered_private_key == d_secret
    assert recovery.public_key_matches is True

    # BIP-62 low-S / negated-nonce twin (r, n - s2) still recovers exact d when Q is known
    sig2_malleated = ECDSASignature(r=sig2.r, s=SECP256K1.n - sig2.s)
    assert verify_ecdsa(q_public, m2, sig2_malleated) is True
    rec_low_s = recover_private_key_from_reused_nonce(
        m1, sig1, m2, sig2_malleated, expected_public_key=q_public
    )
    assert rec_low_s.recovered_private_key == d_secret
    assert rec_low_s.public_key_matches is True

    # Edge case: distinct messages where negated-nonce / low-S makes s1 == s2 (z1 + z2 == -2*r*d mod n)
    n = SECP256K1.n
    r_val = (reused_k * SECP256K1.generator).x
    assert r_val is not None
    r_mod = r_val % n
    from cipherbreak.ecdsa_nonce_reuse import hash_message_to_int

    z1 = hash_message_to_int(m1)
    z2 = hash_message_to_int(m2)
    d_special = (-(z1 + z2) * pow(2 * r_mod, -1, n)) % n
    q_special = derive_public_key(d_special)
    sp_sig1 = sign_ecdsa(d_special, m1, k=reused_k)
    sp_sig2_neg = sign_ecdsa(d_special, m2, k=n - reused_k)
    assert sp_sig1.s == sp_sig2_neg.s
    assert verify_ecdsa(q_special, m1, sp_sig1) is True
    assert verify_ecdsa(q_special, m2, sp_sig2_neg) is True
    rec_equal_s = recover_private_key_from_reused_nonce(
        m1, sp_sig1, m2, sp_sig2_neg, expected_public_key=q_special
    )
    assert rec_equal_s.recovered_private_key == d_special
    assert rec_equal_s.public_key_matches is True

    # Wrong expected public key reports public_key_matches=False
    other_q = derive_public_key(123456789, SECP256K1)
    rec_wrong_q = recover_private_key_from_reused_nonce(
        m1, sig1, m2, sig2, expected_public_key=other_q
    )
    assert rec_wrong_q.public_key_matches is False


def test_ecdsa_negative_bounds_and_degenerate_inputs() -> None:
    n = SECP256K1.n
    d_secret = 0x1A2B3C4D5E6F708192A3B4C5D6E7F8091A2B3C4D5E6F708192A3B4C5D6E7F809
    q_public = derive_public_key(d_secret, SECP256K1)

    # Off-curve point rejected
    with pytest.raises(ValueError):
        Point(SECP256K1, SECP256K1.gx, (SECP256K1.gy + 1) % SECP256K1.p)

    # Invalid private keys & nonces rejected
    for bad_scalar in (0, -1, n, n + 1, True):
        with pytest.raises(ValueError):
            derive_public_key(bad_scalar)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            sign_ecdsa(bad_scalar, b"msg")  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            rfc6979_generate_k(bad_scalar, b"msg")  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            sign_ecdsa(d_secret, b"msg", k=bad_scalar)  # type: ignore[arg-type]

    # Invalid signature bounds rejected in verify_ecdsa
    assert verify_ecdsa(q_public, b"msg", ECDSASignature(0, 1)) is False
    assert verify_ecdsa(q_public, b"msg", ECDSASignature(1, 0)) is False
    assert verify_ecdsa(q_public, b"msg", ECDSASignature(n, 1)) is False
    assert verify_ecdsa(SECP256K1.infinity, b"msg", ECDSASignature(1, 1)) is False

    # Degenerate recovery cases rejected
    sig_a = sign_ecdsa(d_secret, b"msg-a")
    sig_b = sign_ecdsa(d_secret, b"msg-b")
    with pytest.raises(ValueError):
        # Distinct r (no nonce reuse)
        recover_private_key_from_reused_nonce(b"msg-a", sig_a, b"msg-b", sig_b)
    with pytest.raises(ValueError):
        # Same signature / zero s1 - s2
        recover_private_key_from_reused_nonce(b"msg-a", sig_a, b"msg-b", sig_a)
    with pytest.raises(ValueError):
        # Unreduced s >= n rejected
        recover_private_key_from_reused_nonce(
            b"msg-a", sig_a, b"msg-b", ECDSASignature(sig_a.r, sig_a.s + n)
        )
    with pytest.raises(ValueError):
        # Same message with malleable twin (z1 == z2) rejected
        recover_private_key_from_reused_nonce(
            b"msg-a", sig_a, b"msg-a", ECDSASignature(sig_a.r, n - sig_a.s)
        )
    with pytest.raises(ValueError):
        # Zero r rejected
        recover_private_key_from_reused_nonce(
            b"msg-a", ECDSASignature(0, 5), b"msg-b", ECDSASignature(0, 7)
        )


def test_rfc6979_deterministic_nonce_prevents_reuse() -> None:
    d_secret = 0x1A2B3C4D5E6F708192A3B4C5D6E7F8091A2B3C4D5E6F708192A3B4C5D6E7F809
    q_public = derive_public_key(d_secret, SECP256K1)

    m1 = b"deterministic-message-A"
    m2 = b"deterministic-message-B"

    assert rfc6979_generate_k(d_secret, m1) == rfc6979_generate_k(d_secret, m1)
    assert rfc6979_generate_k(d_secret, m1) != rfc6979_generate_k(d_secret, m2)

    sig1 = sign_ecdsa(d_secret, m1)
    sig2 = sign_ecdsa(d_secret, m2)
    assert sig1.r != sig2.r
    assert verify_ecdsa(q_public, m1, sig1) is True
    assert verify_ecdsa(q_public, m2, sig2) is True


# ---------------------------------------------------------------------------
# Module 04: RSA Parameter Audit, Fermat Factorization, e=3 & OAEP
# ---------------------------------------------------------------------------


def test_rsa_fermat_factorization_and_negative_inputs() -> None:
    weak_kp = generate_close_prime_rsa_key(half_bits=256, gap_offset=2**16)
    assert weak_kp.bit_length == 512
    audit = audit_rsa_parameters(weak_kp)
    assert audit.prime_gap_safe is False
    assert audit.passed is False

    res = fermat_factorize(weak_kp.n, e=weak_kp.e)
    assert {res.p, res.q} == {weak_kp.p, weak_kp.q}
    assert res.private_exponent_d == weak_kp.d
    assert (weak_kp.e * res.private_exponent_d) % weak_kp.phi == 1

    # Small-modulus prime-gap check still rejects close primes even when n_bits < 200
    small_p = next_prime(1 << 63)
    small_close_q = next_prime(small_p + 16)
    assert validate_prime_gap(small_p, small_close_q) is False

    # Degenerate RSA key construction & Fermat inputs rejected
    p1, q1 = next_prime(1009), next_prime(2003)
    with pytest.raises(ValueError):
        construct_rsa_keypair(p1, p1)
    with pytest.raises(ValueError):
        construct_rsa_keypair(p1, q1, e=1)  # e=1 must be rejected!
    with pytest.raises(ValueError):
        construct_rsa_keypair(p1, q1, e=2)  # even e must be rejected!
    with pytest.raises(ValueError):
        fermat_factorize(100)  # even n
    with pytest.raises(ValueError):
        fermat_factorize(1009)  # prime n
    with pytest.raises(ValueError):
        fermat_factorize(p1 * q1, max_steps=0)


def test_rsa_unpadded_e3_wraparound_failure_and_2048bit_oaep_remediation(
    safe_2048_primes: tuple[int, int],
) -> None:
    p, q = safe_2048_primes
    kp_e3 = construct_rsa_keypair(p, q, e=3)
    assert kp_e3.bit_length == 2048
    assert validate_prime_gap(p, q) is True
    assert audit_rsa_parameters(kp_e3).exponent_safe is False

    # Short message (m^3 < n): exact cube root succeeds
    secret = b"UNPADDED-E3-PLAINTEXT"
    c_int = textbook_rsa_encrypt(secret, kp_e3.n, kp_e3.e)
    rec = recover_small_exponent_plaintext(c_int, e=3, n=kp_e3.n)
    assert rec.exact_root is True
    assert rec.recovered_bytes == secret

    # Long message where m^3 >= n (wrap-around modulo n): direct integer cube root MUST fail
    long_msg = b"X" * 100  # 800-bit m -> m^3 ~ 2400 bits > 2048-bit n
    c_wrapped = textbook_rsa_encrypt(long_msg, kp_e3.n, kp_e3.e)
    with pytest.raises(ValueError):
        recover_small_exponent_plaintext(c_wrapped, e=3, n=kp_e3.n)

    with pytest.raises(ValueError):
        recover_small_exponent_plaintext(kp_e3.n + 1, e=3, n=kp_e3.n)

    # Hardened 2048-bit OAEP-SHA256 with e=65537 passes full audit
    kp_safe = construct_rsa_keypair(p, q, e=65537)
    assert audit_rsa_parameters(kp_safe).passed is True

    ct1 = oaep_encrypt(secret, kp_safe.n, kp_safe.e, label=b"ctx")
    ct2 = oaep_encrypt(secret, kp_safe.n, kp_safe.e, label=b"ctx")
    assert ct1 != ct2
    assert oaep_decrypt(ct1, kp_safe, label=b"ctx") == secret
    assert oaep_decrypt(ct2, kp_safe, label=b"ctx") == secret

    # Tampered ciphertext, wrong length, c >= n, or wrong label rejected uniformly
    bad_ct = bytearray(ct1)
    bad_ct[-1] ^= 0x01
    with pytest.raises(ValueError, match="Decryption error"):
        oaep_decrypt(bytes(bad_ct), kp_safe, label=b"ctx")
    with pytest.raises(ValueError, match="Decryption error"):
        oaep_decrypt(ct1, kp_safe, label=b"wrong-ctx")
    with pytest.raises(ValueError, match="Decryption error"):
        oaep_decrypt(ct1[:-1], kp_safe, label=b"ctx")
    with pytest.raises(ValueError, match="Decryption error"):
        oaep_decrypt(b"\xff" * kp_safe.byte_length, kp_safe, label=b"ctx")

    # Small-modulus rejected by OAEP
    tiny_p = next_prime(1 << 63)
    tiny_q = next_prime((1 << 63) + (1 << 50))
    tiny_kp = construct_rsa_keypair(tiny_p, tiny_q, e=65537)
    with pytest.raises(WeakRSAParameterError):
        oaep_encrypt(b"hi", tiny_kp.n, tiny_kp.e)


def test_integer_cube_root_edge_cases() -> None:
    assert integer_cube_root(0) == (0, True)
    assert integer_cube_root(1) == (1, True)
    assert integer_cube_root(27) == (3, True)
    assert integer_cube_root(28) == (3, False)
    with pytest.raises(ValueError):
        integer_cube_root(-8)


# ---------------------------------------------------------------------------
# Module 05: MT19937 State Reconstruction & CSPRNG Remediation
# ---------------------------------------------------------------------------


def test_mt19937_temper_untemper_bijection_and_uint32_bounds() -> None:
    test_words = [0, 1, 0xFFFFFFFF, 0x80000000, 0xDEADBEEF, 0x12345678, 0x9D2C5680]
    for word in test_words:
        assert untemper(temper(word)) == word

    assert invert_right_shift_xor(0x12345678 ^ (0x12345678 >> 11), 11) == 0x12345678
    assert (
        invert_left_shift_mask_xor(0xABCDEF01 ^ ((0xABCDEF01 << 7) & 0x9D2C5680), 7, 0x9D2C5680)
        == 0xABCDEF01
    )

    # Strict 32-bit unsigned bounds enforced
    for bad_val in (-1, 1 << 32, 1 << 64, True):
        with pytest.raises(ValueError):
            temper(bad_val)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            untemper(bad_val)  # type: ignore[arg-type]

    with pytest.raises(ValueError):
        reconstruct_mt19937_state([0] * 623)
    with pytest.raises(ValueError):
        reconstruct_mt19937_state([0] * 623 + [1 << 32])


def test_mt19937_state_recovery_across_twist_boundaries() -> None:
    # Test both zero offset and twist-crossing offset (burn_in=623 crosses twist after 1 output!)
    for burn_in in (0, 17, 623):
        result = demonstrate_mt19937_recovery(
            seed=0x2026CAFE,
            predict_count=700,
            burn_in=burn_in,
        )
        assert result.full_match is True
        assert result.exact_matches == 700
        assert result.predicted_values == result.actual_values

    # Verify cloned random.Random matches identically mid-stream
    rng = random.Random(0xBEEF1234)
    for _ in range(33):
        rng.getrandbits(32)
    observed = [rng.getrandbits(32) for _ in range(624)]
    predictor: MT19937Predictor = reconstruct_mt19937_state(observed)
    cloned = predictor.to_python_random()
    assert [cloned.getrandbits(32) for _ in range(100)] == [rng.getrandbits(32) for _ in range(100)]

    with pytest.raises(ValueError):
        predictor.predict(-1)


def test_secure_token_enforces_minimum_entropy() -> None:
    t1 = generate_secure_token(32)
    t2 = generate_secure_token(32)
    assert t1 != t2
    assert len(t1) >= 40
    with pytest.raises(ValueError):
        generate_secure_token(8)


# ---------------------------------------------------------------------------
# End-to-End CLI Verification
# ---------------------------------------------------------------------------


def test_cli_all_passes(capsys: pytest.CaptureFixture[str]) -> None:
    rc = cli_main(["--all"])
    captured = capsys.readouterr()
    assert rc == 0
    assert "5/5 verification checks passed" in captured.out
