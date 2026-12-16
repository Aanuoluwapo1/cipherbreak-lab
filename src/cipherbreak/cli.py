"""Offline CLI benchmark and verification runner for CipherBreak Lab.

Usage:
    python -m cipherbreak.cli --all
    python -m cipherbreak.cli --module cbc
"""

from __future__ import annotations

import argparse
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass

from cipherbreak.aes_cbc_padding import (
    AuthenticatedAES,
    AuthenticationError,
    VulnerableCBCOracle,
    recover_plaintext_from_oracle,
)
from cipherbreak.ctr_nonce_reuse import (
    HardenedCTR,
    NonceReuseError,
    aes_ctr_crypt,
    crib_drag,
    recover_keystream_from_known_plaintext,
)
from cipherbreak.ecdsa_nonce_reuse import (
    SECP256K1,
    derive_public_key,
    recover_private_key_from_reused_nonce,
    rfc6979_generate_k,
    sign_ecdsa,
    verify_ecdsa,
)
from cipherbreak.mt19937_state_recovery import (
    demonstrate_mt19937_recovery,
    generate_secure_token,
)
from cipherbreak.rsa_parameter_audit import (
    audit_rsa_parameters,
    construct_rsa_keypair,
    fermat_factorize,
    generate_close_prime_rsa_key,
    next_prime,
    oaep_decrypt,
    oaep_encrypt,
    recover_small_exponent_plaintext,
    textbook_rsa_encrypt,
)


@dataclass(frozen=True)
class ExperimentOutcome:
    module_id: str
    target_artifact: str
    recovered_summary: str
    steps_metric: str
    runtime_ms: float
    passed: bool


def _run_cbc_experiment() -> ExperimentOutcome:
    t0 = time.perf_counter()
    key = bytes.fromhex("00112233445566778899aabbccddeeff")
    iv = bytes.fromhex("0f1e2d3c4b5a69788796a5b4c3d2e1f0")
    secret = b"TOP-SECRET:CBC-ORACLE-2BLK"  # 26 bytes -> 2 AES blocks with PKCS#7

    oracle = VulnerableCBCOracle(key)
    iv_out, ct = oracle.encrypt_secret(secret, iv=iv)
    result = recover_plaintext_from_oracle(oracle, iv_out, ct)

    # Verify remediation rejects tampered ciphertext
    aead = AuthenticatedAES(key, mode="etm")
    token = aead.encrypt(secret, associated_data=b"lab-01")
    tampered = bytearray(token)
    tampered[-33] ^= 0x01
    remediation_ok = False
    try:
        aead.decrypt(bytes(tampered), associated_data=b"lab-01")
    except AuthenticationError:
        remediation_ok = aead.decrypt(token, associated_data=b"lab-01") == secret

    elapsed_ms = (time.perf_counter() - t0) * 1000
    passed = (result.recovered_plaintext == secret) and remediation_ok
    return ExperimentOutcome(
        module_id="01-aes-cbc-padding",
        target_artifact="2-block AES-CBC secret",
        recovered_summary=result.recovered_plaintext.decode("ascii"),
        steps_metric=f"{result.oracle_queries} queries",
        runtime_ms=elapsed_ms,
        passed=passed,
    )


def _run_ctr_experiment() -> ExperimentOutcome:
    t0 = time.perf_counter()
    key = bytes.fromhex("102132435465768798a9bacbdcedfe0f")
    reused_nonce = bytes.fromhex("a1b2c3d4e5f60708")

    p1 = b"HEADER:v1|USER=alice|ROLE=auditor|TOKEN=8821"
    p2 = b"HEADER:v1|USER=admin|KEY=CTR-REUSE-LEAK-9942"
    c1 = aes_ctr_crypt(key, reused_nonce, p1)
    c2 = aes_ctr_crypt(key, reused_nonce, p2)

    crib_hits = crib_drag(c1, c2, b"HEADER:v1|USER=")
    rec = recover_keystream_from_known_plaintext(c1, p1, c2)

    # Verify hardened unique-nonce CTR rejects reuse
    hardened = HardenedCTR(key, session_prefix=b"\x01\x02\x03\x04")
    n1, ct1 = hardened.encrypt(p1)
    n2, _ = hardened.encrypt(p2)
    reuse_blocked = False
    try:
        hardened.encrypt(p2, nonce=n1)
    except NonceReuseError:
        reuse_blocked = True

    elapsed_ms = (time.perf_counter() - t0) * 1000
    passed = (
        rec.recovered_target_plaintext == p2
        and any(m.offset == 0 for m in crib_hits)
        and n1 != n2
        and reuse_blocked
        and hardened.decrypt(n1, ct1) == p1
    )
    return ExperimentOutcome(
        module_id="02-ctr-nonce-reuse",
        target_artifact="AES-CTR shared-nonce msg",
        recovered_summary=rec.recovered_target_plaintext.decode("ascii")[:28] + "...",
        steps_metric=f"{rec.bytes_recovered} bytes",
        runtime_ms=elapsed_ms,
        passed=passed,
    )


def _run_ecdsa_experiment() -> ExperimentOutcome:
    t0 = time.perf_counter()
    priv_d = 0x5E2D4C9A1B7F308E6A4D2F1C9B8E7A6543210FEDCBA9876543210ABCDE123456
    pub_q = derive_public_key(priv_d, SECP256K1)
    reused_k = 0x1337C0DE55AAFF112233445566778899AABBCCDDEEFF00112233445566778899

    m1 = b"tx:transfer:100:alice->bob"
    m2 = b"tx:transfer:250:alice->carol"
    sig1 = sign_ecdsa(priv_d, m1, k=reused_k)
    sig2 = sign_ecdsa(priv_d, m2, k=reused_k)

    rec = recover_private_key_from_reused_nonce(m1, sig1, m2, sig2, expected_public_key=pub_q)

    # Verify RFC 6979 deterministic nonces are unique across messages and valid
    k_det1 = rfc6979_generate_k(priv_d, m1)
    k_det2 = rfc6979_generate_k(priv_d, m2)
    sig_safe = sign_ecdsa(priv_d, m1)
    remediation_ok = (k_det1 != k_det2) and verify_ecdsa(pub_q, m1, sig_safe)

    elapsed_ms = (time.perf_counter() - t0) * 1000
    passed = (
        rec.recovered_private_key == priv_d
        and rec.recovered_k == reused_k
        and rec.public_key_matches
        and remediation_ok
    )
    return ExperimentOutcome(
        module_id="03-ecdsa-nonce-reuse",
        target_artifact="secp256k1 scalar d",
        recovered_summary=f"0x{rec.recovered_private_key:064x}"[:18] + "...",
        steps_metric="1 alg. solve",
        runtime_ms=elapsed_ms,
        passed=passed,
    )


def _run_rsa_experiment() -> ExperimentOutcome:
    t0 = time.perf_counter()
    # Part A: Fermat factorization on close primes (512-bit vulnerable demo key)
    weak_kp = generate_close_prime_rsa_key(half_bits=256, gap_offset=2**16)
    audit = audit_rsa_parameters(weak_kp)
    fermat = fermat_factorize(weak_kp.n, e=weak_kp.e)
    inv_ok = (
        fermat.private_exponent_d is not None
        and (weak_kp.e * fermat.private_exponent_d) % weak_kp.phi == 1
    )

    # Part B: Unpadded e=3 cube root vs hardened 2048-bit OAEP-SHA256 key
    # Ensure p, q > sqrt(2) * 2^1023 (top two bits set) so n = p * q is exact 2048 bits
    p_2048 = next_prime((3 << 1022) + 0x13579BDF02468ACE1357)
    while (p_2048 - 1) % 3 == 0:
        p_2048 = next_prime(p_2048 + 2)
    q_2048 = next_prime((3 << 1022) + (1 << 1021) + 0x2468ACE13579BDF02469)
    while (q_2048 - 1) % 3 == 0:
        q_2048 = next_prime(q_2048 + 2)

    kp_e3 = construct_rsa_keypair(p_2048, q_2048, e=3)
    short_secret = b"RSA-SMALL-E3-SECRET"
    c_int = textbook_rsa_encrypt(short_secret, kp_e3.n, kp_e3.e)
    cube_rec = recover_small_exponent_plaintext(c_int, e=3, n=kp_e3.n)

    # Remediation: OAEP-SHA256 on well-separated 2048-bit key with e=65537
    kp_safe = construct_rsa_keypair(p_2048, q_2048, e=65537)
    oaep_ct = oaep_encrypt(short_secret, kp_safe.n, kp_safe.e)
    oaep_ok = (
        oaep_decrypt(oaep_ct, kp_safe) == short_secret and audit_rsa_parameters(kp_safe).passed
    )

    elapsed_ms = (time.perf_counter() - t0) * 1000
    passed = (
        not audit.prime_gap_safe
        and {fermat.p, fermat.q} == {weak_kp.p, weak_kp.q}
        and inv_ok
        and cube_rec.recovered_bytes == short_secret
        and oaep_ok
    )
    return ExperimentOutcome(
        module_id="04-rsa-param-audit",
        target_artifact="Close-prime + e=3 RSA",
        recovered_summary=f"p,q factored & {cube_rec.recovered_bytes.decode('ascii')}",
        steps_metric=f"{fermat.steps} Fermat steps",
        runtime_ms=elapsed_ms,
        passed=passed,
    )


def _run_mt19937_experiment() -> ExperimentOutcome:
    t0 = time.perf_counter()
    rec = demonstrate_mt19937_recovery(seed=0xC1FE4B12, predict_count=50, burn_in=17)
    token = generate_secure_token(32)
    elapsed_ms = (time.perf_counter() - t0) * 1000
    passed = rec.full_match and len(token) >= 40
    return ExperimentOutcome(
        module_id="05-mt19937-recovery",
        target_artifact="624-word MT19937 state",
        recovered_summary=f"{rec.exact_matches}/50 exact future outputs",
        steps_metric="624 untempers",
        runtime_ms=elapsed_ms,
        passed=passed,
    )


EXPERIMENTS: dict[str, Callable[[], ExperimentOutcome]] = {
    "cbc": _run_cbc_experiment,
    "ctr": _run_ctr_experiment,
    "ecdsa": _run_ecdsa_experiment,
    "rsa": _run_rsa_experiment,
    "mt19937": _run_mt19937_experiment,
}


def format_table(outcomes: list[ExperimentOutcome]) -> str:
    headers = (
        "Module",
        "Target Artifact",
        "Recovered Secret / Proof",
        "Work / Steps",
        "Time (ms)",
        "Status",
    )
    rows = [
        (
            o.module_id,
            o.target_artifact,
            o.recovered_summary,
            o.steps_metric,
            f"{o.runtime_ms:.2f}",
            "PASS" if o.passed else "FAIL",
        )
        for o in outcomes
    ]
    widths = [max(len(headers[i]), *(len(r[i]) for r in rows)) for i in range(len(headers))]
    sep = "+-" + "-+-".join("-" * w for w in widths) + "-+"
    fmt = "| " + " | ".join(f"{{:<{w}}}" for w in widths) + " |"
    lines = [sep, fmt.format(*headers), sep]
    for row in rows:
        lines.append(fmt.format(*row))
    lines.append(sep)
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="cipherbreak",
        description="CipherBreak Lab: Offline cryptographic analysis & verification suite.",
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--all", action="store_true", help="Run all 5 reproducible experiments.")
    group.add_argument(
        "--module",
        choices=tuple(EXPERIMENTS.keys()),
        help="Run a single verification module.",
    )
    args = parser.parse_args(argv)

    selected = list(EXPERIMENTS.values()) if args.all else [EXPERIMENTS[args.module]]
    outcomes = [fn() for fn in selected]

    print("\nCipherBreak Lab — Offline Cryptographic Verification Suite")
    print(format_table(outcomes))
    passed_count = sum(1 for o in outcomes if o.passed)
    print(f"Summary: {passed_count}/{len(outcomes)} verification checks passed.\n")
    return 0 if all(o.passed for o in outcomes) else 1


if __name__ == "__main__":
    sys.exit(main())
