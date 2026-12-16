"""CipherBreak Lab: Offline-reproducible cryptographic analysis, verification, and remediation."""

from cipherbreak.aes_cbc_padding import (
    AuthenticatedAES,
    AuthenticationError,
    InvalidPaddingError,
    InvalidPlaintextError,
    VulnerableCBCOracle,
    hkdf_sha256,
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
    ECDSASignature,
    recover_private_key_from_reused_nonce,
    rfc6979_generate_k,
    sign_ecdsa,
    verify_ecdsa,
)
from cipherbreak.mt19937_state_recovery import (
    MT19937Predictor,
    invert_left_shift_mask_xor,
    invert_right_shift_xor,
    reconstruct_mt19937_state,
    temper,
    untemper,
)
from cipherbreak.rsa_parameter_audit import (
    RSAKeyPair,
    WeakRSAParameterError,
    audit_rsa_parameters,
    fermat_factorize,
    integer_cube_root,
    oaep_decrypt,
    oaep_encrypt,
    recover_small_exponent_plaintext,
    validate_prime_gap,
)

__all__ = [
    "AuthenticatedAES",
    "AuthenticationError",
    "ECDSASignature",
    "HardenedCTR",
    "InvalidPaddingError",
    "InvalidPlaintextError",
    "MT19937Predictor",
    "NonceReuseError",
    "RSAKeyPair",
    "SECP256K1",
    "VulnerableCBCOracle",
    "WeakRSAParameterError",
    "aes_ctr_crypt",
    "audit_rsa_parameters",
    "crib_drag",
    "fermat_factorize",
    "hkdf_sha256",
    "integer_cube_root",
    "invert_left_shift_mask_xor",
    "invert_right_shift_xor",
    "oaep_decrypt",
    "oaep_encrypt",
    "reconstruct_mt19937_state",
    "recover_keystream_from_known_plaintext",
    "recover_plaintext_from_oracle",
    "recover_private_key_from_reused_nonce",
    "recover_small_exponent_plaintext",
    "rfc6979_generate_k",
    "sign_ecdsa",
    "temper",
    "untemper",
    "validate_prime_gap",
    "verify_ecdsa",
]

__version__ = "0.1.0"
