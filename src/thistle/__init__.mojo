"""Thistle public API."""

from .sha2 import sha224_hash, sha256_hash, sha384_hash, sha512_hash
from .sha2 import SHA256Context, SHA512Context
from .sha3 import sha3_224, sha3_256, sha3_384, sha3_512, shake128, shake256
from .sha_ni import sha256ni_hash, has_sha_ni
from .blake2b import blake2b_hash, blake2b_hash_keyed, Blake2b
from .blake3 import blake3_hash, blake3_parallel_hash, Hasher

from .pbkdf2 import hmac_sha256, hmac_sha384, hmac_sha512
from .pbkdf2 import pbkdf2_hmac_sha256, pbkdf2_hmac_sha512
from .tls_kdf import (
    hkdf_extract_sha256, hkdf_extract_sha256_into,
    hkdf_expand_sha256, hkdf_expand_sha256_into,
    tls12_prf_sha256, tls12_prf_sha256_into,
    tls12_prf_sha384, tls12_prf_sha384_into,
    tls13_hkdf_expand_label_sha256, tls13_hkdf_expand_label_sha256_into,
    tls13_derive_secret_sha256, tls13_derive_secret_sha256_into,
    tls13_handshake_secret_sha256, tls13_handshake_traffic_secret_sha256,
    tls13_master_secret_sha256, tls13_application_traffic_secret_sha256,
    tls13_traffic_key_sha256, tls13_traffic_iv_sha256,
    tls13_next_traffic_secret_sha256, tls13_finished_sha256,
    tls13_verify_finished_sha256
)
from .tls13 import (
    TLS13ClientHandshake, TLS13ServerHandshake, TLS13Connection,
    TLS13CertificateVerifier, tls13_client_from_pinned_certificate, tls13_server_from_certificate
)
from .tls13_record import (
    TLS13RecordSealer, TLS13RecordOpener, TLS13_ALERT, TLS13_HANDSHAKE,
    TLS13_APPLICATION_DATA, TLS13_MAX_CONTENT, TLS13_AES128_GCM_RECORD_LIMIT,
    TLS13_RECORD_LIMIT, TLS13_AES128_GCM_SHA256, TLS13_CHACHA20_POLY1305_SHA256,
    TLS13RecordDeframer, TLS13HandshakeAssembler,
    tls13_encode_plaintext_record, tls13_decode_plaintext_record,
    TLS13_CHANGE_CIPHER_SPEC, TLS13_MAX_CIPHERTEXT,
    TLS13_MAX_HANDSHAKE_BODY, TLS13_FRAMING_BUFFER_LIMIT
)
from .tls13_hello import (
    TLS13ClientHello, TLS13ServerHello,
    tls13_encode_client_hello, tls13_parse_client_hello,
    tls13_encode_server_hello, tls13_parse_server_hello,
    TLS13_HELLO_AES128_GCM_SHA256, TLS13_HELLO_X25519, TLS13_HELLO_ED25519,
    TLS13_DEFAULT_GROUP, TLS13_HELLO_X25519MLKEM768, TLS13_HELLO_MLDSA44, TLS13_HELLO_MLDSA65, TLS13_HELLO_MLDSA87,
    TLS13_HELLO_CHACHA20_POLY1305_SHA256
)
from .tls13_auth import (
    tls13_encode_encrypted_extensions, tls13_check_encrypted_extensions,
    tls13_encode_certificate, tls13_check_certificate,
    tls13_encode_certificate_verify, tls13_parse_certificate_verify,
    tls13_encode_finished, tls13_parse_finished, TLS13_MAX_CERTIFICATE_BYTES,
    tls13_certificate_verify_input_sha256,
    TLS13_DEFAULT_SIGNATURE_SCHEME, TLS13_SIG_RSA_PSS_RSAE_SHA256, TLS13_SIG_ED25519, TLS13_SIG_MLDSA44, TLS13_SIG_MLDSA65, TLS13_SIG_MLDSA87,
    TLS13_SIG_SLHDSA_SHA2_128S, TLS13_SIG_SLHDSA_SHA2_128F,
    TLS13_SIG_SLHDSA_SHA2_192S, TLS13_SIG_SLHDSA_SHA2_192F,
    TLS13_SIG_SLHDSA_SHA2_256S, TLS13_SIG_SLHDSA_SHA2_256F,
    TLS13_SIG_SLHDSA_SHAKE_128S, TLS13_SIG_SLHDSA_SHAKE_128F,
    TLS13_SIG_SLHDSA_SHAKE_192S, TLS13_SIG_SLHDSA_SHAKE_192F,
    TLS13_SIG_SLHDSA_SHAKE_256S, TLS13_SIG_SLHDSA_SHAKE_256F,
    tls13_signature_supported, tls13_signature_size, tls13_signature_public_key_size,
    tls13_signature_check_private_key, tls13_signature_sign, tls13_signature_verify
)
from .x509 import (
    x509_extract_leaf_spki, x509_extract_spki, X509_MAX_DER_BYTES,
    X509_RSA, X509_ED25519, X509_ML_DSA_44, X509_ML_DSA_65, X509_ML_DSA_87,
    X509_SLH_DSA_SHA2_128S, X509_SLH_DSA_SHA2_128F,
    X509_SLH_DSA_SHA2_192S, X509_SLH_DSA_SHA2_192F,
    X509_SLH_DSA_SHA2_256S, X509_SLH_DSA_SHA2_256F,
    X509_SLH_DSA_SHAKE_128S, X509_SLH_DSA_SHAKE_128F,
    X509_SLH_DSA_SHAKE_192S, X509_SLH_DSA_SHAKE_192F,
    X509_SLH_DSA_SHAKE_256S, X509_SLH_DSA_SHAKE_256F
)
from .argon2 import Argon2id, argon2id_hash_string

from .aes import (
    AESKey, AESExpandedKey, expand_key_128, expand_key_192, expand_key_256
)

# Low-level kernel exports require callers to provide correctly sized pointers and buffers.
from .aes_ni import (
    has_aes_ni, aes_gcm_ctr_kernel, aes_gcm_encrypt, aes_gcm_decrypt, AESGCMContext
)
from .aes_gpu import (
    aes_gpu_kernel_ecb, aes_gpu_kernel_ctr, aes_gpu_kernel_gcm_ctr
)
from .camellia import CamelliaCipher
from .chacha20 import ChaCha20, chacha20_block
from .poly1305 import Poly1305, poly1305_mac
from .chacha20poly1305 import (
    chacha20_poly1305_encrypt, chacha20_poly1305_decrypt,
    xchacha20_poly1305_encrypt, xchacha20_poly1305_decrypt,
    hchacha20
)
from .kcipher2 import KCipher2

from .x25519 import x25519, x25519_checked, x25519_public_key, x25519_keygen
from .ed25519 import (
    ed25519_generate_public_key, ed25519_sign, ed25519_verify, Ed25519SigningKey
)
from .p384 import (
    p384_public_key, p384_ecdh, p384_keygen,
    p384_ecdsa_sign, p384_ecdsa_sign_digest,
    p384_ecdsa_verify, p384_ecdsa_verify_digest,
    p384_ecdsa_sign_der, p384_ecdsa_verify_der,
    P384_SIZE, P384_POINT_SIZE, P384_SIGNATURE_SIZE
)
from .rsa import (
    RsaPublicKey, RsaPrivateKey, RsaCrtPrivateKey,
    rsa_pss_verify, rsa_pss_sha256_verify,
    rsa_pss_sha384_verify, rsa_pss_sha512_verify,
    rsa_pss_sign, rsa_pss_sign_with_salt,
    rsa_pss_sha256_sign, rsa_pss_sha384_sign, rsa_pss_sha512_sign,
    rsa_pss_crt_sign, rsa_pss_crt_sign_with_salt,
    rsa_pss_crt_sha256_sign, rsa_pss_crt_sha384_sign,
    rsa_pss_crt_sha512_sign,
    rsa_pkcs1_v15_sha256_sign, rsa_pkcs1_v15_crt_sha256_sign,
    rsa_pkcs1_v15_verify, rsa_pkcs1_v15_sha1_verify,
    rsa_pkcs1_v15_sha256_verify, rsa_pkcs1_v15_sha384_verify,
    rsa_pkcs1_v15_sha512_verify
)

from .ml_kem import mlkem512_keygen, mlkem768_keygen, mlkem1024_keygen
from .ml_kem import mlkem512_encaps, mlkem768_encaps, mlkem1024_encaps
from .ml_kem import mlkem512_decaps, mlkem768_decaps, mlkem1024_decaps
from .ml_kem import (
    MLKEM512_PUBLICKEYBYTES, MLKEM512_SECRETKEYBYTES, MLKEM512_CIPHERTEXTBYTES,
    MLKEM768_PUBLICKEYBYTES, MLKEM768_SECRETKEYBYTES, MLKEM768_CIPHERTEXTBYTES,
    MLKEM1024_PUBLICKEYBYTES, MLKEM1024_SECRETKEYBYTES, MLKEM1024_CIPHERTEXTBYTES,
    MLKEM_BYTES
)
from .ml_dsa import mldsa44_keygen, mldsa65_keygen, mldsa87_keygen
from .ml_dsa import (
    mldsa_sign, mldsa_sign_hedged, mldsa_sign_deterministic, mldsa_verify
)
from .ml_dsa import mldsa44_public_key, mldsa65_public_key, mldsa87_public_key
from .ml_dsa import (
    MLDSA44_PUBLICKEYBYTES, MLDSA44_SECRETKEYBYTES, MLDSA44_BYTES,
    MLDSA65_PUBLICKEYBYTES, MLDSA65_SECRETKEYBYTES, MLDSA65_BYTES,
    MLDSA87_PUBLICKEYBYTES, MLDSA87_SECRETKEYBYTES, MLDSA87_BYTES
)

from .random import random_bytes, random_fill

from .slh_dsa import (
    SLH_DSA_PUBLIC_KEY_SIZE, SLH_DSA_PRIVATE_KEY_SIZE, SLH_DSA_SIGNATURE_SIZE,
    SLHDSAParams, SLH_DSA_SHAKE_128S, SLH_DSA_SHAKE_128F,
    SLH_DSA_SHAKE_192S, SLH_DSA_SHAKE_192F, SLH_DSA_SHAKE_256S, SLH_DSA_SHAKE_256F,
    SLH_DSA_SHA2_128S, SLH_DSA_SHA2_128F, SLH_DSA_SHA2_192S, SLH_DSA_SHA2_192F,
    SLH_DSA_SHA2_256S, SLH_DSA_SHA2_256F,
    slhdsa_params, slhdsa_public_key_size, slhdsa_private_key_size, slhdsa_signature_size,
    slhdsa_keygen_from_seeds, slhdsa_keygen, slhdsa_sign,
    slhdsa_sign_deterministic, slhdsa_sign_hedged, slhdsa_verify,
    SLHDSAPrehash, SLH_DSA_PREHASH_SHA224, SLH_DSA_PREHASH_SHA256,
    SLH_DSA_PREHASH_SHA384, SLH_DSA_PREHASH_SHA512,
    SLH_DSA_PREHASH_SHA512_224, SLH_DSA_PREHASH_SHA512_256,
    SLH_DSA_PREHASH_SHA3_224, SLH_DSA_PREHASH_SHA3_256,
    SLH_DSA_PREHASH_SHA3_384, SLH_DSA_PREHASH_SHA3_512,
    SLH_DSA_PREHASH_SHAKE128, SLH_DSA_PREHASH_SHAKE256,
    slhdsa_prehash, slhdsa_prehash_preserves_strength,
    slhdsa_sign_prehash, slhdsa_sign_prehash_deterministic,
    slhdsa_sign_prehash_hedged, slhdsa_verify_prehash
)

from . import fips

comptime VERSION = "1.1.0"
