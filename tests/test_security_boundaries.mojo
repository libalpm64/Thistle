from std.collections import List

from thistle.aes import AESExpandedKey
from thistle.aes_ni import AESGCMContext
from thistle.argon2 import variable_length_hash_into
from thistle.blake2b import Blake2b
from thistle.chacha20poly1305 import (
    chacha20_poly1305_encrypt,
    xchacha20_poly1305_encrypt,
    xchacha20_poly1305_decrypt,
    hchacha20
)
from thistle.chacha20 import ChaCha20
from thistle.curve25519 import FieldElement51
from thistle.ed25519 import (
    Ed25519SigningKey,
    ed25519_generate_public_key,
    ed25519_sign
)
from thistle.ml_dsa import mldsa44_private_key_from_seed, mldsa_verify
from thistle.p384 import p384_ecdsa_sign, p384_public_key
from thistle.pbkdf2 import (
    PBKDF2_SHA256_MAX_DKLEN,
    PBKDF2_SHA512_MAX_DKLEN,
    PBKDF2SHA256,
    PBKDF2SHA512,
    pbkdf2_hmac_sha256,
    pbkdf2_hmac_sha512
)
from thistle.poly1305 import Poly1305
from thistle.tls_kdf import (
    hkdf_expand_sha256_into,
    tls12_prf_sha256_into,
    tls12_prf_sha384_into
)
from thistle.x25519 import x25519, x25519_checked


def test_chacha_streaming() raises:
    var nonce = List[UInt8](length=12, fill=0)
    var key = SIMD[DType.uint8, 32](0)
    for length in [0, 1, 63, 64, 65, 255, 256, 257, 511, 512, 513, 767, 768, 769, 1025, 1601]:
        var whole = List[UInt8](length=length, fill=0xA5)
        var reference = ChaCha20(key, Span[UInt8, ...](nonce))
        var whole_span = Span[mut=True, UInt8, ...](whole)
        reference.encrypt_inplace(whole_span)
        for split_at in [0, 1, 7, 63, 64, 65, 255, 256, 511, 768]:
            if split_at > length:
                continue
            var split = List[UInt8](length=length, fill=0xA5)
            var cipher = ChaCha20(key, Span[UInt8, ...](nonce))
            var first = Span[mut=True, UInt8, ...](unsafe_ptr=split.unsafe_ptr(), length=split_at)
            var rest = Span[mut=True, UInt8, ...](unsafe_ptr=split.unsafe_ptr().unsafe_offset(split_at), length=length - split_at)
            cipher.encrypt_inplace(first)
            cipher.encrypt_inplace(rest)
            for i in range(length):
                if split[i] != whole[i]:
                    raise Error("ChaCha20 chunk boundaries changed ciphertext")

    var final_block = List[UInt8](length=64, fill=0)
    var cipher = ChaCha20(key, Span[UInt8, ...](nonce), UInt32(0xFFFFFFFF))
    var first = Span[mut=True, UInt8, ...](unsafe_ptr=final_block.unsafe_ptr(), length=1)
    cipher.encrypt_inplace(first)
    var excessive = List[UInt8](length=64, fill=0xA5)
    var excessive_span = Span[mut=True, UInt8, ...](excessive)
    var rejected = False
    try:
        cipher.encrypt_inplace(excessive_span)
    except:
        rejected = True
    if not rejected:
        raise Error("ChaCha20 accepted data beyond its remaining keystream")
    for i in range(64):
        if excessive[i] != 0xA5:
            raise Error("ChaCha20 changed output on counter exhaustion")
    var rest = Span[mut=True, UInt8, ...](unsafe_ptr=final_block.unsafe_ptr().unsafe_offset(1), length=63)
    cipher.encrypt_inplace(rest)
    rejected = False
    try:
        cipher.encrypt_inplace(first)
    except:
        rejected = True
    if not rejected:
        raise Error("ChaCha20 reused its counter after exhaustion")


def main() raises:
    test_chacha_streaming()
    var empty = List[UInt8]()
    var short = List[UInt8](length=15, fill=0)
    var rejected = False
    try:
        var key = AESExpandedKey(Span[UInt8, ...](short))
        _ = key
    except:
        rejected = True
    if not rejected:
        raise Error("AES accepted an undersized key")

    var argon_output = List[UInt8](length=4, fill=0)
    rejected = False
    try:
        variable_length_hash_into(
            5,
            Span[UInt8, ...](empty),
            Span[mut=True, UInt8, ...](argon_output)
        )
    except:
        rejected = True
    if not rejected:
        raise Error("Argon2 accepted an undersized destination")

    var blake_output = List[UInt8](length=31, fill=0)
    var blake = Blake2b(32)
    blake.update(Span[UInt8, ...](empty))
    rejected = False
    try:
        blake.finalize_into(Span[mut=True, UInt8, ...](blake_output))
    except:
        rejected = True
    if not rejected:
        raise Error("BLAKE2b accepted an undersized destination")

    var poly_key = List[UInt8](length=32, fill=0)
    var poly_output = List[UInt8](length=15, fill=0)
    var poly = Poly1305(Span[UInt8, ...](poly_key))
    rejected = False
    try:
        poly.finalize_into(Span[mut=True, UInt8, ...](poly_output))
    except:
        rejected = True
    if not rejected:
        raise Error("Poly1305 accepted an undersized destination")
    var poly_valid_output = List[UInt8](length=16, fill=0)
    poly.finalize_into(Span[mut=True, UInt8, ...](poly_valid_output))
    rejected = False
    try:
        poly.finalize_into(Span[mut=True, UInt8, ...](poly_valid_output))
    except:
        rejected = True
    if not rejected:
        raise Error("Poly1305 allowed finalization after finalization")
    var wiped_poly = Poly1305(Span[UInt8, ...](poly_key))
    wiped_poly.wipe()
    rejected = False
    try:
        wiped_poly.finalize_into(Span[mut=True, UInt8, ...](poly_valid_output))
    except:
        rejected = True
    if not rejected:
        raise Error("Poly1305 allowed finalization after wipe")

    var key32 = List[UInt8](length=32, fill=1)
    var point32 = List[UInt8](length=32, fill=0)
    point32[0] = 9
    var output31 = List[UInt8](length=31, fill=0)
    rejected = False
    try:
        x25519(
            Span[UInt8, ...](key32),
            Span[UInt8, ...](point32),
            Span[mut=True, UInt8, ...](output31)
        )
    except:
        rejected = True
    if not rejected:
        raise Error("X25519 accepted an undersized destination")

    var zero_point = List[UInt8](length=32, fill=0)
    var x25519_output = List[UInt8](length=32, fill=0)
    rejected = False
    try:
        x25519_checked(
            Span[UInt8, ...](key32),
            Span[UInt8, ...](zero_point),
            Span[mut=True, UInt8, ...](x25519_output)
        )
    except:
        rejected = True
    if not rejected:
        raise Error("X25519 checked API accepted an all-zero shared secret")

    var input16 = List[UInt8](length=16, fill=0)
    rejected = False
    try:
        hchacha20(
            Span[UInt8, ...](key32),
            Span[UInt8, ...](input16),
            Span[mut=True, UInt8, ...](output31)
        )
    except:
        rejected = True
    if not rejected:
        raise Error("HChaCha20 accepted an undersized destination")

    var chacha_key = SIMD[DType.uint8, 32](0)
    var oversized_nonce = List[UInt8](length=16, fill=0)
    rejected = False
    try:
        var invalid_cipher = ChaCha20(
            chacha_key, Span[UInt8, ...](oversized_nonce)
        )
        _ = invalid_cipher
    except:
        rejected = True
    if not rejected:
        raise Error("ChaCha20 accepted a nonce longer than 12 bytes")

    var nonce_a = List[UInt8](length=12, fill=0)
    var nonce_b = List[UInt8](length=12, fill=0)
    nonce_b[11] = 1
    var zeros = List[UInt8](length=64, fill=0)
    var stream_a = List[UInt8](length=64, fill=0)
    var stream_b = List[UInt8](length=64, fill=0)
    var cipher_a = ChaCha20(chacha_key, Span[UInt8, ...](nonce_a))
    var cipher_b = ChaCha20(chacha_key, Span[UInt8, ...](nonce_b))
    var stream_a_span = Span[mut=True, UInt8, ...](stream_a)
    var stream_b_span = Span[mut=True, UInt8, ...](stream_b)
    cipher_a.encrypt_into(
        Span[UInt8, ...](zeros), stream_a_span
    )
    cipher_b.encrypt_into(
        Span[UInt8, ...](zeros), stream_b_span
    )
    var nonce_affects_stream = False
    for i in range(64):
        nonce_affects_stream |= stream_a[i] != stream_b[i]
    if not nonce_affects_stream:
        raise Error("ChaCha20 ignored the final nonce byte")

    var ed_private = List[UInt8](length=32, fill=1)
    var ed_public_short = List[UInt8](length=31, fill=0)
    rejected = False
    try:
        ed25519_generate_public_key(
            Span[UInt8, ...](ed_private),
            Span[mut=True, UInt8, ...](ed_public_short)
        )
    except:
        rejected = True
    if not rejected:
        raise Error("Ed25519 accepted an undersized public-key destination")

    var ed_signature_short = List[UInt8](length=63, fill=0)
    rejected = False
    try:
        ed25519_sign(
            Span[UInt8, ...](ed_private),
            Span[UInt8, ...](empty),
            Span[mut=True, UInt8, ...](ed_signature_short)
        )
    except:
        rejected = True
    if not rejected:
        raise Error("Ed25519 accepted an undersized signature destination")

    var ed_key = Ed25519SigningKey(Span[UInt8, ...](ed_private))
    if ed_key.public_key_into(
        Span[mut=True, UInt8, ...](ed_public_short)
    ):
        raise Error("Ed25519 key object accepted an undersized public-key destination")
    rejected = False
    try:
        ed_key.sign(
            Span[UInt8, ...](empty),
            Span[mut=True, UInt8, ...](ed_signature_short)
        )
    except:
        rejected = True
    if not rejected:
        raise Error("Ed25519 key object accepted an undersized signature destination")

    var empty_salt = List[UInt8]()
    rejected = False
    try:
        _ = pbkdf2_hmac_sha256(
            Span[UInt8, ...](empty),
            Span[UInt8, ...](empty_salt),
            1,
            PBKDF2_SHA256_MAX_DKLEN + 1
        )
    except:
        rejected = True
    if not rejected:
        raise Error("PBKDF2-SHA256 accepted an oversized derived key")

    rejected = False
    try:
        _ = pbkdf2_hmac_sha512(
            Span[UInt8, ...](empty),
            Span[UInt8, ...](empty_salt),
            1,
            PBKDF2_SHA512_MAX_DKLEN + 1
        )
    except:
        rejected = True
    if not rejected:
        raise Error("PBKDF2-SHA512 accepted an oversized derived key")

    var pbkdf256 = PBKDF2SHA256(Span[UInt8, ...](empty))
    rejected = False
    try:
        _ = pbkdf256.derive(Span[UInt8, ...](empty_salt), 0, 32)
    except:
        rejected = True
    if not rejected:
        raise Error("PBKDF2-SHA256 context accepted zero iterations")

    var pbkdf512 = PBKDF2SHA512(Span[UInt8, ...](empty))
    rejected = False
    try:
        _ = pbkdf512.derive(Span[UInt8, ...](empty_salt), 0, 64)
    except:
        rejected = True
    if not rejected:
        raise Error("PBKDF2-SHA512 context accepted zero iterations")

    var nonce = List[UInt8](length=12, fill=0)
    var plaintext = List[UInt8](length=16, fill=0)
    var ciphertext = List[UInt8](length=15, fill=0)
    var tag = List[UInt8](length=16, fill=0)
    rejected = False
    try:
        chacha20_poly1305_encrypt(
            Span[UInt8, ...](key32),
            Span[UInt8, ...](nonce),
            Span[UInt8, ...](empty),
            Span[UInt8, ...](plaintext),
            Span[mut=True, UInt8, ...](ciphertext),
            Span[mut=True, UInt8, ...](tag)
        )
    except:
        rejected = True
    if not rejected:
        raise Error("ChaCha20-Poly1305 accepted an undersized destination")

    var p384_private = List[UInt8](length=48, fill=0)
    p384_private[47] = 1
    var p384_output = List[UInt8](length=96, fill=0)
    if p384_public_key(
        Span[UInt8, ...](p384_private),
        Span[mut=True, UInt8, ...](p384_output)
    ):
        raise Error("P-384 public-key API accepted an undersized destination")

    var short_signature384 = List[UInt8](length=95, fill=0)
    if p384_ecdsa_sign(
        Span[UInt8, ...](p384_private),
        Span[UInt8, ...](plaintext),
        Span[mut=True, UInt8, ...](short_signature384)
    ):
        raise Error("P-384 signing accepted an undersized destination")

    # AES-GCM: verify-before-decrypt (no unauthenticated plaintext release) and in-place decryption.
    var gcm_key = List[UInt8](length=16, fill=0x42)
    var gcm_nonce = List[UInt8](length=12, fill=0x11)
    var gcm_aad = List[UInt8](length=19, fill=0x33)
    var gcm_ctx = AESGCMContext(Span[UInt8, ...](gcm_key))
    for gcm_len in [0, 1, 15, 16, 17, 128, 129, 257]:
        var pt = List[UInt8](length=gcm_len, fill=0)
        for i in range(gcm_len):
            pt[i] = UInt8((i * 13 + 7) & 0xFF)
        var ct = List[UInt8](length=gcm_len, fill=0)
        var gcm_tag = List[UInt8](length=16, fill=0)
        gcm_ctx.encrypt_into(
            Span[UInt8, ...](gcm_nonce),
            Span[UInt8, ...](pt),
            Span[UInt8, ...](gcm_aad),
            Span[mut=True, UInt8, ...](ct),
            Span[mut=True, UInt8, ...](gcm_tag),
        )
        # Tag mismatch must fail without writing decrypted bytes into output.
        var bad_tag = gcm_tag.copy()
        bad_tag[0] ^= 0x01
        var sentinel = List[UInt8](length=gcm_len, fill=0xEE)
        if gcm_ctx.decrypt_into(
            Span[UInt8, ...](gcm_nonce),
            Span[UInt8, ...](ct),
            Span[UInt8, ...](gcm_aad),
            Span[UInt8, ...](bad_tag),
            Span[mut=True, UInt8, ...](sentinel),
        ):
            raise Error("AES-GCM accepted a modified tag")
        for i in range(gcm_len):
            if sentinel[i] != 0xEE:
                raise Error("AES-GCM released unauthenticated output on tag failure")
        # In-place decryption (ciphertext and output alias the same buffer).
        var inplace = ct.copy()
        var inplace_ro = Span[mut=False, UInt8, ImmutAnyOrigin](
            unsafe_ptr=inplace.unsafe_ptr().unsafe_mut_cast[False]().unsafe_origin_cast[ImmutAnyOrigin](),
            length=gcm_len,
        )
        if not gcm_ctx.decrypt_into(
            Span[UInt8, ...](gcm_nonce),
            inplace_ro,
            Span[UInt8, ...](gcm_aad),
            Span[UInt8, ...](gcm_tag),
            Span[mut=True, UInt8, ...](inplace),
        ):
            raise Error("AES-GCM in-place decryption failed")
        for i in range(gcm_len):
            if inplace[i] != pt[i]:
                raise Error("AES-GCM in-place decryption produced wrong plaintext")

    # XChaCha20-Poly1305 round-trip and tag rejection.
    var xnonce = List[UInt8](length=24, fill=0x5A)
    var xpt = List[UInt8](length=73, fill=0x2B)
    var xct = List[UInt8](length=73, fill=0)
    var xtag = List[UInt8](length=16, fill=0)
    var xdec = List[UInt8](length=73, fill=0xDD)
    xchacha20_poly1305_encrypt(
        Span[UInt8, ...](key32),
        Span[UInt8, ...](xnonce),
        Span[UInt8, ...](gcm_aad),
        Span[UInt8, ...](xpt),
        Span[mut=True, UInt8, ...](xct),
        Span[mut=True, UInt8, ...](xtag),
    )
    if not xchacha20_poly1305_decrypt(
        Span[UInt8, ...](key32),
        Span[UInt8, ...](xnonce),
        Span[UInt8, ...](gcm_aad),
        Span[UInt8, ...](xct),
        Span[UInt8, ...](xtag),
        Span[mut=True, UInt8, ...](xdec),
    ):
        raise Error("XChaCha20-Poly1305 valid decryption failed")
    for i in range(len(xpt)):
        if xdec[i] != xpt[i]:
            raise Error("XChaCha20-Poly1305 plaintext mismatch")
    xtag[15] ^= 0x80
    if xchacha20_poly1305_decrypt(
        Span[UInt8, ...](key32),
        Span[UInt8, ...](xnonce),
        Span[UInt8, ...](gcm_aad),
        Span[UInt8, ...](xct),
        Span[UInt8, ...](xtag),
        Span[mut=True, UInt8, ...](xdec),
    ):
        raise Error("XChaCha20-Poly1305 accepted a forged tag")

    # TLS KDF aliasing rejection.
    var kdf_buf = List[UInt8](length=64, fill=0x77)
    var kdf_alias = Span[mut=False, UInt8, ImmutAnyOrigin](
        unsafe_ptr=kdf_buf.unsafe_ptr().unsafe_mut_cast[False]().unsafe_origin_cast[ImmutAnyOrigin](),
        length=16,
    )
    rejected = False
    try:
        hkdf_expand_sha256_into(
            Span[UInt8, ...](key32),
            kdf_alias,
            Span[mut=True, UInt8, ...](kdf_buf),
        )
    except:
        rejected = True
    if not rejected:
        raise Error("HKDF-Expand accepted aliased output/info")

    rejected = False
    try:
        tls12_prf_sha256_into(
            Span[UInt8, ...](key32),
            Span[UInt8, ...](gcm_aad),
            kdf_alias,
            Span[mut=True, UInt8, ...](kdf_buf),
        )
    except:
        rejected = True
    if not rejected:
        raise Error("TLS 1.2 PRF SHA-256 accepted aliased output/seed")

    rejected = False
    try:
        tls12_prf_sha384_into(
            Span[UInt8, ...](key32),
            Span[UInt8, ...](gcm_aad),
            kdf_alias,
            Span[mut=True, UInt8, ...](kdf_buf),
        )
    except:
        rejected = True
    if not rejected:
        raise Error("TLS 1.2 PRF SHA-384 accepted aliased output/seed")

    # ML-DSA verify must return False (not raise) on malformed/truncated signatures.
    var dsa_seed = List[UInt8](length=32, fill=0x19)
    var dsa_priv = mldsa44_private_key_from_seed(Span[UInt8, ...](dsa_seed))
    var bad_sig = List[UInt8](length=16, fill=0)
    if mldsa_verify(
        dsa_priv.pub,
        Span[UInt8, ...](plaintext),
        Span[UInt8, ...](bad_sig),
        Span[UInt8, ...](empty),
    ):
        raise Error("ML-DSA verify accepted a truncated signature")

    # FieldElement51.from_int must handle values >= 2^51 and negative values safely.
    var big_pos = Int(1) << 55
    if FieldElement51.from_int(big_pos).to_int() != big_pos:
        raise Error("FieldElement51.from_int/to_int failed for value >= 2^51")
    var neg_sum = FieldElement51.from_int(-12345) + FieldElement51.from_int(12345)
    if neg_sum.to_int() != 0:
        raise Error("FieldElement51.from_int failed for negative value")

    print("Security boundary tests passed")
