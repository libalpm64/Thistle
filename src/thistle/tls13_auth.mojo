"""TLS 1.3 certificates, handshake signatures and Finished messages."""

from std.collections import List
from std.utils import StaticTuple
from .tls13_record import TLS13_MAX_HANDSHAKE_BODY, _copy_bytes, _put_bytes
from .ed25519 import ed25519_sign, ed25519_verify
from .rsa import SHA256
from .x509 import _rsa_public_key
from .ml_dsa import (
    MLDSAParams, MLDSAPrivateKey, params44, params65, params87,
    public_key_size, private_key_size, signature_size, new_public_key,
    mldsa_private_key_from_seed, mldsa_private_key_from_semiexpanded,
    mldsa_sign_hedged, mldsa_verify,
)
from .slh_dsa import (
    SLHDSAParams,
    SLH_DSA_SHA2_128S, SLH_DSA_SHA2_128F, SLH_DSA_SHA2_192S, SLH_DSA_SHA2_192F,
    SLH_DSA_SHA2_256S, SLH_DSA_SHA2_256F, SLH_DSA_SHAKE_128S, SLH_DSA_SHAKE_128F,
    SLH_DSA_SHAKE_192S, SLH_DSA_SHAKE_192F, SLH_DSA_SHAKE_256S, SLH_DSA_SHAKE_256F,
    slhdsa_public_key_size, slhdsa_private_key_size, slhdsa_signature_size,
    slhdsa_sign_hedged, slhdsa_verify,
)

comptime TLS13_SIG_RSA_PSS_RSAE_SHA256: Int = 0x0804
comptime TLS13_SIG_ED25519: Int = 0x0807
# Draft TLS schemes (draft-ietf-tls-mldsa-06 and draft-reddy-tls-slhdsa-02).
comptime TLS13_SIG_MLDSA44: Int = 0x0904
comptime TLS13_SIG_MLDSA65: Int = 0x0905
comptime TLS13_SIG_MLDSA87: Int = 0x0906
comptime TLS13_DEFAULT_SIGNATURE_SCHEME = TLS13_SIG_MLDSA65
comptime TLS13_SIG_SLHDSA_SHA2_128S: Int = 0x0911
comptime TLS13_SIG_SLHDSA_SHA2_128F: Int = 0x0912
comptime TLS13_SIG_SLHDSA_SHA2_192S: Int = 0x0913
comptime TLS13_SIG_SLHDSA_SHA2_192F: Int = 0x0914
comptime TLS13_SIG_SLHDSA_SHA2_256S: Int = 0x0915
comptime TLS13_SIG_SLHDSA_SHA2_256F: Int = 0x0916
comptime TLS13_SIG_SLHDSA_SHAKE_128S: Int = 0x0917
comptime TLS13_SIG_SLHDSA_SHAKE_128F: Int = 0x0918
comptime TLS13_SIG_SLHDSA_SHAKE_192S: Int = 0x0919
comptime TLS13_SIG_SLHDSA_SHAKE_192F: Int = 0x091a
comptime TLS13_SIG_SLHDSA_SHAKE_256S: Int = 0x091b
comptime TLS13_SIG_SLHDSA_SHAKE_256F: Int = 0x091c


def _is_mldsa(scheme: Int) -> Bool:
    return scheme >= TLS13_SIG_MLDSA44 and scheme <= TLS13_SIG_MLDSA87


def _is_slhdsa(scheme: Int) -> Bool:
    return scheme >= TLS13_SIG_SLHDSA_SHA2_128S and scheme <= TLS13_SIG_SLHDSA_SHAKE_256F


def _mldsa_params(scheme: Int) raises -> MLDSAParams:
    if scheme == TLS13_SIG_MLDSA44:
        return params44()
    if scheme == TLS13_SIG_MLDSA65:
        return params65()
    if scheme == TLS13_SIG_MLDSA87:
        return params87()
    raise Error("TLS 1.3 unsupported ML-DSA signature scheme")


# TLS lists SHA2 before SHAKE, while the library's parameter IDs start with SHAKE.
comptime _SLH_PARAMS = StaticTuple[SLHDSAParams, 12](
    SLH_DSA_SHA2_128S, SLH_DSA_SHA2_128F, SLH_DSA_SHA2_192S, SLH_DSA_SHA2_192F,
    SLH_DSA_SHA2_256S, SLH_DSA_SHA2_256F, SLH_DSA_SHAKE_128S, SLH_DSA_SHAKE_128F,
    SLH_DSA_SHAKE_192S, SLH_DSA_SHAKE_192F, SLH_DSA_SHAKE_256S, SLH_DSA_SHAKE_256F,
)


def _slhdsa_params(scheme: Int) raises -> SLHDSAParams:
    if not _is_slhdsa(scheme):
        raise Error("TLS 1.3 unsupported SLH-DSA signature scheme")
    return _SLH_PARAMS[scheme - TLS13_SIG_SLHDSA_SHA2_128S]


def tls13_signature_supported(scheme: Int) -> Bool:
    return (scheme == TLS13_SIG_ED25519 or scheme == TLS13_SIG_RSA_PSS_RSAE_SHA256
            or _is_mldsa(scheme) or _is_slhdsa(scheme))


def tls13_signature_size(scheme: Int) raises -> Int:
    if scheme == TLS13_SIG_RSA_PSS_RSAE_SHA256:
        raise Error("TLS 1.3 RSA signature size depends on the modulus")
    if scheme == TLS13_SIG_ED25519:
        return 64
    if _is_mldsa(scheme):
        return signature_size(_mldsa_params(scheme))
    return slhdsa_signature_size(_slhdsa_params(scheme))


def tls13_signature_public_key_size(scheme: Int) raises -> Int:
    if scheme == TLS13_SIG_RSA_PSS_RSAE_SHA256:
        raise Error("TLS 1.3 RSA public keys have variable length")
    if scheme == TLS13_SIG_ED25519:
        return 32
    if _is_mldsa(scheme):
        return public_key_size(_mldsa_params(scheme))
    return slhdsa_public_key_size(_slhdsa_params(scheme))


def tls13_signature_check_private_key(scheme: Int, key: Span[UInt8, ...]) raises:
    """Check key length only. ML-DSA accepts a seed or an encoded private key."""
    if scheme == TLS13_SIG_RSA_PSS_RSAE_SHA256:
        raise Error("TLS 1.3 RSA-PSS is supported for verification only")
    if scheme == TLS13_SIG_ED25519:
        if len(key) == 32:
            return
    elif _is_mldsa(scheme):
        if len(key) == 32 or len(key) == private_key_size(_mldsa_params(scheme)):
            return
    elif _is_slhdsa(scheme):
        if len(key) == slhdsa_private_key_size(_slhdsa_params(scheme)):
            return
    raise Error("TLS 1.3 unsupported signature scheme or invalid private key length")


def tls13_signature_sign(scheme: Int, key: Span[UInt8, ...], signed_input: Span[UInt8, ...]) raises -> List[UInt8]:
    """Sign the full CertificateVerify input. Pure ML-DSA and SLH-DSA use an empty context."""
    tls13_signature_check_private_key(scheme, key)
    if scheme == TLS13_SIG_ED25519:
        var signature = List[UInt8](length=64, fill=0)
        ed25519_sign(key, signed_input, Span[mut=True, UInt8, ...](signature))
        return signature^
    var empty = List[UInt8]()
    if _is_mldsa(scheme):
        var p = _mldsa_params(scheme)
        var priv: MLDSAPrivateKey
        if len(key) == 32:
            priv = mldsa_private_key_from_seed(key, p)
        else:
            priv = mldsa_private_key_from_semiexpanded(key, p)
        return mldsa_sign_hedged(priv, signed_input, Span[UInt8, ...](empty))
    return slhdsa_sign_hedged(key, signed_input, Span[UInt8, ...](empty), _slhdsa_params(scheme))


def tls13_signature_verify(
    scheme: Int, key: Span[UInt8, ...], signed_input: Span[UInt8, ...], signature: Span[UInt8, ...]
) raises -> Bool:
    if not tls13_signature_supported(scheme):
        return False
    if scheme == TLS13_SIG_RSA_PSS_RSAE_SHA256:
        try:
            var rsa = _rsa_public_key(key)
            return len(signature) == rsa.nb and rsa.pss_verify(signed_input, signature, SHA256, SHA256, 32)
        except:
            return False
    if len(key) != tls13_signature_public_key_size(scheme) or len(signature) != tls13_signature_size(scheme):
        return False
    if scheme == TLS13_SIG_ED25519:
        return ed25519_verify(key, signed_input, signature)
    var empty = List[UInt8]()
    if _is_mldsa(scheme):
        var pub = new_public_key(key, _mldsa_params(scheme))
        return mldsa_verify(pub, signed_input, signature, Span[UInt8, ...](empty))
    return slhdsa_verify(key, signed_input, signature, Span[UInt8, ...](empty), _slhdsa_params(scheme))


def tls13_certificate_verify_input_sha256(
    transcript_hash: Span[UInt8, ...], server: Bool
) raises -> List[UInt8]:
    if len(transcript_hash) != 32:
        raise Error("TLS 1.3 SHA-256 transcript hash must be exactly 32 bytes")
    var role_context = "TLS 1.3, server CertificateVerify" if server else "TLS 1.3, client CertificateVerify"
    var context = role_context.as_bytes()
    var result = List[UInt8](capacity=64 + len(context) + 1 + 32)
    for _ in range(64):
        result.append(0x20)
    for i in range(len(context)):
        result.append(context[i])
    result.append(0)
    for i in range(32):
        result.append(transcript_hash[i])
    return result^


comptime TLS13_MAX_CERTIFICATE_BYTES: Int = 61440
# Reserve four bytes each for the handshake header and the context/list prefix.
comptime _MAX_CERT_LIST: Int = TLS13_MAX_HANDSHAKE_BODY - 8
comptime _FINISHED_LEN: Int = 32


def _u16(msg: Span[UInt8, ...], i: Int) -> Int:
    return (Int(msg[i]) << 8) | Int(msg[i + 1])


def _u24(msg: Span[UInt8, ...], i: Int) -> Int:
    return (Int(msg[i]) << 16) | (Int(msg[i + 1]) << 8) | Int(msg[i + 2])


def _put_u16(mut msg: List[UInt8], pos: Int, n: Int):
    msg[pos] = UInt8(n >> 8)
    msg[pos + 1] = UInt8(n & 255)


def _put_u24(mut msg: List[UInt8], pos: Int, n: Int):
    msg[pos] = UInt8(n >> 16)
    msg[pos + 1] = UInt8((n >> 8) & 255)
    msg[pos + 2] = UInt8(n & 255)


def _header(kind: UInt8, length: Int) -> List[UInt8]:
    # All encoders below initialize the entire body before returning.
    var msg = List[UInt8](unsafe_uninit_length=4 + length)
    msg[0] = kind
    _put_u24(msg, 1, length)
    return msg^


def _check_header(msg: Span[UInt8, ...], kind: UInt8) raises:
    if len(msg) < 4 or msg[0] != kind:
        raise Error("TLS 1.3 invalid authentication handshake header")
    if _u24(msg, 1) != len(msg) - 4:
        raise Error("TLS 1.3 invalid authentication handshake length")


def _equal_public(a: Span[UInt8, ...], b: Span[UInt8, ...]) -> Bool:
    if len(a) != len(b):
        return False
    var ap = a.unsafe_ptr()
    var bp = b.unsafe_ptr()
    var i = 0
    while i + 8 <= len(a):
        var left = ap.unsafe_offset(i).unsafe_bitcast[UInt64]().unsafe_load[alignment=1]()
        var right = bp.unsafe_offset(i).unsafe_bitcast[UInt64]().unsafe_load[alignment=1]()
        if left != right:
            return False
        i += 8
    while i < len(a):
        if a[i] != b[i]:
            return False
        i += 1
    return True


def tls13_encode_encrypted_extensions() -> List[UInt8]:
    var msg = _header(8, 2)
    _put_u16(msg, 4, 0)
    return msg^


def tls13_check_encrypted_extensions(msg: Span[UInt8, ...], allow_sni: Bool = False) raises:
    """Allow an empty SNI acknowledgment only when the client offered SNI."""
    _check_header(msg, 8)
    if len(msg) < 6 or _u16(msg, 4) != len(msg) - 6:
        raise Error("TLS 1.3 invalid EncryptedExtensions length")
    if len(msg) == 6:
        return
    if allow_sni and len(msg) == 10 and _u16(msg, 6) == 0 and _u16(msg, 8) == 0:
        return
    raise Error("TLS 1.3 unsupported EncryptedExtensions")


def tls13_encode_certificate(cert: Span[UInt8, ...]) raises -> List[UInt8]:
    if len(cert) == 0 or len(cert) > TLS13_MAX_CERTIFICATE_BYTES:
        raise Error("TLS 1.3 invalid leaf certificate length")
    var msg = _header(11, len(cert) + 9)
    msg[4] = 0  # server certificate_request_context
    _put_u24(msg, 5, len(cert) + 5)
    _put_u24(msg, 8, len(cert))
    _put_bytes(msg, 11, cert)
    _put_u16(msg, 11 + len(cert), 0)
    return msg^


def _certificate_chain(msg: Span[UInt8, ...]) raises -> List[List[UInt8]]:
    _check_header(msg, 11)
    if len(msg) < 8 or msg[4] != 0:
        raise Error("TLS 1.3 invalid server certificate request context")
    var list_len = _u24(msg, 5)
    if list_len == 0 or list_len > _MAX_CERT_LIST or list_len != len(msg) - 8:
        raise Error("TLS 1.3 invalid certificate list length")
    var chain = List[List[UInt8]]()
    var pos = 8
    while pos < len(msg):
        if len(msg) - pos < 5:
            raise Error("TLS 1.3 truncated certificate entry")
        var cert_len = _u24(msg, pos)
        if cert_len == 0 or cert_len > TLS13_MAX_CERTIFICATE_BYTES or cert_len > len(msg) - pos - 5:
            raise Error("TLS 1.3 invalid certificate entry length")
        chain.append(_copy_bytes(msg[pos + 3:pos + 3 + cert_len]))
        pos += 3 + cert_len
        if _u16(msg, pos) != 0:
            raise Error("TLS 1.3 unsupported certificate entry extensions")
        pos += 2
    return chain^


def tls13_check_certificate(msg: Span[UInt8, ...], pinned_cert: Span[UInt8, ...]) raises:
    """Require an exact match with the trusted leaf."""
    if len(pinned_cert) == 0 or len(pinned_cert) > TLS13_MAX_CERTIFICATE_BYTES:
        raise Error("TLS 1.3 invalid pinned certificate length")
    var chain = _certificate_chain(msg)
    if not _equal_public(chain[0], pinned_cert):
        raise Error("TLS 1.3 leaf certificate pin mismatch")


def _valid_signature_length(scheme: Int, size: Int) raises -> Bool:
    if scheme == TLS13_SIG_RSA_PSS_RSAE_SHA256:
        return 256 <= size and size <= 512
    return size == tls13_signature_size(scheme)


def tls13_encode_certificate_verify(signature: Span[UInt8, ...], scheme: Int = TLS13_DEFAULT_SIGNATURE_SCHEME) raises -> List[UInt8]:
    var size = len(signature)
    if not _valid_signature_length(scheme, size):
        raise Error("TLS 1.3 invalid CertificateVerify signature length")
    var msg = _header(15, 4 + size)
    _put_u16(msg, 4, scheme)
    _put_u16(msg, 6, size)
    _put_bytes(msg, 8, signature)
    return msg^


def tls13_parse_certificate_verify(msg: Span[UInt8, ...], scheme: Int = TLS13_DEFAULT_SIGNATURE_SCHEME) raises -> List[UInt8]:
    _check_header(msg, 15)
    var size = len(msg) - 8
    if not _valid_signature_length(scheme, size) or _u16(msg, 4) != scheme or _u16(msg, 6) != size:
        raise Error("TLS 1.3 invalid CertificateVerify")
    return _copy_bytes(msg[8:])


def tls13_encode_finished(verify_data: Span[UInt8, ...]) raises -> List[UInt8]:
    if len(verify_data) != _FINISHED_LEN:
        raise Error("TLS 1.3 SHA-256 Finished must be exactly 32 bytes")
    var msg = _header(20, _FINISHED_LEN)
    _put_bytes(msg, 4, verify_data)
    return msg^


def tls13_parse_finished(msg: Span[UInt8, ...]) raises -> List[UInt8]:
    _check_header(msg, 20)
    if len(msg) != 4 + _FINISHED_LEN:
        raise Error("TLS 1.3 invalid SHA-256 Finished length")
    return _copy_bytes(msg[4:])
