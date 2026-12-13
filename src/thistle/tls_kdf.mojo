"""TLS 1.2 PRF, HKDF and the TLS 1.3 non-PSK SHA-256 key schedule."""

from std.collections import List
from std.memory import Pointer
from std.utils import StaticTuple

from .pbkdf2 import (
    HMACSHA256State, HMACSHA384State, hmac_sha256, _store_state32_be, _store_state64_be,
)
from .sha2 import (
    SHA256Context, SHA512Context,
    sha256_update, sha256_final_to_buffer, sha256_transform_blocks,
    sha512_update, sha512_final_to_buffer, sha512_transform_blocks,
)
from .utils import StackBuffer, ct_barrier_u64, volatile_wipe, zero_list_u8


@always_inline
def _spans_overlap(a: Span[UInt8, ...], b: Span[UInt8, ...]) -> Bool:
    if len(a) == 0 or len(b) == 0:
        return False
    var a_start = Int(a.unsafe_ptr())
    var b_start = Int(b.unsafe_ptr())
    return a_start < b_start + len(b) and b_start < a_start + len(a)


comptime _SHA256_LEN = 32
comptime _SHA256_BLOCK = 64
comptime _SHA384_LEN = 48
comptime _SHA384_BLOCK = 128
comptime _HKDF_SHA256_MAX = 255 * _SHA256_LEN
comptime _TLS13_LABEL_PREFIX_LEN = 6
comptime _TLS13_HKDF_LABEL_MAX = 514
comptime _TLS13_LABEL_PREFIX = StaticTuple[UInt8, 6](0x74, 0x6C, 0x73, 0x31, 0x33, 0x20)


@always_inline
def _hmac_sha256_outer(
    ref hmac: HMACSHA256State,
    mut inner_hash: SHA256Context,
    output: Pointer[mut=True, UInt8, _, address_space=_],
):
    var block = StackBuffer[UInt8, _SHA256_BLOCK](fill=0)
    sha256_final_to_buffer(inner_hash, block.ptr())
    block[32] = 0x80
    block[62] = 0x03
    var outer = hmac.outer_state
    sha256_transform_blocks(outer, block.ptr(), 1)
    _store_state32_be(output, outer)
    volatile_wipe(block.ptr(), _SHA256_BLOCK)


@always_inline
def _hmac_sha256_parts(
    ref hmac: HMACSHA256State, first: Span[UInt8, ...], second: Span[UInt8, ...],
    output: Pointer[mut=True, UInt8, _, address_space=_],
):
    var inner_hash = SHA256Context(hmac.inner_state)
    inner_hash.count = UInt64(_SHA256_BLOCK * 8)
    sha256_update(inner_hash, first)
    sha256_update(inner_hash, second)
    _hmac_sha256_outer(hmac, inner_hash, output)


@always_inline
def _hmac_sha256_parts(
    ref hmac: HMACSHA256State, first: Span[UInt8, ...], second: Span[UInt8, ...],
    third: Span[UInt8, ...],
    output: Pointer[mut=True, UInt8, _, address_space=_],
):
    var inner_hash = SHA256Context(hmac.inner_state)
    inner_hash.count = UInt64(_SHA256_BLOCK * 8)
    sha256_update(inner_hash, first)
    sha256_update(inner_hash, second)
    sha256_update(inner_hash, third)
    _hmac_sha256_outer(hmac, inner_hash, output)


@always_inline
def _hmac_sha384_outer(
    ref hmac: HMACSHA384State,
    mut inner_hash: SHA512Context,
    output: Pointer[mut=True, UInt8, _, address_space=_],
):
    var block = StackBuffer[UInt8, _SHA384_BLOCK](fill=0)
    sha512_final_to_buffer(inner_hash, block.ptr())
    for i in range(48, 64):
        block[i] = 0
    block[48] = 0x80
    block[126] = 0x05
    block[127] = 0x80
    var outer = hmac.outer_state
    sha512_transform_blocks(outer, block.ptr(), 1)
    _store_state64_be(block.ptr(), outer)
    for i in range(_SHA384_LEN):
        output.unsafe_store(i, block[i])
    volatile_wipe(block.ptr(), _SHA384_BLOCK)


@always_inline
def _hmac_sha384_parts(
    ref hmac: HMACSHA384State, first: Span[UInt8, ...], second: Span[UInt8, ...],
    output: Pointer[mut=True, UInt8, _, address_space=_],
):
    var inner_hash = SHA512Context(hmac.inner_state)
    inner_hash.count_low = UInt64(_SHA384_BLOCK * 8)
    sha512_update(inner_hash, first)
    sha512_update(inner_hash, second)
    _hmac_sha384_outer(hmac, inner_hash, output)


@always_inline
def _hmac_sha384_parts(
    ref hmac: HMACSHA384State, first: Span[UInt8, ...], second: Span[UInt8, ...],
    third: Span[UInt8, ...],
    output: Pointer[mut=True, UInt8, _, address_space=_],
):
    var inner_hash = SHA512Context(hmac.inner_state)
    inner_hash.count_low = UInt64(_SHA384_BLOCK * 8)
    sha512_update(inner_hash, first)
    sha512_update(inner_hash, second)
    sha512_update(inner_hash, third)
    _hmac_sha384_outer(hmac, inner_hash, output)


@always_inline
def _hkdf_extract_sha256(
    salt: Span[UInt8, ...], ikm: Span[UInt8, ...], output: Pointer[mut=True, UInt8, _, address_space=_]
):
    var hmac = HMACSHA256State(salt)
    hmac.hmac_into(ikm, output)


def hkdf_extract_sha256_into(
    salt: Span[UInt8, ...], ikm: Span[UInt8, ...], output: Span[mut=True, UInt8, ...]
) raises:
    """Write the 32-byte HKDF-Extract/SHA-256 PRK (RFC 5869, sec. 2.2)."""
    if len(output) < _SHA256_LEN:
        raise Error("HKDF-SHA256 extract output needs at least 32 bytes")
    _hkdf_extract_sha256(salt, ikm, output.unsafe_ptr())


def hkdf_extract_sha256(
    salt: Span[UInt8, ...], ikm: Span[UInt8, ...]
) -> List[UInt8]:
    """HKDF-Extract with SHA-256 (RFC 5869, sec. 2.2)."""
    var prk = List[UInt8](unsafe_uninit_length=_SHA256_LEN)
    _hkdf_extract_sha256(salt, ikm, prk.unsafe_ptr())
    return prk^


def hkdf_expand_sha256_into(
    prk: Span[UInt8, ...], info: Span[UInt8, ...], output: Span[mut=True, UInt8, ...]
) raises:
    """Write HKDF-Expand/SHA-256 output; output must not alias prk/info (RFC 5869, sec. 2.3)."""
    if len(prk) < _SHA256_LEN:
        raise Error("HKDF-SHA256 PRK must be at least 32 bytes")
    var length = len(output)
    if length > _HKDF_SHA256_MAX:
        raise Error("HKDF-SHA256 output length must not exceed 8160 bytes")
    if length == 0:
        return
    if _spans_overlap(output, info):
        raise Error("HKDF-SHA256 output must not alias info")

    var hmac = HMACSHA256State(prk)
    # Write a full block directly. Shorter outputs need a scratch buffer.
    if length == _SHA256_LEN:
        var counter = StackBuffer[UInt8, 1](fill=1)
        _hmac_sha256_parts(hmac, info, counter.as_span(), output.unsafe_ptr())
        return
    var previous = StackBuffer[UInt8, _SHA256_LEN](fill=0)
    var block = StackBuffer[UInt8, _SHA256_LEN](fill=0)
    var counter = StackBuffer[UInt8, 1](fill=0)
    var block_count = (length + _SHA256_LEN - 1) // _SHA256_LEN
    var written = 0

    for block_index in range(1, block_count + 1):
        counter[0] = UInt8(block_index)
        if block_index == 1:
            _hmac_sha256_parts(
                hmac,
                info,
                Span[UInt8, ...](unsafe_ptr=counter.ptr(), length=1),
                block.ptr(),
            )
        else:
            _hmac_sha256_parts(
                hmac,
                Span[UInt8, ...](unsafe_ptr=previous.ptr(), length=_SHA256_LEN),
                info,
                Span[UInt8, ...](unsafe_ptr=counter.ptr(), length=1),
                block.ptr(),
            )

        var take = min(_SHA256_LEN, length - written)
        for i in range(take):
            output[written + i] = block[i]
        written += take
        if block_index < block_count:
            for i in range(_SHA256_LEN):
                previous[i] = block[i]

    volatile_wipe(previous.ptr(), _SHA256_LEN)
    volatile_wipe(block.ptr(), _SHA256_LEN)
    volatile_wipe(counter.ptr(), 1)


def hkdf_expand_sha256(
    prk: Span[UInt8, ...], info: Span[UInt8, ...], length: Int
) raises -> List[UInt8]:
    """HKDF-Expand with SHA-256 (RFC 5869, sec. 2.3)."""
    if length < 0 or length > _HKDF_SHA256_MAX:
        raise Error("HKDF-SHA256 output length must be between 0 and 8160 bytes")
    var output = List[UInt8](unsafe_uninit_length=length)
    hkdf_expand_sha256_into(
        prk, info, Span[mut=True, UInt8, ...](output)
    )
    return output^


def tls12_prf_sha256_into(
    secret: Span[UInt8, ...], label: Span[UInt8, ...], seed: Span[UInt8, ...],
    output: Span[mut=True, UInt8, ...]
) raises:
    """Write TLS 1.2 P_SHA256; output must not alias the inputs (RFC 5246, sec. 5)."""
    var length = len(output)
    if length == 0:
        return
    if _spans_overlap(output, label) or _spans_overlap(output, seed):
        raise Error("TLS 1.2 PRF output must not alias label or seed")

    var hmac = HMACSHA256State(secret)
    var chain = StackBuffer[UInt8, _SHA256_LEN](fill=0)
    var next_chain = StackBuffer[UInt8, _SHA256_LEN](fill=0)
    var prf_block = StackBuffer[UInt8, _SHA256_LEN](fill=0)

    _hmac_sha256_parts(hmac, label, seed, chain.ptr())

    var output_offset = 0
    while output_offset < length:
        _hmac_sha256_parts(
            hmac,
            Span[UInt8, ...](unsafe_ptr=chain.ptr(), length=_SHA256_LEN),
            label,
            seed,
            prf_block.ptr(),
        )
        var copy_len = min(_SHA256_LEN, length - output_offset)
        for i in range(copy_len):
            output[output_offset + i] = prf_block[i]
        output_offset += copy_len
        if output_offset < length:
            hmac.hmac_into(
                Span[UInt8, ...](unsafe_ptr=chain.ptr(), length=_SHA256_LEN),
                next_chain.ptr(),
            )
            for i in range(_SHA256_LEN):
                chain[i] = next_chain[i]

    volatile_wipe(chain.ptr(), _SHA256_LEN)
    volatile_wipe(next_chain.ptr(), _SHA256_LEN)
    volatile_wipe(prf_block.ptr(), _SHA256_LEN)


def tls12_prf_sha256(
    secret: Span[UInt8, ...], label: Span[UInt8, ...], seed: Span[UInt8, ...], length: Int
) raises -> List[UInt8]:
    """Return the TLS 1.2 PRF using P_SHA256 (RFC 5246, sec. 5)."""
    if length < 0:
        raise Error("TLS 1.2 PRF output length must be non-negative")
    var output = List[UInt8](unsafe_uninit_length=length)
    tls12_prf_sha256_into(
        secret, label, seed, Span[mut=True, UInt8, ...](output)
    )
    return output^


def tls12_prf_sha384_into(
    secret: Span[UInt8, ...], label: Span[UInt8, ...], seed: Span[UInt8, ...],
    output: Span[mut=True, UInt8, ...]
) raises:
    """Write TLS 1.2 P_SHA384; output must not alias the inputs (RFC 5246, sec. 5)."""
    var length = len(output)
    if length == 0:
        return
    if _spans_overlap(output, label) or _spans_overlap(output, seed):
        raise Error("TLS 1.2 PRF output must not alias label or seed")

    var hmac = HMACSHA384State(secret)
    var chain = StackBuffer[UInt8, _SHA384_LEN](fill=0)
    var next_chain = StackBuffer[UInt8, _SHA384_LEN](fill=0)
    var prf_block = StackBuffer[UInt8, _SHA384_LEN](fill=0)

    _hmac_sha384_parts(hmac, label, seed, chain.ptr())

    var output_offset = 0
    while output_offset < length:
        _hmac_sha384_parts(
            hmac,
            Span[UInt8, ...](unsafe_ptr=chain.ptr(), length=_SHA384_LEN),
            label,
            seed,
            prf_block.ptr(),
        )
        var copy_len = min(_SHA384_LEN, length - output_offset)
        for i in range(copy_len):
            output[output_offset + i] = prf_block[i]
        output_offset += copy_len
        if output_offset < length:
            hmac.hmac_into(
                Span[UInt8, ...](unsafe_ptr=chain.ptr(), length=_SHA384_LEN),
                next_chain.ptr(),
            )
            for i in range(_SHA384_LEN):
                chain[i] = next_chain[i]

    volatile_wipe(chain.ptr(), _SHA384_LEN)
    volatile_wipe(next_chain.ptr(), _SHA384_LEN)
    volatile_wipe(prf_block.ptr(), _SHA384_LEN)


def tls12_prf_sha384(
    secret: Span[UInt8, ...], label: Span[UInt8, ...], seed: Span[UInt8, ...], length: Int
) raises -> List[UInt8]:
    """Return the TLS 1.2 PRF using P_SHA384 (RFC 5246, sec. 5)."""
    if length < 0:
        raise Error("TLS 1.2 PRF output length must be non-negative")
    var output = List[UInt8](unsafe_uninit_length=length)
    tls12_prf_sha384_into(
        secret, label, seed, Span[mut=True, UInt8, ...](output)
    )
    return output^


def _tls13_expand_label_into[capacity: Int](
    secret: Span[UInt8, ...], label: Span[UInt8, ...], context: Span[UInt8, ...],
    output: Span[mut=True, UInt8, ...]
) raises:
    var length = len(output)
    var info = StackBuffer[UInt8, capacity]()
    info.push_unchecked(UInt8((length >> 8) & 0xFF))
    info.push_unchecked(UInt8(length & 0xFF))
    info.push_unchecked(UInt8(_TLS13_LABEL_PREFIX_LEN + len(label)))
    comptime for i in range(_TLS13_LABEL_PREFIX_LEN):
        info.push_unchecked(_TLS13_LABEL_PREFIX[i])
    for i in range(len(label)):
        info.push_unchecked(label[i])
    info.push_unchecked(UInt8(len(context)))
    for i in range(len(context)):
        info.push_unchecked(context[i])
    try:
        hkdf_expand_sha256_into(secret, info.as_span(), output)
    finally:
        volatile_wipe(info.ptr(), capacity)


def tls13_hkdf_expand_label_sha256_into(
    secret: Span[UInt8, ...], label: Span[UInt8, ...], context: Span[UInt8, ...],
    output: Span[mut=True, UInt8, ...]
) raises:
    """Write TLS 1.3 HKDF-Expand-Label/SHA-256 output (RFC 9846, sec. 7.1)."""
    var length = len(output)
    if length > 0xFFFF or length > _HKDF_SHA256_MAX:
        raise Error("TLS 1.3 HKDF output length is out of range")
    if len(label) < 1 or len(label) > 249:
        raise Error("TLS 1.3 label must be between 1 and 249 bytes")
    if len(context) > 255:
        raise Error("TLS 1.3 HKDF context must not exceed 255 bytes")

    # The ten-byte label header leaves 54 bytes for the label and context.
    if len(label) + len(context) <= 54:
        _tls13_expand_label_into[64](secret, label, context, output)
    else:
        _tls13_expand_label_into[_TLS13_HKDF_LABEL_MAX](secret, label, context, output)


def tls13_hkdf_expand_label_sha256(
    secret: Span[UInt8, ...], label: Span[UInt8, ...], context: Span[UInt8, ...], length: Int
) raises -> List[UInt8]:
    """TLS 1.3 HKDF-Expand-Label with SHA-256 (RFC 9846, sec. 7.1)."""
    if length < 0 or length > 0xFFFF or length > _HKDF_SHA256_MAX:
        raise Error("TLS 1.3 HKDF output length is out of range")
    var result = List[UInt8](unsafe_uninit_length=length)
    tls13_hkdf_expand_label_sha256_into(
        secret, label, context, Span[mut=True, UInt8, ...](result)
    )
    return result^


def tls13_derive_secret_sha256_into(
    secret: Span[UInt8, ...], label: Span[UInt8, ...], transcript_hash: Span[UInt8, ...],
    output: Span[mut=True, UInt8, ...]
) raises:
    """Write TLS 1.3 Derive-Secret/SHA-256 (RFC 9846, sec. 7.1)."""
    if len(transcript_hash) != _SHA256_LEN:
        raise Error("TLS 1.3 SHA-256 transcript hash must be exactly 32 bytes")
    if len(output) != _SHA256_LEN:
        raise Error("TLS 1.3 SHA-256 derived secret output must be exactly 32 bytes")
    tls13_hkdf_expand_label_sha256_into(
        secret, label, transcript_hash, output
    )


def tls13_derive_secret_sha256(
    secret: Span[UInt8, ...], label: Span[UInt8, ...], transcript_hash: Span[UInt8, ...]
) raises -> List[UInt8]:
    """TLS 1.3 Derive-Secret for SHA-256 cipher suites (RFC 9846, sec. 7.1)."""
    if len(transcript_hash) != _SHA256_LEN:
        raise Error("TLS 1.3 SHA-256 transcript hash must be exactly 32 bytes")
    var output = List[UInt8](unsafe_uninit_length=_SHA256_LEN)
    tls13_derive_secret_sha256_into(secret, label, transcript_hash, Span[mut=True, UInt8, ...](output))
    return output^


comptime _EMPTY_HASH = StaticTuple[UInt8, 32](
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14,
    0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
    0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
    0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
)
# The derived salt is fixed only for the non-PSK SHA-256 schedule.
comptime _NO_PSK_DERIVED = StaticTuple[UInt8, 32](
    0x6f, 0x26, 0x15, 0xa1, 0x08, 0xc7, 0x02, 0xc5,
    0x67, 0x8f, 0x54, 0xfc, 0x9d, 0xba, 0xb6, 0x97,
    0x16, 0xc0, 0x76, 0x18, 0x9c, 0x48, 0x25, 0x0c,
    0xeb, 0xea, 0xc3, 0x57, 0x6c, 0x36, 0x11, 0xba,
)


def _require_secret(secret: Span[UInt8, ...]) raises:
    if len(secret) != 32:
        raise Error("TLS 1.3 SHA-256 secret must be exactly 32 bytes")


def _derive(secret: Span[UInt8, ...], label: String,
            transcript_hash: Span[UInt8, ...]) raises -> List[UInt8]:
    _require_secret(secret)
    return tls13_derive_secret_sha256(secret, label.as_bytes(), transcript_hash)


def _expand(secret: Span[UInt8, ...], label: String, length: Int) raises -> List[UInt8]:
    _require_secret(secret)
    var label_bytes = label.as_bytes()
    return tls13_hkdf_expand_label_sha256(
        secret, label_bytes, label_bytes[:0], length
    )


def tls13_handshake_secret_sha256(shared_secret: Span[UInt8, ...]) raises -> List[UInt8]:
    """Use a validated shared secret from a non-PSK handshake."""
    if len(shared_secret) == 0:
        raise Error("TLS 1.3 shared secret cannot be empty")
    var salt = StackBuffer[UInt8, 32]()
    comptime for i in range(32):
        salt.push_unchecked(_NO_PSK_DERIVED[i])
    return hkdf_extract_sha256(salt.as_span(), shared_secret)


def tls13_handshake_traffic_secret_sha256(
    handshake_secret: Span[UInt8, ...], transcript_hash: Span[UInt8, ...], server: Bool
) raises -> List[UInt8]:
    """Hash the transcript through ServerHello."""
    return _derive(handshake_secret, "s hs traffic" if server else "c hs traffic", transcript_hash)


def tls13_master_secret_sha256(handshake_secret: Span[UInt8, ...]) raises -> List[UInt8]:
    var zeros = StackBuffer[UInt8, 32](fill=0)
    var empty_hash = StackBuffer[UInt8, 32]()
    comptime for i in range(32):
        empty_hash.push_unchecked(_EMPTY_HASH[i])
    var salt = _derive(handshake_secret, "derived", empty_hash.as_span())
    try:
        return hkdf_extract_sha256(Span[UInt8, ...](salt), zeros.as_span())
    finally:
        zero_list_u8(salt)


def tls13_application_traffic_secret_sha256(
    master_secret: Span[UInt8, ...], transcript_hash: Span[UInt8, ...], server: Bool
) raises -> List[UInt8]:
    """Hash the transcript through server Finished."""
    return _derive(master_secret, "s ap traffic" if server else "c ap traffic", transcript_hash)


def tls13_traffic_key_sha256(traffic_secret: Span[UInt8, ...], key_length: Int) raises -> List[UInt8]:
    if key_length != 16 and key_length != 32:
        raise Error("TLS 1.3 traffic key length must be 16 or 32 bytes")
    return _expand(traffic_secret, "key", key_length)


def tls13_traffic_iv_sha256(traffic_secret: Span[UInt8, ...]) raises -> List[UInt8]:
    """XOR the sequence number into this IV for each record."""
    return _expand(traffic_secret, "iv", 12)


def tls13_next_traffic_secret_sha256(traffic_secret: Span[UInt8, ...]) raises -> List[UInt8]:
    return _expand(traffic_secret, "traffic upd", 32)


def tls13_finished_sha256(
    handshake_traffic_secret: Span[UInt8, ...], transcript_hash: Span[UInt8, ...]
) raises -> List[UInt8]:
    """Compute Finished.verify_data over the transcript before this Finished."""
    if len(transcript_hash) != 32:
        raise Error("TLS 1.3 SHA-256 transcript hash must be exactly 32 bytes")
    var finished_key = _expand(handshake_traffic_secret, "finished", 32)
    try:
        return hmac_sha256(Span[UInt8, ...](finished_key), transcript_hash)
    finally:
        zero_list_u8(finished_key)


def tls13_verify_finished_sha256(
    handshake_traffic_secret: Span[UInt8, ...], transcript_hash: Span[UInt8, ...],
    verify_data: Span[UInt8, ...]
) raises -> Bool:
    """Verify Finished without a data-dependent early exit."""
    if len(verify_data) != 32:
        return False
    var expected = tls13_finished_sha256(handshake_traffic_secret, transcript_hash)
    var diff = UInt64(0)
    for i in range(32):
        diff |= UInt64(expected[i] ^ verify_data[i])
    zero_list_u8(expected)
    return ct_barrier_u64(diff) == 0
