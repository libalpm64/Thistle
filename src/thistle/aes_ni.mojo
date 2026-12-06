"""Hardware AES (FIPS 197) and AES-GCM (NIST SP 800-38D) with reusable key schedules."""

from std.collections import List, Array
from std.bit import byte_swap
from std.sys import llvm_intrinsic, CompilationTarget
from std.memory import bitcast, unsafe_memset_zero, unsafe_memcpy, Pointer
from std.os import abort
from std.utils import StaticTuple
from .aes import (
    cpu_aes_encrypt, cpu_aes_ct_encrypt, cpu_aes_ct_encrypt16, cpu_aes_ct_skey, expand_key_128_into, expand_key_192_into, expand_key_256_into,
    _validate_aes_rounds,
    _validate_aes_block_count
)
from .utils import StackBuffer, load_64be, store_64be, volatile_wipe, ct_equal_16

comptime SIMD16 = SIMD[DType.uint8, 16]
comptime SIMD128 = SIMD[DType.uint64, 2]


@always_inline
def has_arm_crypto() -> Bool:
    return (
        CompilationTarget.has_neon() and not CompilationTarget.is_x86() and (
        CompilationTarget._has_feature["crypto"]() or CompilationTarget._has_feature["aes"]())
    )


@always_inline
def has_x86_aes_ni() -> Bool:
    return (
        CompilationTarget.is_x86() and CompilationTarget._has_feature["sse"]() and CompilationTarget._has_feature["aes"]()
    )


@always_inline
def _aese(lhs: SIMD16, rhs: SIMD16) -> SIMD16:
    comptime if has_arm_crypto():
        return llvm_intrinsic["llvm.aarch64.crypto.aese", SIMD16, has_side_effect=False](
            lhs, rhs
        )
    else:
        return SIMD16(0)


@always_inline
def _aesmc(state: SIMD16) -> SIMD16:
    comptime if has_arm_crypto():
        return llvm_intrinsic["llvm.aarch64.crypto.aesmc", SIMD16, has_side_effect=False](
            state
        )
    else:
        return SIMD16(0)


@always_inline
def _mm_aesenc_si128(lhs: SIMD128, rhs: SIMD128) -> SIMD128:
    comptime if has_x86_aes_ni():
        return llvm_intrinsic["llvm.x86.aesni.aesenc", SIMD128, has_side_effect=False](
            lhs, rhs
        )
    else:
        return SIMD128(0)


@always_inline
def _mm_aesenclast_si128(lhs: SIMD128, rhs: SIMD128) -> SIMD128:
    comptime if has_x86_aes_ni():
        return llvm_intrinsic["llvm.x86.aesni.aesenclast", SIMD128, has_side_effect=False](
            lhs, rhs
        )
    else:
        return SIMD128(0)


@always_inline
def _mm_loadu_si128(ptr: Pointer[mut=_, UInt8, _, address_space=_]) -> SIMD128:
    return ptr.unsafe_bitcast[UInt64]().unsafe_load[width=2, alignment=1]()


@always_inline
def _mm_storeu_si128(ptr: Pointer[mut=True, UInt8, _, address_space=_], data: SIMD128) -> None:
    var bytes: SIMD[DType.uint8, 16] = bitcast[DType.uint8, 16](data)
    ptr.unsafe_store[width=16, alignment=1](0, bytes)


@always_inline
def _write_gcm_counter(
    counter_ptr: Pointer[mut=True, UInt8, _, address_space=_],
    j0_ptr: Pointer[mut=_, UInt8, _, address_space=_],
    block_index: Int
) -> None:
    """Write J0 with its low 32 bits incremented by block_index + 1 for GCM (NIST SP 800-38D,
    secs. 6.2 and 7.1).
    """
    if block_index < 0:
        abort("GCM counter block_index cannot be negative")
    var block_u64 = UInt64(block_index)
    if block_u64 > 0xFFFFFFFD:
        abort("GCM counter block_index exceeds 2^32-2 limit")
    for j in range(12):
        counter_ptr.unsafe_store(j, j0_ptr.unsafe_load(j))

    var base = (
        (UInt32(j0_ptr.unsafe_load(12)) << 24) | (UInt32(j0_ptr.unsafe_load(13)) << 16)
        | (UInt32(j0_ptr.unsafe_load(14)) << 8) | UInt32(j0_ptr.unsafe_load(15))
    )
    var ctr = base + UInt32(1) + UInt32(block_u64)
    counter_ptr.unsafe_store(12, UInt8((ctr >> 24) & 0xFF))
    counter_ptr.unsafe_store(13, UInt8((ctr >> 16) & 0xFF))
    counter_ptr.unsafe_store(14, UInt8((ctr >> 8) & 0xFF))
    counter_ptr.unsafe_store(15, UInt8(ctr & 0xFF))


@always_inline
def _load_round_key(idx: Int, round_keys: Pointer[mut=_, UInt32, _, address_space=_]) -> SIMD128:
    var raw = (
        round_keys.unsafe_offset(idx * 4).unsafe_bitcast[UInt8]().unsafe_load[
            width=16, alignment=1
        ]()
    )
    var bytes = raw.shuffle[
        3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12
    ]()
    return bitcast[DType.uint64, 2](bytes)


def x86_aes_encrypt_128(
    pt: Pointer[mut=True, UInt8, _, address_space=_],
    round_keys: Pointer[mut=_, UInt32, _, address_space=_]
) -> None:
    """Encrypt one AES-128 block in place using AES-NI (FIPS 197, sec. 5.1)."""
    var state = _mm_loadu_si128(pt)
    x86_aes_encrypt_128_direct(state, round_keys)
    _mm_storeu_si128(pt, state)


def x86_aes_encrypt_192(
    pt: Pointer[mut=True, UInt8, _, address_space=_],
    round_keys: Pointer[mut=_, UInt32, _, address_space=_]
) -> None:
    """Encrypt one AES-192 block in place using AES-NI (FIPS 197, sec. 5.1)."""
    var state = _mm_loadu_si128(pt)
    x86_aes_encrypt_192_direct(state, round_keys)
    _mm_storeu_si128(pt, state)


def x86_aes_encrypt_256(
    pt: Pointer[mut=True, UInt8, _, address_space=_],
    round_keys: Pointer[mut=_, UInt32, _, address_space=_]
) -> None:
    """Encrypt one AES-256 block in place using AES-NI (FIPS 197, sec. 5.1)."""
    var state = _mm_loadu_si128(pt)
    x86_aes_encrypt_256_direct(state, round_keys)
    _mm_storeu_si128(pt, state)


@always_inline
def x86_aes_encrypt_128_direct(
    mut state: SIMD128,
    round_keys: Pointer[mut=_, UInt32, _, address_space=_]
) -> None:
    """Encrypt an AES-128 state held in a vector register."""
    var keys = StaticTuple[SIMD128, 11]()
    comptime for i in range(11):
        keys[i] = _load_round_key(i, round_keys)

    state = state ^ keys[0]
    comptime for i in range(1, 10):
        state = _mm_aesenc_si128(state, keys[i])
    state = _mm_aesenclast_si128(state, keys[10])


@always_inline
def x86_aes_encrypt_192_direct(
    mut state: SIMD128,
    round_keys: Pointer[mut=_, UInt32, _, address_space=_]
) -> None:
    """Encrypt an AES-192 state held in a vector register."""
    var keys = StaticTuple[SIMD128, 13]()
    comptime for i in range(13):
        keys[i] = _load_round_key(i, round_keys)

    state = state ^ keys[0]
    comptime for i in range(1, 12):
        state = _mm_aesenc_si128(state, keys[i])
    state = _mm_aesenclast_si128(state, keys[12])


@always_inline
def x86_aes_encrypt_256_direct(
    mut state: SIMD128,
    round_keys: Pointer[mut=_, UInt32, _, address_space=_]
) -> None:
    """Encrypt an AES-256 state held in a vector register."""
    var keys = StaticTuple[SIMD128, 15]()
    comptime for i in range(15):
        keys[i] = _load_round_key(i, round_keys)

    state = state ^ keys[0]
    comptime for i in range(1, 14):
        state = _mm_aesenc_si128(state, keys[i])
    state = _mm_aesenclast_si128(state, keys[14])


@always_inline
def _arm_load_keys[N: Int](
    round_keys: Pointer[mut=_, UInt32, _, address_space=_]
) -> Array[SIMD16, N]:
    var keys = Array[SIMD16, N](fill=SIMD16(0))
    comptime for i in range(N):
        var raw = (
            (round_keys.unsafe_offset(i * 4)).unsafe_bitcast[UInt8]().unsafe_load[
            width=16, alignment=1
        ]()
        )
        keys[i] = raw.shuffle[
            3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12
        ]()
    return keys^


@always_inline
def _arm_enc_block[NR: Int](
    x0: SIMD16, keys: Array[SIMD16, NR + 1]
) -> SIMD16:
    """Apply ARM AES rounds; omit AESMC in the final round."""
    var x = x0
    comptime for r in range(NR - 1):
        x = _aesmc(_aese(x, keys[r]))
    x = _aese(x, keys[NR - 1])
    return x ^ keys[NR]


def arm_aes_encrypt_128(
    pt: Pointer[mut=True, UInt8, _, address_space=_],
    round_keys: Pointer[mut=_, UInt32, _, address_space=_]
) -> None:
    """Encrypt one AES-128 block in place using ARM crypto instructions."""
    var keys = _arm_load_keys[11](round_keys)
    var x = pt.unsafe_load[width=16, alignment=1](0)
    pt.unsafe_store[alignment=1](0, _arm_enc_block[10](x, keys))


def arm_aes_encrypt_192(
    pt: Pointer[mut=True, UInt8, _, address_space=_],
    round_keys: Pointer[mut=_, UInt32, _, address_space=_]
) -> None:
    """Encrypt one AES-192 block in place using ARM crypto instructions."""
    var keys = _arm_load_keys[13](round_keys)
    var x = pt.unsafe_load[width=16, alignment=1](0)
    pt.unsafe_store[alignment=1](0, _arm_enc_block[12](x, keys))


def arm_aes_encrypt_256(
    pt: Pointer[mut=True, UInt8, _, address_space=_],
    round_keys: Pointer[mut=_, UInt32, _, address_space=_]
) -> None:
    """Encrypt one AES-256 block in place using ARM crypto instructions."""
    var keys = _arm_load_keys[15](round_keys)
    var x = pt.unsafe_load[width=16, alignment=1](0)
    pt.unsafe_store[alignment=1](0, _arm_enc_block[14](x, keys))


@always_inline
def _arm_ecb_loop[NR: Int](
    input_ptr: Pointer[mut=True, UInt8, _, address_space=_],
    output_ptr: Pointer[mut=True, UInt8, _, address_space=_],
    round_keys: Pointer[mut=True, UInt32, _, address_space=_],
    num_blocks: Int
) -> None:
    """Interleave four independent ARM AES states to hide round latency."""
    var keys = _arm_load_keys[NR + 1](round_keys)
    var i = 0
    while i + 4 <= num_blocks:
        var p = input_ptr.unsafe_offset(i * 16)
        var b0 = p.unsafe_load[width=16, alignment=1](0)
        var b1 = p.unsafe_load[width=16, alignment=1](16)
        var b2 = p.unsafe_load[width=16, alignment=1](32)
        var b3 = p.unsafe_load[width=16, alignment=1](48)
        comptime for r in range(NR - 1):
            b0 = _aesmc(_aese(b0, keys[r]))
            b1 = _aesmc(_aese(b1, keys[r]))
            b2 = _aesmc(_aese(b2, keys[r]))
            b3 = _aesmc(_aese(b3, keys[r]))
        b0 = _aese(b0, keys[NR - 1]) ^ keys[NR]
        b1 = _aese(b1, keys[NR - 1]) ^ keys[NR]
        b2 = _aese(b2, keys[NR - 1]) ^ keys[NR]
        b3 = _aese(b3, keys[NR - 1]) ^ keys[NR]
        var q = output_ptr.unsafe_offset(i * 16)
        q.unsafe_store[alignment=1](0, b0)
        q.unsafe_store[alignment=1](16, b1)
        q.unsafe_store[alignment=1](32, b2)
        q.unsafe_store[alignment=1](48, b3)
        i += 4
    while i < num_blocks:
        var x = input_ptr.unsafe_offset(i * 16).unsafe_load[width=16, alignment=1](0)
        output_ptr.unsafe_offset(i * 16).unsafe_store[alignment=1](0, _arm_enc_block[NR](x, keys))
        i += 1


@always_inline
def arm_aes_ecb_kernel(
    input_ptr: Pointer[mut=True, UInt8, _, address_space=_],
    output_ptr: Pointer[mut=True, UInt8, _, address_space=_],
    round_keys: Pointer[mut=True, UInt32, _, address_space=_],
    num_blocks: Int,
    rounds: Int
) -> None:
    """Encrypt full ECB blocks with ARM AES; no padding is added."""
    _validate_aes_rounds(rounds)
    _validate_aes_block_count(num_blocks)
    if rounds == 10:
        _arm_ecb_loop[10](input_ptr, output_ptr, round_keys, num_blocks)
    elif rounds == 12:
        _arm_ecb_loop[12](input_ptr, output_ptr, round_keys, num_blocks)
    else:
        _arm_ecb_loop[14](input_ptr, output_ptr, round_keys, num_blocks)


@always_inline
def _arm_cbc_loop[NR: Int](
    input_ptr: Pointer[mut=True, UInt8, _, address_space=_],
    output_ptr: Pointer[mut=True, UInt8, _, address_space=_],
    round_keys: Pointer[mut=True, UInt32, _, address_space=_],
    num_blocks: Int,
    iv_ptr: Pointer[mut=True, UInt8, _, address_space=_]
) -> None:
    """Encrypt CBC blocks in order, retaining each ciphertext as the next chaining value."""
    var keys = _arm_load_keys[NR + 1](round_keys)
    var prev = iv_ptr.unsafe_load[width=16, alignment=1](0)
    var src = input_ptr
    var dst = output_ptr
    var i = 0
    while i < num_blocks:
        var x = src.unsafe_load[width=16, alignment=1](0) ^ prev
        prev = _arm_enc_block[NR](x, keys)
        dst.unsafe_store[alignment=1](0, prev)
        src = src.unsafe_offset(16)
        dst = dst.unsafe_offset(16)
        i += 1


@always_inline
def arm_aes_cbc_kernel(
    input_ptr: Pointer[mut=True, UInt8, _, address_space=_],
    output_ptr: Pointer[mut=True, UInt8, _, address_space=_],
    round_keys: Pointer[mut=True, UInt32, _, address_space=_],
    num_blocks: Int,
    iv_ptr: Pointer[mut=True, UInt8, _, address_space=_],
    rounds: Int
) -> None:
    """Dispatch ARM CBC encryption for 10, 12, or 14 rounds."""
    _validate_aes_rounds(rounds)
    _validate_aes_block_count(num_blocks)
    if rounds == 10:
        _arm_cbc_loop[10](input_ptr, output_ptr, round_keys, num_blocks, iv_ptr)
    elif rounds == 12:
        _arm_cbc_loop[12](input_ptr, output_ptr, round_keys, num_blocks, iv_ptr)
    else:
        _arm_cbc_loop[14](input_ptr, output_ptr, round_keys, num_blocks, iv_ptr)


@always_inline
def arm_aes_xts_kernel(
    input_ptr: Pointer[mut=True, UInt8, _, address_space=_],
    output_ptr: Pointer[mut=True, UInt8, _, address_space=_],
    round_keys1: Pointer[mut=True, UInt32, _, address_space=_],
    round_keys2: Pointer[mut=True, UInt32, _, address_space=_],
    num_blocks: Int,
    tweak_ptr: Pointer[mut=True, UInt8, _, address_space=_],
    rounds: Int
) -> None:
    """Encrypt full XTS blocks with ARM AES and advance the tweak."""
    _validate_aes_rounds(rounds)
    _validate_aes_block_count(num_blocks)
    var tweak = tweak_ptr.unsafe_load[width=16, alignment=1](0)
    if rounds == 10:
        tweak = _arm_enc_block[10](tweak, _arm_load_keys[11](round_keys2))
    elif rounds == 12:
        tweak = _arm_enc_block[12](tweak, _arm_load_keys[13](round_keys2))
    else:
        tweak = _arm_enc_block[14](tweak, _arm_load_keys[15](round_keys2))
    if rounds == 10:
        var keys = _arm_load_keys[11](round_keys1)
        var i = 0
        while i < num_blocks:
            var x = input_ptr.unsafe_offset(i * 16).unsafe_load[width=16, alignment=1](0) ^ tweak
            x = _arm_enc_block[10](x, keys) ^ tweak
            output_ptr.unsafe_offset(i * 16).unsafe_store[alignment=1](0, x)
            tweak = bitcast[DType.uint8, 16](
                _gf_mul2_xts_simd(bitcast[DType.uint64, 2](tweak))
            )
            i += 1
    elif rounds == 12:
        var keys = _arm_load_keys[13](round_keys1)
        var i = 0
        while i < num_blocks:
            var x = input_ptr.unsafe_offset(i * 16).unsafe_load[width=16, alignment=1](0) ^ tweak
            x = _arm_enc_block[12](x, keys) ^ tweak
            output_ptr.unsafe_offset(i * 16).unsafe_store[alignment=1](0, x)
            tweak = bitcast[DType.uint8, 16](
                _gf_mul2_xts_simd(bitcast[DType.uint64, 2](tweak))
            )
            i += 1
    else:
        var keys = _arm_load_keys[15](round_keys1)
        var i = 0
        while i < num_blocks:
            var x = input_ptr.unsafe_offset(i * 16).unsafe_load[width=16, alignment=1](0) ^ tweak
            x = _arm_enc_block[14](x, keys) ^ tweak
            output_ptr.unsafe_offset(i * 16).unsafe_store[alignment=1](0, x)
            tweak = bitcast[DType.uint8, 16](
                _gf_mul2_xts_simd(bitcast[DType.uint64, 2](tweak))
            )
            i += 1


@always_inline
def _x86_aes_ecb_loop[NR: Int](
    input_ptr: Pointer[mut=True, UInt8, _, address_space=_],
    output_ptr: Pointer[mut=True, UInt8, _, address_space=_],
    round_keys: Pointer[mut=True, UInt32, _, address_space=_],
    num_blocks: Int
) -> None:
    """Interleave eight independent AES blocks to hide AESENC latency."""
    var keys = StaticTuple[SIMD128, NR + 1]()
    comptime for r in range(NR + 1):
        keys[r] = _load_round_key(r, round_keys)

    var i = 0
    while i + 8 <= num_blocks:
        var b0 = _mm_loadu_si128(input_ptr.unsafe_offset((i + 0) * 16)) ^ keys[0]
        var b1 = _mm_loadu_si128(input_ptr.unsafe_offset((i + 1) * 16)) ^ keys[0]
        var b2 = _mm_loadu_si128(input_ptr.unsafe_offset((i + 2) * 16)) ^ keys[0]
        var b3 = _mm_loadu_si128(input_ptr.unsafe_offset((i + 3) * 16)) ^ keys[0]
        var b4 = _mm_loadu_si128(input_ptr.unsafe_offset((i + 4) * 16)) ^ keys[0]
        var b5 = _mm_loadu_si128(input_ptr.unsafe_offset((i + 5) * 16)) ^ keys[0]
        var b6 = _mm_loadu_si128(input_ptr.unsafe_offset((i + 6) * 16)) ^ keys[0]
        var b7 = _mm_loadu_si128(input_ptr.unsafe_offset((i + 7) * 16)) ^ keys[0]
        comptime for r in range(1, NR):
            b0 = _mm_aesenc_si128(b0, keys[r])
            b1 = _mm_aesenc_si128(b1, keys[r])
            b2 = _mm_aesenc_si128(b2, keys[r])
            b3 = _mm_aesenc_si128(b3, keys[r])
            b4 = _mm_aesenc_si128(b4, keys[r])
            b5 = _mm_aesenc_si128(b5, keys[r])
            b6 = _mm_aesenc_si128(b6, keys[r])
            b7 = _mm_aesenc_si128(b7, keys[r])
        b0 = _mm_aesenclast_si128(b0, keys[NR])
        b1 = _mm_aesenclast_si128(b1, keys[NR])
        b2 = _mm_aesenclast_si128(b2, keys[NR])
        b3 = _mm_aesenclast_si128(b3, keys[NR])
        b4 = _mm_aesenclast_si128(b4, keys[NR])
        b5 = _mm_aesenclast_si128(b5, keys[NR])
        b6 = _mm_aesenclast_si128(b6, keys[NR])
        b7 = _mm_aesenclast_si128(b7, keys[NR])
        _mm_storeu_si128(output_ptr.unsafe_offset((i + 0) * 16), b0)
        _mm_storeu_si128(output_ptr.unsafe_offset((i + 1) * 16), b1)
        _mm_storeu_si128(output_ptr.unsafe_offset((i + 2) * 16), b2)
        _mm_storeu_si128(output_ptr.unsafe_offset((i + 3) * 16), b3)
        _mm_storeu_si128(output_ptr.unsafe_offset((i + 4) * 16), b4)
        _mm_storeu_si128(output_ptr.unsafe_offset((i + 5) * 16), b5)
        _mm_storeu_si128(output_ptr.unsafe_offset((i + 6) * 16), b6)
        _mm_storeu_si128(output_ptr.unsafe_offset((i + 7) * 16), b7)
        i += 8

    while i < num_blocks:
        var block = _mm_loadu_si128(input_ptr.unsafe_offset(i * 16)) ^ keys[0]
        comptime for r in range(1, NR):
            block = _mm_aesenc_si128(block, keys[r])
        block = _mm_aesenclast_si128(block, keys[NR])
        _mm_storeu_si128(output_ptr.unsafe_offset(i * 16), block)
        i += 1


@always_inline
def x86_aes_ecb_kernel(
    input_ptr: Pointer[mut=True, UInt8, _, address_space=_],
    output_ptr: Pointer[mut=True, UInt8, _, address_space=_],
    round_keys: Pointer[mut=True, UInt32, _, address_space=_],
    num_blocks: Int,
    rounds: Int
) -> None:
    _validate_aes_rounds(rounds)
    _validate_aes_block_count(num_blocks)
    if rounds == 10:
        _x86_aes_ecb_loop[10](input_ptr, output_ptr, round_keys, num_blocks)
    elif rounds == 12:
        _x86_aes_ecb_loop[12](input_ptr, output_ptr, round_keys, num_blocks)
    else:
        _x86_aes_ecb_loop[14](input_ptr, output_ptr, round_keys, num_blocks)


@always_inline
def _x86_aes_cbc_loop[NR: Int](
    input_ptr: Pointer[mut=_, UInt8, _, address_space=_],
    output_ptr: Pointer[mut=True, UInt8, _, address_space=_],
    round_keys: Pointer[mut=_, UInt32, _, address_space=_],
    num_blocks: Int,
    iv_ptr: Pointer[mut=_, UInt8, _, address_space=_],
) -> None:
    var keys = StaticTuple[SIMD128, NR + 1]()
    comptime for r in range(NR + 1):
        keys[r] = _load_round_key(r, round_keys)
    var prev_block = _mm_loadu_si128(iv_ptr)
    var i = 0
    while i < num_blocks:
        var block = _mm_loadu_si128(input_ptr.unsafe_offset(i * 16)) ^ prev_block ^ keys[0]
        comptime for r in range(1, NR):
            block = _mm_aesenc_si128(block, keys[r])
        block = _mm_aesenclast_si128(block, keys[NR])
        _mm_storeu_si128(output_ptr.unsafe_offset(i * 16), block)
        prev_block = block
        i += 1
    volatile_wipe(Pointer(to=keys).unsafe_bitcast[UInt64](), 2 * (NR + 1))


@always_inline
def x86_aes_cbc_kernel(
    input_ptr: Pointer[mut=_, UInt8, _, address_space=_],
    output_ptr: Pointer[mut=True, UInt8, _, address_space=_],
    round_keys: Pointer[mut=_, UInt32, _, address_space=_],
    num_blocks: Int,
    iv_ptr: Pointer[mut=_, UInt8, _, address_space=_],
    rounds: Int
) -> None:
    _validate_aes_rounds(rounds)
    _validate_aes_block_count(num_blocks)
    if rounds == 10:
        _x86_aes_cbc_loop[10](input_ptr, output_ptr, round_keys, num_blocks, iv_ptr)
    elif rounds == 12:
        _x86_aes_cbc_loop[12](input_ptr, output_ptr, round_keys, num_blocks, iv_ptr)
    else:
        _x86_aes_cbc_loop[14](input_ptr, output_ptr, round_keys, num_blocks, iv_ptr)


@always_inline
def _gf_mul2_xts_simd(val: SIMD128) -> SIMD128:
    var carry_lo_to_hi = val[0] >> 63
    var msb = val[1] >> 63
    var shifted_lo = val[0] << 1
    var shifted_hi = (val[1] << 1) | carry_lo_to_hi
    return SIMD128(shifted_lo ^ (msb * UInt64(0x87)), shifted_hi)


@always_inline
def _x86_aes_xts_loop[NR: Int](
    input_ptr: Pointer[mut=_, UInt8, _, address_space=_],
    output_ptr: Pointer[mut=True, UInt8, _, address_space=_],
    round_keys1: Pointer[mut=_, UInt32, _, address_space=_],
    round_keys2: Pointer[mut=_, UInt32, _, address_space=_],
    num_blocks: Int,
    tweak_ptr: Pointer[mut=_, UInt8, _, address_space=_],
) -> None:
    var keys2 = StaticTuple[SIMD128, NR + 1]()
    comptime for r in range(NR + 1):
        keys2[r] = _load_round_key(r, round_keys2)
    var tweak = _mm_loadu_si128(tweak_ptr) ^ keys2[0]
    comptime for r in range(1, NR):
        tweak = _mm_aesenc_si128(tweak, keys2[r])
    tweak = _mm_aesenclast_si128(tweak, keys2[NR])
    volatile_wipe(Pointer(to=keys2).unsafe_bitcast[UInt64](), 2 * (NR + 1))

    var keys = StaticTuple[SIMD128, NR + 1]()
    comptime for r in range(NR + 1):
        keys[r] = _load_round_key(r, round_keys1)

    var i = 0
    while i + 8 <= num_blocks:
        var t0 = tweak
        var t1 = _gf_mul2_xts_simd(t0)
        var t2 = _gf_mul2_xts_simd(t1)
        var t3 = _gf_mul2_xts_simd(t2)
        var t4 = _gf_mul2_xts_simd(t3)
        var t5 = _gf_mul2_xts_simd(t4)
        var t6 = _gf_mul2_xts_simd(t5)
        var t7 = _gf_mul2_xts_simd(t6)
        tweak = _gf_mul2_xts_simd(t7)
        var b0 = _mm_loadu_si128(input_ptr.unsafe_offset((i + 0) * 16)) ^ t0 ^ keys[0]
        var b1 = _mm_loadu_si128(input_ptr.unsafe_offset((i + 1) * 16)) ^ t1 ^ keys[0]
        var b2 = _mm_loadu_si128(input_ptr.unsafe_offset((i + 2) * 16)) ^ t2 ^ keys[0]
        var b3 = _mm_loadu_si128(input_ptr.unsafe_offset((i + 3) * 16)) ^ t3 ^ keys[0]
        var b4 = _mm_loadu_si128(input_ptr.unsafe_offset((i + 4) * 16)) ^ t4 ^ keys[0]
        var b5 = _mm_loadu_si128(input_ptr.unsafe_offset((i + 5) * 16)) ^ t5 ^ keys[0]
        var b6 = _mm_loadu_si128(input_ptr.unsafe_offset((i + 6) * 16)) ^ t6 ^ keys[0]
        var b7 = _mm_loadu_si128(input_ptr.unsafe_offset((i + 7) * 16)) ^ t7 ^ keys[0]
        comptime for r in range(1, NR):
            b0 = _mm_aesenc_si128(b0, keys[r])
            b1 = _mm_aesenc_si128(b1, keys[r])
            b2 = _mm_aesenc_si128(b2, keys[r])
            b3 = _mm_aesenc_si128(b3, keys[r])
            b4 = _mm_aesenc_si128(b4, keys[r])
            b5 = _mm_aesenc_si128(b5, keys[r])
            b6 = _mm_aesenc_si128(b6, keys[r])
            b7 = _mm_aesenc_si128(b7, keys[r])
        _mm_storeu_si128(output_ptr.unsafe_offset((i + 0) * 16), _mm_aesenclast_si128(b0, keys[NR]) ^ t0)
        _mm_storeu_si128(output_ptr.unsafe_offset((i + 1) * 16), _mm_aesenclast_si128(b1, keys[NR]) ^ t1)
        _mm_storeu_si128(output_ptr.unsafe_offset((i + 2) * 16), _mm_aesenclast_si128(b2, keys[NR]) ^ t2)
        _mm_storeu_si128(output_ptr.unsafe_offset((i + 3) * 16), _mm_aesenclast_si128(b3, keys[NR]) ^ t3)
        _mm_storeu_si128(output_ptr.unsafe_offset((i + 4) * 16), _mm_aesenclast_si128(b4, keys[NR]) ^ t4)
        _mm_storeu_si128(output_ptr.unsafe_offset((i + 5) * 16), _mm_aesenclast_si128(b5, keys[NR]) ^ t5)
        _mm_storeu_si128(output_ptr.unsafe_offset((i + 6) * 16), _mm_aesenclast_si128(b6, keys[NR]) ^ t6)
        _mm_storeu_si128(output_ptr.unsafe_offset((i + 7) * 16), _mm_aesenclast_si128(b7, keys[NR]) ^ t7)
        i += 8
    while i < num_blocks:
        var b = _mm_loadu_si128(input_ptr.unsafe_offset(i * 16)) ^ tweak ^ keys[0]
        comptime for r in range(1, NR):
            b = _mm_aesenc_si128(b, keys[r])
        _mm_storeu_si128(output_ptr.unsafe_offset(i * 16), _mm_aesenclast_si128(b, keys[NR]) ^ tweak)
        tweak = _gf_mul2_xts_simd(tweak)
        i += 1
    volatile_wipe(Pointer(to=keys).unsafe_bitcast[UInt64](), 2 * (NR + 1))


@always_inline
def x86_aes_xts_kernel(
    input_ptr: Pointer[mut=_, UInt8, _, address_space=_],
    output_ptr: Pointer[mut=True, UInt8, _, address_space=_],
    round_keys1: Pointer[mut=_, UInt32, _, address_space=_],
    round_keys2: Pointer[mut=_, UInt32, _, address_space=_],
    num_blocks: Int,
    tweak_ptr: Pointer[mut=_, UInt8, _, address_space=_],
    rounds: Int
) -> None:
    _validate_aes_rounds(rounds)
    _validate_aes_block_count(num_blocks)
    if rounds == 10:
        _x86_aes_xts_loop[10](input_ptr, output_ptr, round_keys1, round_keys2, num_blocks, tweak_ptr)
    elif rounds == 12:
        _x86_aes_xts_loop[12](input_ptr, output_ptr, round_keys1, round_keys2, num_blocks, tweak_ptr)
    else:
        _x86_aes_xts_loop[14](input_ptr, output_ptr, round_keys1, round_keys2, num_blocks, tweak_ptr)


@always_inline
def aes_encrypt(
    pt: Pointer[mut=True, UInt8, _, address_space=_],
    round_keys: Pointer[mut=_, UInt32, _, address_space=_],
    rounds: Int = 10
) -> None:
    """Select hardware AES from compile-time target features, with a bitsliced fallback."""
    if rounds != 10 and rounds != 12 and rounds != 14:
        abort("AES round count must be 10, 12, or 14")
    comptime if has_x86_aes_ni():
        if rounds == 10:
            x86_aes_encrypt_128(pt, round_keys)
        elif rounds == 12:
            x86_aes_encrypt_192(pt, round_keys)
        else:
            x86_aes_encrypt_256(pt, round_keys)
    elif has_arm_crypto():
        if rounds == 10:
            arm_aes_encrypt_128(pt, round_keys)
        elif rounds == 12:
            arm_aes_encrypt_192(pt, round_keys)
        else:
            arm_aes_encrypt_256(pt, round_keys)
    else:
        cpu_aes_encrypt(pt, round_keys.unsafe_mut_cast[True](), rounds)


@always_inline
def aes_gcm_ctr_kernel(
    input_ptr: Pointer[mut=_, UInt8, _, address_space=_],
    output_ptr: Pointer[mut=True, UInt8, _, address_space=_],
    round_keys: Pointer[mut=_, UInt32, _, address_space=_],
    num_blocks: Int,
    j0_ptr: Pointer[mut=_, UInt8, _, address_space=_],
    rounds: Int
) -> None:
    """Apply GCTR from inc32(J0) (NIST SP 800-38D, secs. 6.5 and 7.1); authentication is handled
    separately.
    """
    if rounds != 10 and rounds != 12 and rounds != 14:
        abort("AES round count must be 10, 12, or 14")
    if num_blocks < 0:
        abort("AES-GCM block count cannot be negative")
    if num_blocks > 0xFFFFFFFE:
        abort("AES-GCM block count exceeds 2^32-2 limit")
    comptime if has_x86_aes_ni() or has_arm_crypto():
        _hw_gcm_ctr_kernel(input_ptr, output_ptr, round_keys, num_blocks, j0_ptr, rounds)
    else:
        _soft_gcm_ctr_kernel(input_ptr, output_ptr, round_keys, num_blocks, j0_ptr, rounds)


@always_inline
def _hw_gcm_ctr_kernel(
    input_ptr: Pointer[mut=_, UInt8, _, address_space=_],
    output_ptr: Pointer[mut=True, UInt8, _, address_space=_],
    round_keys: Pointer[mut=_, UInt32, _, address_space=_],
    num_blocks: Int,
    j0_ptr: Pointer[mut=_, UInt8, _, address_space=_],
    rounds: Int
) -> None:
    comptime if has_arm_crypto():
        if rounds == 10:
            _arm_gcm_ctr_loop[10](
                input_ptr, output_ptr, round_keys, num_blocks, j0_ptr
            )
        elif rounds == 12:
            _arm_gcm_ctr_loop[12](
                input_ptr, output_ptr, round_keys, num_blocks, j0_ptr
            )
        else:
            _arm_gcm_ctr_loop[14](
                input_ptr, output_ptr, round_keys, num_blocks, j0_ptr
            )
        return

    comptime if has_x86_aes_ni():
        if rounds == 10:
            _x86_gcm_ctr_loop[10](input_ptr, output_ptr, round_keys, num_blocks, j0_ptr)
        elif rounds == 12:
            _x86_gcm_ctr_loop[12](input_ptr, output_ptr, round_keys, num_blocks, j0_ptr)
        else:
            _x86_gcm_ctr_loop[14](input_ptr, output_ptr, round_keys, num_blocks, j0_ptr)
        return

    var counter_block = StackBuffer[UInt8, 16]()
    var cp = counter_block.ptr()

    var i = 0
    while i < num_blocks:
        _write_gcm_counter(cp, j0_ptr, i)
        aes_encrypt(cp, round_keys, rounds)

        var in_block = input_ptr.unsafe_offset(i * 16)
        var out_block = output_ptr.unsafe_offset(i * 16)
        for j in range(16):
            out_block.unsafe_store(j, in_block.unsafe_load(j) ^ cp.unsafe_load(j))

        i += 1
    volatile_wipe(cp, 16)


@always_inline("nodebug")
def _ctr_bswap_last32(v: SIMD[DType.uint32, 4]) -> SIMD128:
    var b = bitcast[DType.uint8, 16](v)
    return bitcast[DType.uint64, 2](
        b.shuffle[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 15, 14, 13, 12]()
    )


@always_inline
def _x86_gcm_ctr_loop[NR: Int](
    input_ptr: Pointer[mut=_, UInt8, _, address_space=_],
    output_ptr: Pointer[mut=True, UInt8, _, address_space=_],
    round_keys: Pointer[mut=_, UInt32, _, address_space=_],
    num_blocks: Int,
    j0_ptr: Pointer[mut=_, UInt8, _, address_space=_]
):
    # Interleave independent counters so each round key serves the whole batch.
    var keys = StaticTuple[SIMD128, NR + 1]()
    comptime for r in range(NR + 1):
        keys[r] = _load_round_key(r, round_keys)
    var j0_u32 = bitcast[DType.uint32, 4](_mm_loadu_si128(j0_ptr))
    var ctr_vec = SIMD[DType.uint32, 4](
        j0_u32[0], j0_u32[1], j0_u32[2], byte_swap(j0_u32[3]) + UInt32(1)
    )
    comptime INC1 = SIMD[DType.uint32, 4](0, 0, 0, 1)
    var i = 0
    while i + 8 <= num_blocks:
        var b0 = _ctr_bswap_last32(ctr_vec) ^ keys[0]
        ctr_vec += INC1
        var b1 = _ctr_bswap_last32(ctr_vec) ^ keys[0]
        ctr_vec += INC1
        var b2 = _ctr_bswap_last32(ctr_vec) ^ keys[0]
        ctr_vec += INC1
        var b3 = _ctr_bswap_last32(ctr_vec) ^ keys[0]
        ctr_vec += INC1
        var b4 = _ctr_bswap_last32(ctr_vec) ^ keys[0]
        ctr_vec += INC1
        var b5 = _ctr_bswap_last32(ctr_vec) ^ keys[0]
        ctr_vec += INC1
        var b6 = _ctr_bswap_last32(ctr_vec) ^ keys[0]
        ctr_vec += INC1
        var b7 = _ctr_bswap_last32(ctr_vec) ^ keys[0]
        ctr_vec += INC1
        comptime for r in range(1, NR):
            b0 = _mm_aesenc_si128(b0, keys[r])
            b1 = _mm_aesenc_si128(b1, keys[r])
            b2 = _mm_aesenc_si128(b2, keys[r])
            b3 = _mm_aesenc_si128(b3, keys[r])
            b4 = _mm_aesenc_si128(b4, keys[r])
            b5 = _mm_aesenc_si128(b5, keys[r])
            b6 = _mm_aesenc_si128(b6, keys[r])
            b7 = _mm_aesenc_si128(b7, keys[r])
        var base = i * 16
        _mm_storeu_si128(output_ptr.unsafe_offset(base + 0), _mm_loadu_si128(input_ptr.unsafe_offset(base + 0)) ^ _mm_aesenclast_si128(b0, keys[NR]))
        _mm_storeu_si128(output_ptr.unsafe_offset(base + 16), _mm_loadu_si128(input_ptr.unsafe_offset(base + 16)) ^ _mm_aesenclast_si128(b1, keys[NR]))
        _mm_storeu_si128(output_ptr.unsafe_offset(base + 32), _mm_loadu_si128(input_ptr.unsafe_offset(base + 32)) ^ _mm_aesenclast_si128(b2, keys[NR]))
        _mm_storeu_si128(output_ptr.unsafe_offset(base + 48), _mm_loadu_si128(input_ptr.unsafe_offset(base + 48)) ^ _mm_aesenclast_si128(b3, keys[NR]))
        _mm_storeu_si128(output_ptr.unsafe_offset(base + 64), _mm_loadu_si128(input_ptr.unsafe_offset(base + 64)) ^ _mm_aesenclast_si128(b4, keys[NR]))
        _mm_storeu_si128(output_ptr.unsafe_offset(base + 80), _mm_loadu_si128(input_ptr.unsafe_offset(base + 80)) ^ _mm_aesenclast_si128(b5, keys[NR]))
        _mm_storeu_si128(output_ptr.unsafe_offset(base + 96), _mm_loadu_si128(input_ptr.unsafe_offset(base + 96)) ^ _mm_aesenclast_si128(b6, keys[NR]))
        _mm_storeu_si128(output_ptr.unsafe_offset(base + 112), _mm_loadu_si128(input_ptr.unsafe_offset(base + 112)) ^ _mm_aesenclast_si128(b7, keys[NR]))
        i += 8
    while i < num_blocks:
        var block = _ctr_bswap_last32(ctr_vec) ^ keys[0]
        ctr_vec += INC1
        comptime for r in range(1, NR):
            block = _mm_aesenc_si128(block, keys[r])
        block = _mm_aesenclast_si128(block, keys[NR])
        _mm_storeu_si128(output_ptr.unsafe_offset(i * 16), _mm_loadu_si128(input_ptr.unsafe_offset(i * 16)) ^ block)
        i += 1
    volatile_wipe(Pointer(to=keys).unsafe_bitcast[UInt64](), 2 * (NR + 1))


@no_inline
def _x86_gcm_encrypt_fused[NR: Int](
    input_ptr: Pointer[mut=_, UInt8, _, address_space=_],
    output_ptr: Pointer[mut=True, UInt8, _, address_space=_],
    round_keys: Pointer[mut=_, UInt32, _, address_space=_],
    num_blocks: Int,
    j0_ptr: Pointer[mut=_, UInt8, _, address_space=_],
    mut gh: _GHash,
):
    """Fused 8-way AES-NI CTR + reflected-domain Karatsuba GHASH encryption.

    Interleaves AES rounds of the next 8 blocks with GHASH of the previous 8
    ciphertext blocks, using single-pshufb byte reversal and deferred reduction.
    """
    var keys = Array[SIMD128, NR + 1](fill=SIMD128(0))
    comptime for r in range(NR + 1):
        keys[r] = _load_round_key(r, round_keys)
    var j0_u32 = bitcast[DType.uint32, 4](_mm_loadu_si128(j0_ptr))
    var ctr_vec = SIMD[DType.uint32, 4](
        j0_u32[0], j0_u32[1], j0_u32[2], byte_swap(j0_u32[3]) + UInt32(1)
    )
    comptime INC1 = SIMD[DType.uint32, 4](0, 0, 0, 1)
    var y = SIMD128(gh.y_lo, gh.y_hi)

    var i = 0
    if num_blocks >= 8:
        # Prime the pipeline with the first 8 encrypted blocks.
        var b0 = _ctr_bswap_last32(ctr_vec) ^ keys[0]; ctr_vec += INC1
        var b1 = _ctr_bswap_last32(ctr_vec) ^ keys[0]; ctr_vec += INC1
        var b2 = _ctr_bswap_last32(ctr_vec) ^ keys[0]; ctr_vec += INC1
        var b3 = _ctr_bswap_last32(ctr_vec) ^ keys[0]; ctr_vec += INC1
        var b4 = _ctr_bswap_last32(ctr_vec) ^ keys[0]; ctr_vec += INC1
        var b5 = _ctr_bswap_last32(ctr_vec) ^ keys[0]; ctr_vec += INC1
        var b6 = _ctr_bswap_last32(ctr_vec) ^ keys[0]; ctr_vec += INC1
        var b7 = _ctr_bswap_last32(ctr_vec) ^ keys[0]; ctr_vec += INC1
        comptime for r in range(1, NR):
            var rk = keys[r]
            b0 = _mm_aesenc_si128(b0, rk)
            b1 = _mm_aesenc_si128(b1, rk)
            b2 = _mm_aesenc_si128(b2, rk)
            b3 = _mm_aesenc_si128(b3, rk)
            b4 = _mm_aesenc_si128(b4, rk)
            b5 = _mm_aesenc_si128(b5, rk)
            b6 = _mm_aesenc_si128(b6, rk)
            b7 = _mm_aesenc_si128(b7, rk)
        var rk_last = keys[NR]
        var c0 = _mm_loadu_si128(input_ptr.unsafe_offset(0)) ^ _mm_aesenclast_si128(b0, rk_last)
        var c1 = _mm_loadu_si128(input_ptr.unsafe_offset(16)) ^ _mm_aesenclast_si128(b1, rk_last)
        var c2 = _mm_loadu_si128(input_ptr.unsafe_offset(32)) ^ _mm_aesenclast_si128(b2, rk_last)
        var c3 = _mm_loadu_si128(input_ptr.unsafe_offset(48)) ^ _mm_aesenclast_si128(b3, rk_last)
        var c4 = _mm_loadu_si128(input_ptr.unsafe_offset(64)) ^ _mm_aesenclast_si128(b4, rk_last)
        var c5 = _mm_loadu_si128(input_ptr.unsafe_offset(80)) ^ _mm_aesenclast_si128(b5, rk_last)
        var c6 = _mm_loadu_si128(input_ptr.unsafe_offset(96)) ^ _mm_aesenclast_si128(b6, rk_last)
        var c7 = _mm_loadu_si128(input_ptr.unsafe_offset(112)) ^ _mm_aesenclast_si128(b7, rk_last)
        _mm_storeu_si128(output_ptr.unsafe_offset(0), c0)
        _mm_storeu_si128(output_ptr.unsafe_offset(16), c1)
        _mm_storeu_si128(output_ptr.unsafe_offset(32), c2)
        _mm_storeu_si128(output_ptr.unsafe_offset(48), c3)
        _mm_storeu_si128(output_ptr.unsafe_offset(64), c4)
        _mm_storeu_si128(output_ptr.unsafe_offset(80), c5)
        _mm_storeu_si128(output_ptr.unsafe_offset(96), c6)
        _mm_storeu_si128(output_ptr.unsafe_offset(112), c7)
        i = 8

        # Main steady-state loop: stitch GHASH of previous 8 ciphertext blocks
        # into the AES-NI rounds of the next 8 blocks.
        while i + 8 <= num_blocks:
            var rk0 = keys[0]
            b0 = _ctr_bswap_last32(ctr_vec) ^ rk0; ctr_vec += INC1
            b1 = _ctr_bswap_last32(ctr_vec) ^ rk0; ctr_vec += INC1
            b2 = _ctr_bswap_last32(ctr_vec) ^ rk0; ctr_vec += INC1
            b3 = _ctr_bswap_last32(ctr_vec) ^ rk0; ctr_vec += INC1
            b4 = _ctr_bswap_last32(ctr_vec) ^ rk0; ctr_vec += INC1
            b5 = _ctr_bswap_last32(ctr_vec) ^ rk0; ctr_vec += INC1
            b6 = _ctr_bswap_last32(ctr_vec) ^ rk0; ctr_vec += INC1
            b7 = _ctr_bswap_last32(ctr_vec) ^ rk0; ctr_vec += INC1

            var acc_lo = SIMD128(0)
            var acc_hi = SIMD128(0)
            var acc_mid = SIMD128(0)

            comptime for r in range(1, NR):
                var rk = keys[r]
                b0 = _mm_aesenc_si128(b0, rk)
                b1 = _mm_aesenc_si128(b1, rk)
                b2 = _mm_aesenc_si128(b2, rk)
                b3 = _mm_aesenc_si128(b3, rk)
                b4 = _mm_aesenc_si128(b4, rk)
                b5 = _mm_aesenc_si128(b5, rk)
                b6 = _mm_aesenc_si128(b6, rk)
                b7 = _mm_aesenc_si128(b7, rk)
                comptime if r == 1:
                    _karatsuba_acc(_bswap128(c0) ^ y, gh.hn8, gh.hn8_x, acc_lo, acc_hi, acc_mid)
                elif r == 2:
                    _karatsuba_acc(_bswap128(c1), gh.hn7, gh.hn7_x, acc_lo, acc_hi, acc_mid)
                elif r == 3:
                    _karatsuba_acc(_bswap128(c2), gh.hn6, gh.hn6_x, acc_lo, acc_hi, acc_mid)
                elif r == 4:
                    _karatsuba_acc(_bswap128(c3), gh.hn5, gh.hn5_x, acc_lo, acc_hi, acc_mid)
                elif r == 5:
                    _karatsuba_acc(_bswap128(c4), gh.hn4, gh.hn4_x, acc_lo, acc_hi, acc_mid)
                elif r == 6:
                    _karatsuba_acc(_bswap128(c5), gh.hn3, gh.hn3_x, acc_lo, acc_hi, acc_mid)
                elif r == 7:
                    _karatsuba_acc(_bswap128(c6), gh.hn2, gh.hn2_x, acc_lo, acc_hi, acc_mid)
                elif r == 8:
                    _karatsuba_acc(_bswap128(c7), gh.hn, gh.hn_x, acc_lo, acc_hi, acc_mid)
                elif r == 9:
                    var mid = acc_mid ^ acc_lo ^ acc_hi
                    y = _reduce_refl(acc_lo ^ _shl64(mid), acc_hi ^ _shr64(mid))

            var base = i * 16
            var rkl = keys[NR]
            c0 = _mm_loadu_si128(input_ptr.unsafe_offset(base + 0)) ^ _mm_aesenclast_si128(b0, rkl)
            c1 = _mm_loadu_si128(input_ptr.unsafe_offset(base + 16)) ^ _mm_aesenclast_si128(b1, rkl)
            c2 = _mm_loadu_si128(input_ptr.unsafe_offset(base + 32)) ^ _mm_aesenclast_si128(b2, rkl)
            c3 = _mm_loadu_si128(input_ptr.unsafe_offset(base + 48)) ^ _mm_aesenclast_si128(b3, rkl)
            c4 = _mm_loadu_si128(input_ptr.unsafe_offset(base + 64)) ^ _mm_aesenclast_si128(b4, rkl)
            c5 = _mm_loadu_si128(input_ptr.unsafe_offset(base + 80)) ^ _mm_aesenclast_si128(b5, rkl)
            c6 = _mm_loadu_si128(input_ptr.unsafe_offset(base + 96)) ^ _mm_aesenclast_si128(b6, rkl)
            c7 = _mm_loadu_si128(input_ptr.unsafe_offset(base + 112)) ^ _mm_aesenclast_si128(b7, rkl)
            _mm_storeu_si128(output_ptr.unsafe_offset(base + 0), c0)
            _mm_storeu_si128(output_ptr.unsafe_offset(base + 16), c1)
            _mm_storeu_si128(output_ptr.unsafe_offset(base + 32), c2)
            _mm_storeu_si128(output_ptr.unsafe_offset(base + 48), c3)
            _mm_storeu_si128(output_ptr.unsafe_offset(base + 64), c4)
            _mm_storeu_si128(output_ptr.unsafe_offset(base + 80), c5)
            _mm_storeu_si128(output_ptr.unsafe_offset(base + 96), c6)
            _mm_storeu_si128(output_ptr.unsafe_offset(base + 112), c7)
            i += 8

        # Finish GHASH for the final pending 8 blocks.
        var acc_lo = SIMD128(0)
        var acc_hi = SIMD128(0)
        var acc_mid = SIMD128(0)
        _karatsuba_acc(_bswap128(c0) ^ y, gh.hn8, gh.hn8_x, acc_lo, acc_hi, acc_mid)
        _karatsuba_acc(_bswap128(c1), gh.hn7, gh.hn7_x, acc_lo, acc_hi, acc_mid)
        _karatsuba_acc(_bswap128(c2), gh.hn6, gh.hn6_x, acc_lo, acc_hi, acc_mid)
        _karatsuba_acc(_bswap128(c3), gh.hn5, gh.hn5_x, acc_lo, acc_hi, acc_mid)
        _karatsuba_acc(_bswap128(c4), gh.hn4, gh.hn4_x, acc_lo, acc_hi, acc_mid)
        _karatsuba_acc(_bswap128(c5), gh.hn3, gh.hn3_x, acc_lo, acc_hi, acc_mid)
        _karatsuba_acc(_bswap128(c6), gh.hn2, gh.hn2_x, acc_lo, acc_hi, acc_mid)
        _karatsuba_acc(_bswap128(c7), gh.hn, gh.hn_x, acc_lo, acc_hi, acc_mid)
        var mid = acc_mid ^ acc_lo ^ acc_hi
        y = _reduce_refl(acc_lo ^ _shl64(mid), acc_hi ^ _shr64(mid))

    if i + 4 <= num_blocks:
        var rk0 = keys[0]
        var b0 = _ctr_bswap_last32(ctr_vec) ^ rk0; ctr_vec += INC1
        var b1 = _ctr_bswap_last32(ctr_vec) ^ rk0; ctr_vec += INC1
        var b2 = _ctr_bswap_last32(ctr_vec) ^ rk0; ctr_vec += INC1
        var b3 = _ctr_bswap_last32(ctr_vec) ^ rk0; ctr_vec += INC1
        comptime for r in range(1, NR):
            var rk = keys[r]
            b0 = _mm_aesenc_si128(b0, rk)
            b1 = _mm_aesenc_si128(b1, rk)
            b2 = _mm_aesenc_si128(b2, rk)
            b3 = _mm_aesenc_si128(b3, rk)
        var base = i * 16
        var rkl = keys[NR]
        var c0 = _mm_loadu_si128(input_ptr.unsafe_offset(base + 0)) ^ _mm_aesenclast_si128(b0, rkl)
        var c1 = _mm_loadu_si128(input_ptr.unsafe_offset(base + 16)) ^ _mm_aesenclast_si128(b1, rkl)
        var c2 = _mm_loadu_si128(input_ptr.unsafe_offset(base + 32)) ^ _mm_aesenclast_si128(b2, rkl)
        var c3 = _mm_loadu_si128(input_ptr.unsafe_offset(base + 48)) ^ _mm_aesenclast_si128(b3, rkl)
        _mm_storeu_si128(output_ptr.unsafe_offset(base + 0), c0)
        _mm_storeu_si128(output_ptr.unsafe_offset(base + 16), c1)
        _mm_storeu_si128(output_ptr.unsafe_offset(base + 32), c2)
        _mm_storeu_si128(output_ptr.unsafe_offset(base + 48), c3)
        var acc_lo = SIMD128(0)
        var acc_hi = SIMD128(0)
        var acc_mid = SIMD128(0)
        _karatsuba_acc(_bswap128(c0) ^ y, gh.hn4, gh.hn4_x, acc_lo, acc_hi, acc_mid)
        _karatsuba_acc(_bswap128(c1), gh.hn3, gh.hn3_x, acc_lo, acc_hi, acc_mid)
        _karatsuba_acc(_bswap128(c2), gh.hn2, gh.hn2_x, acc_lo, acc_hi, acc_mid)
        _karatsuba_acc(_bswap128(c3), gh.hn, gh.hn_x, acc_lo, acc_hi, acc_mid)
        var mid = acc_mid ^ acc_lo ^ acc_hi
        y = _reduce_refl(acc_lo ^ _shl64(mid), acc_hi ^ _shr64(mid))
        i += 4

    while i < num_blocks:
        var block = _ctr_bswap_last32(ctr_vec) ^ keys[0]
        ctr_vec += INC1
        comptime for r in range(1, NR):
            block = _mm_aesenc_si128(block, keys[r])
        block = _mm_aesenclast_si128(block, keys[NR])
        var off = i * 16
        var ct = _mm_loadu_si128(input_ptr.unsafe_offset(off)) ^ block
        _mm_storeu_si128(output_ptr.unsafe_offset(off), ct)
        y = _gf_mul_refl(_bswap128(ct) ^ y, gh.hn)
        i += 1

    gh.y_lo = y[0]
    gh.y_hi = y[1]
    volatile_wipe(keys.unsafe_ptr().unsafe_bitcast[UInt64](), 2 * (NR + 1))


@always_inline
def _arm_gcm_ctr_loop[NR: Int](
    input_ptr: Pointer[mut=_, UInt8, _, address_space=_],
    output_ptr: Pointer[mut=True, UInt8, _, address_space=_],
    round_keys: Pointer[mut=_, UInt32, _, address_space=_],
    num_blocks: Int,
    j0_ptr: Pointer[mut=_, UInt8, _, address_space=_]
) -> None:
    var keys = _arm_load_keys[NR + 1](round_keys)
    var j0u32 = bitcast[DType.uint32, 4](j0_ptr.unsafe_load[width=16, alignment=1](0))
    var ctr_base = llvm_intrinsic["llvm.bswap.i32", UInt32, has_side_effect=False](j0u32[3]) + 1
    var i = 0
    while i + 4 <= num_blocks:
        var b0_v = j0u32
        var b1_v = j0u32
        var b2_v = j0u32
        var b3_v = j0u32
        b0_v[3] = llvm_intrinsic["llvm.bswap.i32", UInt32, has_side_effect=False](ctr_base + UInt32(i + 0))
        b1_v[3] = llvm_intrinsic["llvm.bswap.i32", UInt32, has_side_effect=False](ctr_base + UInt32(i + 1))
        b2_v[3] = llvm_intrinsic["llvm.bswap.i32", UInt32, has_side_effect=False](ctr_base + UInt32(i + 2))
        b3_v[3] = llvm_intrinsic["llvm.bswap.i32", UInt32, has_side_effect=False](ctr_base + UInt32(i + 3))
        var b0 = bitcast[DType.uint8, 16](b0_v)
        var b1 = bitcast[DType.uint8, 16](b1_v)
        var b2 = bitcast[DType.uint8, 16](b2_v)
        var b3 = bitcast[DType.uint8, 16](b3_v)
        comptime for r in range(NR - 1):
            b0 = _aesmc(_aese(b0, keys[r]))
            b1 = _aesmc(_aese(b1, keys[r]))
            b2 = _aesmc(_aese(b2, keys[r]))
            b3 = _aesmc(_aese(b3, keys[r]))
        b0 = _aese(b0, keys[NR - 1]) ^ keys[NR]
        b1 = _aese(b1, keys[NR - 1]) ^ keys[NR]
        b2 = _aese(b2, keys[NR - 1]) ^ keys[NR]
        b3 = _aese(b3, keys[NR - 1]) ^ keys[NR]
        var p = input_ptr.unsafe_offset(i * 16)
        var q = output_ptr.unsafe_offset(i * 16)
        q.unsafe_store[alignment=1](0, p.unsafe_load[width=16, alignment=1](0) ^ b0)
        q.unsafe_store[alignment=1](16, p.unsafe_load[width=16, alignment=1](16) ^ b1)
        q.unsafe_store[alignment=1](32, p.unsafe_load[width=16, alignment=1](32) ^ b2)
        q.unsafe_store[alignment=1](48, p.unsafe_load[width=16, alignment=1](48) ^ b3)
        i += 4
    while i < num_blocks:
        var cv = j0u32
        cv[3] = llvm_intrinsic["llvm.bswap.i32", UInt32, has_side_effect=False](ctr_base + UInt32(i))
        var ks = _arm_enc_block[NR](bitcast[DType.uint8, 16](cv), keys)
        (output_ptr.unsafe_offset(i * 16)).unsafe_store[alignment=1](
            0, (input_ptr.unsafe_offset(i * 16)).unsafe_load[width=16, alignment=1](0) ^ ks
        )
        i += 1
    volatile_wipe(keys.unsafe_ptr().unsafe_bitcast[UInt64](), 2 * (NR + 1))


@always_inline
def _arm_gcm_encrypt_fused[NR: Int](
    input_ptr: Pointer[mut=_, UInt8, _, address_space=_],
    output_ptr: Pointer[mut=True, UInt8, _, address_space=_],
    round_keys: Pointer[mut=_, UInt32, _, address_space=_],
    num_blocks: Int,
    j0_ptr: Pointer[mut=_, UInt8, _, address_space=_],
    mut gh: _GHash,
) -> None:
    var keys = _arm_load_keys[NR + 1](round_keys)
    var y = SIMD128(gh.y_lo, gh.y_hi)

    var j0u32 = bitcast[DType.uint32, 4](j0_ptr.unsafe_load[width=16, alignment=1](0))
    var ctr_base = llvm_intrinsic["llvm.bswap.i32", UInt32, has_side_effect=False](j0u32[3]) + 1

    var i = 0
    while i + 8 <= num_blocks:
        var b = Array[SIMD16, 8](fill=SIMD16(0))
        comptime for k in range(8):
            var cv = j0u32
            cv[3] = llvm_intrinsic["llvm.bswap.i32", UInt32, has_side_effect=False](
                ctr_base + UInt32(i + k)
            )
            b[k] = bitcast[DType.uint8, 16](cv)
        comptime for r in range(NR - 1):
            comptime for k in range(8):
                b[k] = _aesmc(_aese(b[k], keys[r]))
        comptime for k in range(8):
            b[k] = _aese(b[k], keys[NR - 1]) ^ keys[NR]

        var p = input_ptr.unsafe_offset(i * 16)
        var q = output_ptr.unsafe_offset(i * 16)
        var g = Array[SIMD16, 8](fill=SIMD16(0))
        comptime for k in range(8):
            var pt = p.unsafe_load[width=16, alignment=1](k * 16)
            var ct = pt ^ b[k]
            q.unsafe_store[alignment=1](k * 16, ct)
            g[k] = ct

        var acc_lo = SIMD128(0)
        var acc_hi = SIMD128(0)
        var acc_mid = SIMD128(0)
        _karatsuba_acc(_bswap128_u8(g[0]) ^ y, gh.hn8, gh.hn8_x, acc_lo, acc_hi, acc_mid)
        _karatsuba_acc(_bswap128_u8(g[1]), gh.hn7, gh.hn7_x, acc_lo, acc_hi, acc_mid)
        _karatsuba_acc(_bswap128_u8(g[2]), gh.hn6, gh.hn6_x, acc_lo, acc_hi, acc_mid)
        _karatsuba_acc(_bswap128_u8(g[3]), gh.hn5, gh.hn5_x, acc_lo, acc_hi, acc_mid)
        _karatsuba_acc(_bswap128_u8(g[4]), gh.hn4, gh.hn4_x, acc_lo, acc_hi, acc_mid)
        _karatsuba_acc(_bswap128_u8(g[5]), gh.hn3, gh.hn3_x, acc_lo, acc_hi, acc_mid)
        _karatsuba_acc(_bswap128_u8(g[6]), gh.hn2, gh.hn2_x, acc_lo, acc_hi, acc_mid)
        _karatsuba_acc(_bswap128_u8(g[7]), gh.hn, gh.hn_x, acc_lo, acc_hi, acc_mid)
        var mid = acc_mid ^ acc_lo ^ acc_hi
        y = _reduce_refl(acc_lo ^ _shl64(mid), acc_hi ^ _shr64(mid))
        i += 8

    if i + 4 <= num_blocks:
        var b = Array[SIMD16, 4](fill=SIMD16(0))
        comptime for k in range(4):
            var cv = j0u32
            cv[3] = llvm_intrinsic["llvm.bswap.i32", UInt32, has_side_effect=False](
                ctr_base + UInt32(i + k)
            )
            b[k] = bitcast[DType.uint8, 16](cv)
        comptime for r in range(NR - 1):
            comptime for k in range(4):
                b[k] = _aesmc(_aese(b[k], keys[r]))
        comptime for k in range(4):
            b[k] = _aese(b[k], keys[NR - 1]) ^ keys[NR]

        var p = input_ptr.unsafe_offset(i * 16)
        var q = output_ptr.unsafe_offset(i * 16)
        var g = Array[SIMD16, 4](fill=SIMD16(0))
        comptime for k in range(4):
            var pt = p.unsafe_load[width=16, alignment=1](k * 16)
            var ct = pt ^ b[k]
            q.unsafe_store[alignment=1](k * 16, ct)
            g[k] = ct

        var acc_lo = SIMD128(0)
        var acc_hi = SIMD128(0)
        var acc_mid = SIMD128(0)
        _karatsuba_acc(_bswap128_u8(g[0]) ^ y, gh.hn4, gh.hn4_x, acc_lo, acc_hi, acc_mid)
        _karatsuba_acc(_bswap128_u8(g[1]), gh.hn3, gh.hn3_x, acc_lo, acc_hi, acc_mid)
        _karatsuba_acc(_bswap128_u8(g[2]), gh.hn2, gh.hn2_x, acc_lo, acc_hi, acc_mid)
        _karatsuba_acc(_bswap128_u8(g[3]), gh.hn, gh.hn_x, acc_lo, acc_hi, acc_mid)
        var mid = acc_mid ^ acc_lo ^ acc_hi
        y = _reduce_refl(acc_lo ^ _shl64(mid), acc_hi ^ _shr64(mid))
        i += 4

    while i < num_blocks:
        var cv = j0u32
        cv[3] = llvm_intrinsic["llvm.bswap.i32", UInt32, has_side_effect=False](
            ctr_base + UInt32(i)
        )
        var ks = _arm_enc_block[NR](bitcast[DType.uint8, 16](cv), keys)
        var p0 = (input_ptr.unsafe_offset(i * 16)).unsafe_load[width=16, alignment=1](0)
        var c0 = p0 ^ ks
        (output_ptr.unsafe_offset(i * 16)).unsafe_store[alignment=1](0, c0)
        y = _gf_mul_refl(_bswap128_u8(c0) ^ y, gh.hn)
        i += 1

    gh.y_lo = y[0]
    gh.y_hi = y[1]
    volatile_wipe(keys.unsafe_ptr().unsafe_bitcast[UInt64](), 2 * (NR + 1))


@always_inline
def _soft_gcm_ctr_kernel(
    input_ptr: Pointer[mut=_, UInt8, _, address_space=_],
    output_ptr: Pointer[mut=True, UInt8, _, address_space=_],
    round_keys: Pointer[mut=_, UInt32, _, address_space=_],
    num_blocks: Int,
    j0_ptr: Pointer[mut=_, UInt8, _, address_space=_],
    rounds: Int
) -> None:
    var skey = cpu_aes_ct_skey(round_keys.unsafe_mut_cast[True](), rounds)
    var ks = Array[UInt8, 256](fill=0)
    var kp = ks.unsafe_ptr()
    var i = 0
    while i < num_blocks:
        var n = num_blocks - i
        if n > 16:
            n = 16
        for k in range(16):
            _write_gcm_counter(kp.unsafe_offset(k * 16), j0_ptr, i + (k if k < n else 0))
        cpu_aes_ct_encrypt16(kp, skey, rounds)
        for k in range(n):
            var in_block = input_ptr.unsafe_offset((i + k) * 16)
            var out_block = output_ptr.unsafe_offset((i + k) * 16)
            for j in range(16):
                out_block.unsafe_store(j, in_block.unsafe_load(j) ^ kp.unsafe_load(k * 16 + j))
        i += n
    volatile_wipe(skey.unsafe_ptr(), len(skey))
    volatile_wipe(kp, 256)


@always_inline
def has_aes_ni() -> Bool:
    """Return whether the compilation target enables hardware AES."""
    return has_x86_aes_ni() or has_arm_crypto()


# AES-GCM authenticated encryption (NIST SP 800-38D, sec. 7).

comptime _GCM_MAX_INPUT_BYTES = 68719476704


@always_inline
def has_x86_pclmul() -> Bool:
    return CompilationTarget.is_x86() and CompilationTarget._has_feature["pclmul"]()


@always_inline
def _has_arm_pmull() -> Bool:
    return (
        CompilationTarget.has_neon()
        and not CompilationTarget.is_x86()
        and (CompilationTarget._has_feature["crypto"]() or CompilationTarget._has_feature["aes"]())
    )


@always_inline
def _has_clmul() -> Bool:
    return has_x86_pclmul() or _has_arm_pmull()


@always_inline("nodebug")
def _clmul_lo(a: SIMD128, b: SIMD128) -> SIMD128:
    comptime if has_x86_pclmul():
        return llvm_intrinsic[
            "llvm.x86.pclmulqdq", SIMD128, has_side_effect=False
        ](a, b, UInt8(0x00))
    elif _has_arm_pmull():
        return bitcast[DType.uint64, 2](
            llvm_intrinsic["llvm.aarch64.neon.pmull64", SIMD16, has_side_effect=False](a[0], b[0])
        )
    else:
        return SIMD128(0)


@always_inline("nodebug")
def _clmul_hi(a: SIMD128, b: SIMD128) -> SIMD128:
    comptime if has_x86_pclmul():
        return llvm_intrinsic[
            "llvm.x86.pclmulqdq", SIMD128, has_side_effect=False
        ](a, b, UInt8(0x11))
    elif _has_arm_pmull():
        return bitcast[DType.uint64, 2](
            llvm_intrinsic["llvm.aarch64.neon.pmull64", SIMD16, has_side_effect=False](a[1], b[1])
        )
    else:
        return SIMD128(0)


@always_inline("nodebug")
def _bswap128_u8(v: SIMD16) -> SIMD128:
    return bitcast[DType.uint64, 2](
        v.shuffle[15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0]()
    )


@always_inline("nodebug")
def _bswap128(v: SIMD128) -> SIMD128:
    return _bswap128_u8(bitcast[DType.uint8, 16](v))


@always_inline("nodebug")
def _load_refl128(p: Pointer[mut=_, UInt8, _, address_space=_]) -> SIMD128:
    return _bswap128_u8(p.unsafe_load[width=16, alignment=1](0))


comptime _ZERO128 = SIMD128(0)
comptime _GHASH_REFL_POLY = SIMD128(UInt64(0xC200000000000000), UInt64(0))


@always_inline("nodebug")
def _shl64(v: SIMD128) -> SIMD128:
    return _ZERO128.shuffle[1, 2](v)


@always_inline("nodebug")
def _shr64(v: SIMD128) -> SIMD128:
    return v.shuffle[1, 2](_ZERO128)


@always_inline("nodebug")
def _mul_x_refl(h: SIMD128) -> SIMD128:
    """Multiply a reflected GHASH element by x mod (x^128 + 0xC2*2^56*x^64 + 1)."""
    var carry = h[1] >> 63
    var mask = UInt64(0) - carry
    var lo = (h[0] << 1) ^ (mask & UInt64(1))
    var hi = ((h[1] << 1) | (h[0] >> 63)) ^ (mask & UInt64(0xC200000000000000))
    return SIMD128(lo, hi)


@always_inline("nodebug")
def _karatsuba_acc(
    a: SIMD128,
    b: SIMD128,
    b_xor: SIMD128,
    mut acc_lo: SIMD128,
    mut acc_hi: SIMD128,
    mut acc_mid: SIMD128,
):
    """Accumulate one Karatsuba carryless product into deferred (lo, hi, mid) lanes."""
    acc_lo ^= _clmul_lo(a, b)
    acc_hi ^= _clmul_hi(a, b)
    var a_xor = a ^ a.shuffle[1, 0]()
    acc_mid ^= _clmul_lo(a_xor, b_xor)


@always_inline("nodebug")
def _reduce_refl(lo: SIMD128, hi: SIMD128) -> SIMD128:
    """Gueron reflected-domain reduction modulo x^128 + x^127 + x^126 + x^121 + 1."""
    var t0 = _clmul_lo(lo, _GHASH_REFL_POLY)
    var v = lo.shuffle[1, 0]() ^ t0
    var t1 = _clmul_lo(v, _GHASH_REFL_POLY)
    return hi ^ v.shuffle[1, 0]() ^ t1


@always_inline("nodebug")
def _gf_mul_refl(a: SIMD128, b: SIMD128) -> SIMD128:
    """Multiply and reduce two reflected GHASH elements (with b pre-scaled by x)."""
    var lo = _clmul_lo(a, b)
    var hi = _clmul_hi(a, b)
    var mid = _clmul_lo(a ^ a.shuffle[1, 0](), b ^ b.shuffle[1, 0]()) ^ lo ^ hi
    return _reduce_refl(lo ^ _shl64(mid), hi ^ _shr64(mid))


struct _GHash(Copyable):
    var h_hi: UInt64
    var h_lo: UInt64
    var y_hi: UInt64
    var y_lo: UInt64
    var hn: SIMD128
    var hn2: SIMD128
    var hn3: SIMD128
    var hn4: SIMD128
    var hn5: SIMD128
    var hn6: SIMD128
    var hn7: SIMD128
    var hn8: SIMD128
    var hn_x: SIMD128
    var hn2_x: SIMD128
    var hn3_x: SIMD128
    var hn4_x: SIMD128
    var hn5_x: SIMD128
    var hn6_x: SIMD128
    var hn7_x: SIMD128
    var hn8_x: SIMD128

    def __init__(out self, h_hi: UInt64, h_lo: UInt64):
        self.h_hi = h_hi
        self.h_lo = h_lo
        self.y_hi = 0
        self.y_lo = 0
        self.hn = _mul_x_refl(SIMD128(h_lo, h_hi))
        self.hn2 = _gf_mul_refl(self.hn, self.hn)
        self.hn3 = _gf_mul_refl(self.hn2, self.hn)
        self.hn4 = _gf_mul_refl(self.hn2, self.hn2)
        self.hn5 = _gf_mul_refl(self.hn4, self.hn)
        self.hn6 = _gf_mul_refl(self.hn4, self.hn2)
        self.hn7 = _gf_mul_refl(self.hn4, self.hn3)
        self.hn8 = _gf_mul_refl(self.hn4, self.hn4)
        self.hn_x = self.hn ^ self.hn.shuffle[1, 0]()
        self.hn2_x = self.hn2 ^ self.hn2.shuffle[1, 0]()
        self.hn3_x = self.hn3 ^ self.hn3.shuffle[1, 0]()
        self.hn4_x = self.hn4 ^ self.hn4.shuffle[1, 0]()
        self.hn5_x = self.hn5 ^ self.hn5.shuffle[1, 0]()
        self.hn6_x = self.hn6 ^ self.hn6.shuffle[1, 0]()
        self.hn7_x = self.hn7 ^ self.hn7.shuffle[1, 0]()
        self.hn8_x = self.hn8 ^ self.hn8.shuffle[1, 0]()

    def wipe(mut self):
        """Explicitly volatile-wipe every field without relying on struct layout."""
        Pointer(to=self.h_hi).unsafe_store[volatile=True](0, UInt64(0))
        Pointer(to=self.h_lo).unsafe_store[volatile=True](0, UInt64(0))
        Pointer(to=self.y_hi).unsafe_store[volatile=True](0, UInt64(0))
        Pointer(to=self.y_lo).unsafe_store[volatile=True](0, UInt64(0))
        Pointer(to=self.hn).unsafe_bitcast[UInt64]().unsafe_store[volatile=True](0, SIMD128(0))
        Pointer(to=self.hn2).unsafe_bitcast[UInt64]().unsafe_store[volatile=True](0, SIMD128(0))
        Pointer(to=self.hn3).unsafe_bitcast[UInt64]().unsafe_store[volatile=True](0, SIMD128(0))
        Pointer(to=self.hn4).unsafe_bitcast[UInt64]().unsafe_store[volatile=True](0, SIMD128(0))
        Pointer(to=self.hn5).unsafe_bitcast[UInt64]().unsafe_store[volatile=True](0, SIMD128(0))
        Pointer(to=self.hn6).unsafe_bitcast[UInt64]().unsafe_store[volatile=True](0, SIMD128(0))
        Pointer(to=self.hn7).unsafe_bitcast[UInt64]().unsafe_store[volatile=True](0, SIMD128(0))
        Pointer(to=self.hn8).unsafe_bitcast[UInt64]().unsafe_store[volatile=True](0, SIMD128(0))
        Pointer(to=self.hn_x).unsafe_bitcast[UInt64]().unsafe_store[volatile=True](0, SIMD128(0))
        Pointer(to=self.hn2_x).unsafe_bitcast[UInt64]().unsafe_store[volatile=True](0, SIMD128(0))
        Pointer(to=self.hn3_x).unsafe_bitcast[UInt64]().unsafe_store[volatile=True](0, SIMD128(0))
        Pointer(to=self.hn4_x).unsafe_bitcast[UInt64]().unsafe_store[volatile=True](0, SIMD128(0))
        Pointer(to=self.hn5_x).unsafe_bitcast[UInt64]().unsafe_store[volatile=True](0, SIMD128(0))
        Pointer(to=self.hn6_x).unsafe_bitcast[UInt64]().unsafe_store[volatile=True](0, SIMD128(0))
        Pointer(to=self.hn7_x).unsafe_bitcast[UInt64]().unsafe_store[volatile=True](0, SIMD128(0))
        Pointer(to=self.hn8_x).unsafe_bitcast[UInt64]().unsafe_store[volatile=True](0, SIMD128(0))

    @always_inline
    def _mul_y_by_h(mut self):
        comptime if _has_clmul():
            var y = _gf_mul_refl(SIMD128(self.y_lo, self.y_hi), self.hn)
            self.y_lo = y[0]
            self.y_hi = y[1]
            return

        self._mul_y_by_h_soft()

    @always_inline
    def _mul_y_by_h_soft(mut self):
        var z_hi: UInt64 = 0
        var z_lo: UInt64 = 0
        var v_hi = self.y_hi
        var v_lo = self.y_lo
        comptime R_HI: UInt64 = 0xE100000000000000

        for i in range(128):
            var x_bit: UInt64
            if i < 64:
                x_bit = (self.h_hi >> UInt64(63 - i)) & 1
            else:
                x_bit = (self.h_lo >> UInt64(127 - i)) & 1
            var mask = UInt64(0) - x_bit
            z_hi ^= v_hi & mask
            z_lo ^= v_lo & mask

            var lsb = v_lo & 1
            v_lo = (v_lo >> UInt64(1)) | (v_hi << UInt64(63))
            v_hi = v_hi >> UInt64(1)
            v_hi ^= R_HI & (UInt64(0) - lsb)

        self.y_hi = z_hi
        self.y_lo = z_lo

    @always_inline
    def update(mut self, data: Pointer[mut=_, UInt8, _, address_space=_], length: Int
    ):
        comptime if _has_clmul():
            self._update_clmul(data, length)
            return

        self._update_soft(data, length)

    @always_inline
    def _update_clmul(mut self, data: Pointer[mut=_, UInt8, _, address_space=_], length: Int
    ):
        var y = SIMD128(self.y_lo, self.y_hi)
        var off = 0

        while off + 128 <= length:
            var acc_lo = SIMD128(0)
            var acc_hi = SIMD128(0)
            var acc_mid = SIMD128(0)
            var p = data.unsafe_offset(off)
            _karatsuba_acc(_load_refl128(p) ^ y, self.hn8, self.hn8_x, acc_lo, acc_hi, acc_mid)
            _karatsuba_acc(_load_refl128(p.unsafe_offset(16)), self.hn7, self.hn7_x, acc_lo, acc_hi, acc_mid)
            _karatsuba_acc(_load_refl128(p.unsafe_offset(32)), self.hn6, self.hn6_x, acc_lo, acc_hi, acc_mid)
            _karatsuba_acc(_load_refl128(p.unsafe_offset(48)), self.hn5, self.hn5_x, acc_lo, acc_hi, acc_mid)
            _karatsuba_acc(_load_refl128(p.unsafe_offset(64)), self.hn4, self.hn4_x, acc_lo, acc_hi, acc_mid)
            _karatsuba_acc(_load_refl128(p.unsafe_offset(80)), self.hn3, self.hn3_x, acc_lo, acc_hi, acc_mid)
            _karatsuba_acc(_load_refl128(p.unsafe_offset(96)), self.hn2, self.hn2_x, acc_lo, acc_hi, acc_mid)
            _karatsuba_acc(_load_refl128(p.unsafe_offset(112)), self.hn, self.hn_x, acc_lo, acc_hi, acc_mid)
            var mid = acc_mid ^ acc_lo ^ acc_hi
            y = _reduce_refl(acc_lo ^ _shl64(mid), acc_hi ^ _shr64(mid))
            off += 128

        if off + 64 <= length:
            var acc_lo = SIMD128(0)
            var acc_hi = SIMD128(0)
            var acc_mid = SIMD128(0)
            var p = data.unsafe_offset(off)
            _karatsuba_acc(_load_refl128(p) ^ y, self.hn4, self.hn4_x, acc_lo, acc_hi, acc_mid)
            _karatsuba_acc(_load_refl128(p.unsafe_offset(16)), self.hn3, self.hn3_x, acc_lo, acc_hi, acc_mid)
            _karatsuba_acc(_load_refl128(p.unsafe_offset(32)), self.hn2, self.hn2_x, acc_lo, acc_hi, acc_mid)
            _karatsuba_acc(_load_refl128(p.unsafe_offset(48)), self.hn, self.hn_x, acc_lo, acc_hi, acc_mid)
            var mid = acc_mid ^ acc_lo ^ acc_hi
            y = _reduce_refl(acc_lo ^ _shl64(mid), acc_hi ^ _shr64(mid))
            off += 64

        while off + 16 <= length:
            y = _gf_mul_refl(_load_refl128(data.unsafe_offset(off)) ^ y, self.hn)
            off += 16

        if off < length:
            var block = Array[UInt8, 16](fill=0)
            for i in range(length - off):
                block[i] = data[unsafe_offset=off + i]
            y = _gf_mul_refl(_load_refl128(block.unsafe_ptr()) ^ y, self.hn)

        self.y_lo = y[0]
        self.y_hi = y[1]

    @always_inline
    def _update_soft(mut self, data: Pointer[mut=_, UInt8, _, address_space=_], length: Int
    ):
        var off = 0
        while off < length:
            var block = Array[UInt8, 16](fill=0)
            var n = length - off
            if n > 16:
                n = 16
            for i in range(n):
                block[i] = data[unsafe_offset=off + i]
            self.y_hi ^= load_64be(block.unsafe_ptr(), 0)
            self.y_lo ^= load_64be(block.unsafe_ptr(), 8)
            self._mul_y_by_h_soft()
            off += 16

    @always_inline
    def update_lengths(mut self, aad_bits: UInt64, text_bits: UInt64):
        self.y_hi ^= aad_bits
        self.y_lo ^= text_bits
        self._mul_y_by_h()


@always_inline
def _encrypt_block(
    rk: Pointer[mut=_, UInt32, _, address_space=_], rounds: Int,
    src: Pointer[mut=_, UInt8, _, address_space=_], dst: Pointer[mut=True, UInt8, _, address_space=_]
):
    for i in range(16):
        dst[unsafe_offset=i] = src[unsafe_offset=i]
    comptime if has_x86_aes_ni() or has_arm_crypto():
        aes_encrypt(dst, rk, rounds)
    else:
        cpu_aes_ct_encrypt(dst, rk.unsafe_mut_cast[True](), rounds)


def _derive_j0(
    h_hi: UInt64, h_lo: UInt64,
    iv: Span[UInt8, ...], mut j0: Array[UInt8, 16]
):
    if len(iv) == 12:
        for i in range(12):
            j0[i] = iv[i]
        j0[12] = 0
        j0[13] = 0
        j0[14] = 0
        j0[15] = 1
        return
    var gh = _GHash(h_hi, h_lo)
    gh.update(iv.unsafe_ptr(), len(iv))
    gh.update_lengths(UInt64(0), UInt64(len(iv)) * 8)
    store_64be(j0.unsafe_ptr(), 0, gh.y_hi)
    store_64be(j0.unsafe_ptr(), 8, gh.y_lo)
    gh.wipe()


def _gctr_tail(
    rk: Pointer[mut=_, UInt32, _, address_space=_],
    rounds: Int,
    j0: Array[UInt8, 16],
    full_blocks: Int,
    input_ptr: Pointer[mut=_, UInt8, _, address_space=_],
    output_ptr: Pointer[mut=True, UInt8, _, address_space=_],
    rem: Int,
):
    if rem <= 0:
        return
    var ctr = Array[UInt8, 16](fill=0)
    var ks = Array[UInt8, 16](fill=0)
    _write_gcm_counter(ctr.unsafe_ptr(), j0.unsafe_ptr(), full_blocks)
    _encrypt_block(rk, rounds, ctr.unsafe_ptr(), ks.unsafe_ptr())
    var off = full_blocks * 16
    for i in range(rem):
        output_ptr[unsafe_offset=off + i] = input_ptr[unsafe_offset=off + i] ^ ks[i]
    volatile_wipe(ks.unsafe_ptr(), 16)


def _gcm_encrypt_keyed(
    rk: Pointer[mut=_, UInt32, _, address_space=_], rounds: Int,
    mut gh: _GHash,
    iv: Span[UInt8, ...], aad: Span[UInt8, ...],
    input_ptr: Pointer[mut=_, UInt8, _, address_space=_],
    output_ptr: Pointer[mut=True, UInt8, _, address_space=_],
    length: Int,
    mut tag: Array[UInt8, 16],
):
    var j0 = Array[UInt8, 16](fill=0)
    _derive_j0(gh.h_hi, gh.h_lo, iv, j0)

    if len(aad) > 0:
        gh.update(aad.unsafe_ptr(), len(aad))

    var full_blocks = length // 16
    var rem = length - full_blocks * 16
    var fused = False
    comptime if has_x86_aes_ni() and has_x86_pclmul():
        if rounds == 10:
            _x86_gcm_encrypt_fused[10](input_ptr, output_ptr, rk, full_blocks, j0.unsafe_ptr(), gh)
        elif rounds == 12:
            _x86_gcm_encrypt_fused[12](input_ptr, output_ptr, rk, full_blocks, j0.unsafe_ptr(), gh)
        else:
            _x86_gcm_encrypt_fused[14](input_ptr, output_ptr, rk, full_blocks, j0.unsafe_ptr(), gh)
        fused = True
    elif has_arm_crypto():
        if rounds == 10:
            _arm_gcm_encrypt_fused[10](input_ptr, output_ptr, rk, full_blocks, j0.unsafe_ptr(), gh)
        elif rounds == 12:
            _arm_gcm_encrypt_fused[12](input_ptr, output_ptr, rk, full_blocks, j0.unsafe_ptr(), gh)
        else:
            _arm_gcm_encrypt_fused[14](input_ptr, output_ptr, rk, full_blocks, j0.unsafe_ptr(), gh)
        fused = True

    if not fused:
        aes_gcm_ctr_kernel(input_ptr, output_ptr, rk, full_blocks, j0.unsafe_ptr(), rounds)

    _gctr_tail(rk, rounds, j0, full_blocks, input_ptr, output_ptr, rem)

    if fused:
        if rem > 0:
            gh.update(output_ptr.unsafe_offset(full_blocks * 16), rem)
    else:
        gh.update(output_ptr, length)

    gh.update_lengths(UInt64(len(aad)) * 8, UInt64(length) * 8)

    var ek_j0 = Array[UInt8, 16](fill=0)
    _encrypt_block(rk, rounds, j0.unsafe_ptr(), ek_j0.unsafe_ptr())
    var t_hi = gh.y_hi ^ load_64be(ek_j0.unsafe_ptr(), 0)
    var t_lo = gh.y_lo ^ load_64be(ek_j0.unsafe_ptr(), 8)
    store_64be(tag.unsafe_ptr(), 0, t_hi)
    store_64be(tag.unsafe_ptr(), 8, t_lo)
    volatile_wipe(ek_j0.unsafe_ptr(), 16)


struct AESGCMContext(Copyable):
    """Cache the AES schedule and GHASH powers for repeated operations with one key."""
    var _rk: Array[UInt32, 60]
    var _rounds: Int
    var _gh0: _GHash

    def __init__(out self, key: Span[UInt8, ...]) raises:
        if not _valid_gcm_key(key):
            raise Error("invalid key size")
        self._rounds = 10 if len(key) == 16 else (12 if len(key) == 24 else 14)
        self._rk = Array[UInt32, 60](fill=0)

        var key_buf = Array[UInt8, 32](fill=0)
        for i in range(len(key)):
            key_buf[i] = key[i]
        if len(key) == 16:
            expand_key_128_into(key_buf.unsafe_ptr(), self._rk.unsafe_ptr())
        elif len(key) == 24:
            expand_key_192_into(key_buf.unsafe_ptr(), self._rk.unsafe_ptr())
        else:
            expand_key_256_into(key_buf.unsafe_ptr(), self._rk.unsafe_ptr())
        volatile_wipe(key_buf.unsafe_ptr(), 32)

        var zero_block = Array[UInt8, 16](fill=0)
        var h_block = Array[UInt8, 16](fill=0)
        _encrypt_block(self._rk.unsafe_ptr(), self._rounds, zero_block.unsafe_ptr(), h_block.unsafe_ptr())
        self._gh0 = _GHash(
            load_64be(h_block.unsafe_ptr(), 0), load_64be(h_block.unsafe_ptr(), 8)
        )
        volatile_wipe(h_block.unsafe_ptr(), 16)

    def __deinit__(deinit self):
        volatile_wipe(self._rk.unsafe_ptr(), 60)
        self._gh0.wipe()

    def encrypt_into(
        self, iv: Span[UInt8, ...], plaintext: Span[UInt8, ...], aad: Span[UInt8, ...],
        ciphertext: Span[mut=True, UInt8, ...], tag: Span[mut=True, UInt8, ...]
    ) raises:
        if len(iv) == 0:
            raise Error("invalid iv size")
        var n = len(plaintext)
        if n > _GCM_MAX_INPUT_BYTES:
            raise Error("plaintext too long for AES-GCM")
        if len(ciphertext) < n:
            raise Error("AES-GCM ciphertext output is too small")
        if len(tag) < 16:
            raise Error("AES-GCM tag output is too small")
        var computed_tag = Array[UInt8, 16](fill=0)
        var gh = self._gh0.copy()

        try:
            _gcm_encrypt_keyed(
                self._rk.unsafe_ptr(), self._rounds, gh, iv, aad,
                plaintext.unsafe_ptr(), ciphertext.unsafe_ptr(), n, computed_tag,
            )
            for i in range(16):
                tag[i] = computed_tag[i]
        finally:
            gh.wipe()
            volatile_wipe(computed_tag.unsafe_ptr(), 16)

    def encrypt(
        self, iv: Span[UInt8, ...], plaintext: Span[UInt8, ...], aad: Span[UInt8, ...]
    ) raises -> Tuple[List[UInt8], List[UInt8]]:
        var n = len(plaintext)
        var ciphertext = List[UInt8](unsafe_uninit_length=n)
        var tag = List[UInt8](unsafe_uninit_length=16)
        self.encrypt_into(
            iv, plaintext, aad, Span[mut=True, UInt8, ...](ciphertext),
            Span[mut=True, UInt8, ...](tag)
        )
        return (ciphertext^, tag^)

    def decrypt_into(
        self, iv: Span[UInt8, ...], ciphertext: Span[UInt8, ...], aad: Span[UInt8, ...],
        tag: Span[UInt8, ...], plaintext: Span[mut=True, UInt8, ...]
    ) raises -> Bool:
        if len(iv) == 0:
            raise Error("invalid iv size")
        if len(tag) != 16:
            return False
        var n = len(ciphertext)
        if n > _GCM_MAX_INPUT_BYTES:
            raise Error("ciphertext too long for AES-GCM")
        if len(plaintext) < n:
            raise Error("AES-GCM plaintext output is too small")
        var computed_tag = Array[UInt8, 16](fill=0)
        var j0 = Array[UInt8, 16](fill=0)
        var ek_j0 = Array[UInt8, 16](fill=0)
        var gh = self._gh0.copy()

        try:
            # Verify GHASH tag BEFORE decrypting (NIST SP 800-38D sec. 7.2) so
            # unauthenticated plaintext is never released and in-place decryption
            # (ciphertext == plaintext) hashes the ciphertext safely.
            _derive_j0(gh.h_hi, gh.h_lo, iv, j0)
            if len(aad) > 0:
                gh.update(aad.unsafe_ptr(), len(aad))
            if n > 0:
                gh.update(ciphertext.unsafe_ptr(), n)
            gh.update_lengths(UInt64(len(aad)) * 8, UInt64(n) * 8)

            _encrypt_block(self._rk.unsafe_ptr(), self._rounds, j0.unsafe_ptr(), ek_j0.unsafe_ptr())
            var t_hi = gh.y_hi ^ load_64be(ek_j0.unsafe_ptr(), 0)
            var t_lo = gh.y_lo ^ load_64be(ek_j0.unsafe_ptr(), 8)
            store_64be(computed_tag.unsafe_ptr(), 0, t_hi)
            store_64be(computed_tag.unsafe_ptr(), 8, t_lo)

            if not ct_equal_16(Span[UInt8, ...](computed_tag), tag):
                return False

            var full_blocks = n // 16
            var rem = n - full_blocks * 16
            if full_blocks > 0:
                aes_gcm_ctr_kernel(
                    ciphertext.unsafe_ptr(), plaintext.unsafe_ptr(),
                    self._rk.unsafe_ptr(), full_blocks, j0.unsafe_ptr(), self._rounds,
                )
            _gctr_tail(
                self._rk.unsafe_ptr(), self._rounds, j0, full_blocks,
                ciphertext.unsafe_ptr(), plaintext.unsafe_ptr(), rem,
            )
            return True
        finally:
            gh.wipe()
            volatile_wipe(ek_j0.unsafe_ptr(), 16)
            volatile_wipe(computed_tag.unsafe_ptr(), 16)

    def decrypt(
        self, iv: Span[UInt8, ...], ciphertext: Span[UInt8, ...],
        aad: Span[UInt8, ...], tag: Span[UInt8, ...]
    ) raises -> Tuple[List[UInt8], Bool]:
        if len(tag) != 16:
            raise Error("invalid tag size")
        var n = len(ciphertext)
        var plaintext = List[UInt8](unsafe_uninit_length=n)
        if not self.decrypt_into(
            iv, ciphertext, aad, tag, Span[mut=True, UInt8, ...](plaintext)
        ):
            return (List[UInt8](), False)
        return (plaintext^, True)


def _valid_gcm_key(key: Span[UInt8, ...]) -> Bool:
    return len(key) == 16 or len(key) == 24 or len(key) == 32


def aes_gcm_encrypt(
    key: Span[UInt8, ...], iv: Span[UInt8, ...],
    plaintext: Span[UInt8, ...], aad: Span[UInt8, ...]
) raises -> Tuple[List[UInt8], List[UInt8]]:
    """Encrypt and authenticate, returning (ciphertext, tag) (NIST SP 800-38D, sec. 7.1)."""
    var ctx = AESGCMContext(key)
    return ctx.encrypt(iv, plaintext, aad)


def aes_gcm_decrypt(
    key: Span[UInt8, ...], iv: Span[UInt8, ...],
    ciphertext: Span[UInt8, ...], aad: Span[UInt8, ...], tag: Span[UInt8, ...]
) raises -> Tuple[List[UInt8], Bool]:
    """Authenticate and decrypt, returning (plaintext, valid); failure returns empty plaintext
    (NIST SP 800-38D, sec. 7.2).
    """
    var ctx = AESGCMContext(key)
    return ctx.decrypt(iv, ciphertext, aad, tag)
