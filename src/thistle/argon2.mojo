"""Argon2id (RFC 9106), with PHC password-string helpers."""

from std.base64 import b64encode, b64decode
from std.bit import rotate_bits_left
from std.collections import List
from std.memory import Layout, Pointer, alloc, unsafe_memcpy, unsafe_memset_zero
from max.algorithm import parallelize
from .blake2b import Blake2b
from .random import random_bytes
from .utils import StackBuffer, bytes_to_hex, volatile_wipe

comptime MASK32 = 0xFFFFFFFF


@always_inline
def zero_buffer(ptr: Pointer[mut=True, UInt8, _, address_space=_], len: Int):
    var i = 0
    while i + 16 <= len:
        ptr.unsafe_store[width=16, volatile=True](
            i, SIMD[DType.uint8, 16](0)
        )
        i += 16
    while i < len:
        ptr.unsafe_store[volatile=True](i, UInt8(0))
        i += 1


@always_inline
def zero_buffer_u64(ptr: Pointer[mut=True, UInt64, _, address_space=_], len: Int):
    var i = 0
    while i + 8 <= len:
        ptr.unsafe_store[width=8, volatile=True](
            i, SIMD[DType.uint64, 8](0)
        )
        i += 8
    while i < len:
        ptr.unsafe_store[volatile=True](i, UInt64(0))
        i += 1


@always_inline
def zero_and_free(ptr: Pointer[mut=True, UInt8, _, address_space=_], len: Int):
    zero_buffer(ptr, len)
    ptr.unsafe_free()


@always_inline
def zero_and_free_u64(ptr: Pointer[mut=True, UInt64, _, address_space=_], len: Int):
    zero_buffer_u64(ptr, len)
    ptr.unsafe_free()


@always_inline
def gb(
    a: SIMD[DType.uint64, 4],
    b: SIMD[DType.uint64, 4],
    c: SIMD[DType.uint64, 4],
    d: SIMD[DType.uint64, 4],
) -> Tuple[SIMD[DType.uint64, 4], SIMD[DType.uint64, 4], SIMD[DType.uint64, 4], SIMD[DType.uint64, 4]]:
    """Apply four independent BlaMka G functions in parallel."""
    var mask = SIMD[DType.uint64, 4](MASK32)
    var a_new = a + b + (((a & mask) * (b & mask)) << UInt64(1))
    var d_new = rotate_bits_left[shift=32](d ^ a_new)
    var c_new = c + d_new + (((c & mask) * (d_new & mask)) << UInt64(1))
    var b_new = rotate_bits_left[shift=40](b ^ c_new)
    a_new = a_new + b_new + (((a_new & mask) * (b_new & mask)) << UInt64(1))
    d_new = rotate_bits_left[shift=48](d_new ^ a_new)
    c_new = c_new + d_new + (((c_new & mask) * (d_new & mask)) << UInt64(1))
    b_new = rotate_bits_left[shift=1](b_new ^ c_new)
    return (a_new, b_new, c_new, d_new)


@always_inline
def _p_round(
    a: SIMD[DType.uint64, 4],
    b: SIMD[DType.uint64, 4],
    c: SIMD[DType.uint64, 4],
    d: SIMD[DType.uint64, 4],
) -> Tuple[SIMD[DType.uint64, 4], SIMD[DType.uint64, 4], SIMD[DType.uint64, 4], SIMD[DType.uint64, 4]]:
    # First mix four columns in parallel, then rotate lanes to line up the four diagonals.
    var aa, bb, cc, dd = gb(a, b, c, d)
    var b_diag = SIMD[DType.uint64, 4](bb[1], bb[2], bb[3], bb[0])
    var c_diag = SIMD[DType.uint64, 4](cc[2], cc[3], cc[0], cc[1])
    var d_diag = SIMD[DType.uint64, 4](dd[3], dd[0], dd[1], dd[2])
    aa, b_diag, c_diag, d_diag = gb(aa, b_diag, c_diag, d_diag)
    return (
        aa,
        SIMD[DType.uint64, 4](b_diag[3], b_diag[0], b_diag[1], b_diag[2]),
        SIMD[DType.uint64, 4](c_diag[2], c_diag[3], c_diag[0], c_diag[1]),
        SIMD[DType.uint64, 4](d_diag[1], d_diag[2], d_diag[3], d_diag[0]),
    )


@always_inline
def _p_row(base: Int, v: Pointer[mut=True, UInt64, _, address_space=_]):
    var a = v.unsafe_load[width=4](base + 0)
    var b = v.unsafe_load[width=4](base + 4)
    var c = v.unsafe_load[width=4](base + 8)
    var d = v.unsafe_load[width=4](base + 12)
    a, b, c, d = _p_round(a, b, c, d)
    v.unsafe_store[width=4](base + 0, a)
    v.unsafe_store[width=4](base + 4, b)
    v.unsafe_store[width=4](base + 8, c)
    v.unsafe_store[width=4](base + 12, d)



struct MemoryPool:
    """Pair of compression scratch buffers; owned storage is wiped on destruction, while
    borrowed storage remains the caller's responsibility.
    """
    var block_buffer: Pointer[UInt64, MutUntrackedOrigin]
    var temp_buffer: Pointer[UInt64, MutUntrackedOrigin]
    var buffer_size: Int
    var _owns_buffers: Bool

    def __init__(out self, size: Int):
        self.buffer_size = size
        self._owns_buffers = True
        self.block_buffer = alloc(Layout[UInt64](count=size)).unsafe_leak()
        self.temp_buffer = alloc(Layout[UInt64](count=size)).unsafe_leak()

    def __init__(out self, block: Pointer[UInt64, MutUntrackedOrigin], temp: Pointer[UInt64, MutUntrackedOrigin]):
        self.buffer_size = 128
        self._owns_buffers = False
        self.block_buffer = block
        self.temp_buffer = temp

    def __deinit__(deinit self):
        if self._owns_buffers:
            zero_and_free_u64(self.block_buffer, self.buffer_size)
            zero_and_free_u64(self.temp_buffer, self.buffer_size)

    @always_inline
    def get_block(self) -> Pointer[UInt64, MutUntrackedOrigin]:
        return self.block_buffer

    @always_inline
    def get_temp(self) -> Pointer[UInt64, MutUntrackedOrigin]:
        return self.temp_buffer


@always_inline
def compression_g_with_pool(
    out_ptr: Pointer[mut=True, UInt64, _, address_space=_],
    x_ptr: Pointer[mut=False, UInt64, _, address_space=_],
    y_ptr: Pointer[mut=False, UInt64, _, address_space=_],
    with_xor: Bool,
    pool: MemoryPool
):
    """Compress two 1-KiB blocks. with_xor also folds in the prior destination for passes after
    the first (RFC 9106, secs. 3.2 and 3.5).
    """
    var block = pool.get_block()
    var block_xy = pool.get_temp()

    if with_xor:
        for i in range(0, 128, 4):
            var val = x_ptr.unsafe_load[width=4](i) ^ y_ptr.unsafe_load[width=4](i)
            block.unsafe_store[width=4](i, val)
            block_xy.unsafe_store[width=4](
                i, val ^ out_ptr.unsafe_load[width=4](i)
            )
    else:
        for i in range(0, 128, 4):
            var val = x_ptr.unsafe_load[width=4](i) ^ y_ptr.unsafe_load[width=4](i)
            block.unsafe_store[width=4](i, val)
            block_xy.unsafe_store[width=4](i, val)

    for i in range(8):
        # Apply the permutation to eight contiguous 16-word rows.
        var base = i * 16
        _p_row(base, block)

    # Gather paired columns into 16-word rows for the second permutation pass.
    for col in range(8):
        var v0 = block[unsafe_offset=col * 2 + 0]
        var v1 = block[unsafe_offset=col * 2 + 1]
        var v2 = block[unsafe_offset=col * 2 + 16]
        var v3 = block[unsafe_offset=col * 2 + 17]
        var v4 = block[unsafe_offset=col * 2 + 32]
        var v5 = block[unsafe_offset=col * 2 + 33]
        var v6 = block[unsafe_offset=col * 2 + 48]
        var v7 = block[unsafe_offset=col * 2 + 49]
        var v8 = block[unsafe_offset=col * 2 + 64]
        var v9 = block[unsafe_offset=col * 2 + 65]
        var v10 = block[unsafe_offset=col * 2 + 80]
        var v11 = block[unsafe_offset=col * 2 + 81]
        var v12 = block[unsafe_offset=col * 2 + 96]
        var v13 = block[unsafe_offset=col * 2 + 97]
        var v14 = block[unsafe_offset=col * 2 + 112]
        var v15 = block[unsafe_offset=col * 2 + 113]

        var a = SIMD[DType.uint64, 4](v0, v1, v2, v3)
        var b = SIMD[DType.uint64, 4](v4, v5, v6, v7)
        var c = SIMD[DType.uint64, 4](v8, v9, v10, v11)
        var d = SIMD[DType.uint64, 4](v12, v13, v14, v15)
        a, b, c, d = _p_round(a, b, c, d)
        v0, v1, v2, v3 = a[0], a[1], a[2], a[3]
        v4, v5, v6, v7 = b[0], b[1], b[2], b[3]
        v8, v9, v10, v11 = c[0], c[1], c[2], c[3]
        v12, v13, v14, v15 = d[0], d[1], d[2], d[3]

        block[unsafe_offset=col * 2 + 0] = v0
        block[unsafe_offset=col * 2 + 1] = v1
        block[unsafe_offset=col * 2 + 16] = v2
        block[unsafe_offset=col * 2 + 17] = v3
        block[unsafe_offset=col * 2 + 32] = v4
        block[unsafe_offset=col * 2 + 33] = v5
        block[unsafe_offset=col * 2 + 48] = v6
        block[unsafe_offset=col * 2 + 49] = v7
        block[unsafe_offset=col * 2 + 64] = v8
        block[unsafe_offset=col * 2 + 65] = v9
        block[unsafe_offset=col * 2 + 80] = v10
        block[unsafe_offset=col * 2 + 81] = v11
        block[unsafe_offset=col * 2 + 96] = v12
        block[unsafe_offset=col * 2 + 97] = v13
        block[unsafe_offset=col * 2 + 112] = v14
        block[unsafe_offset=col * 2 + 113] = v15

    for i in range(0, 128, 4):
        out_ptr.unsafe_store[width=4](
            i, block.unsafe_load[width=4](i) ^ block_xy.unsafe_load[width=4](i)
        )


@always_inline
def store_le32(ptr: Pointer[mut=True, UInt8, _, address_space=_], offset: Int, val: Int):
    ptr[unsafe_offset=offset + 0] = UInt8(val & 0xFF)
    ptr[unsafe_offset=offset + 1] = UInt8((val >> 8) & 0xFF)
    ptr[unsafe_offset=offset + 2] = UInt8((val >> 16) & 0xFF)
    ptr[unsafe_offset=offset + 3] = UInt8((val >> 24) & 0xFF)


@always_inline
def _h0_update_u32(
    mut ctx: Blake2b,
    value: Int,
    scratch: Pointer[mut=True, UInt8, _, address_space=_],
):
    store_le32(scratch, 0, value)
    ctx.update(Span[UInt8, ...](unsafe_ptr=scratch, length=4))


@always_inline
def _h0_update_field(
    mut ctx: Blake2b,
    data: Span[UInt8, ...],
    scratch: Pointer[mut=True, UInt8, _, address_space=_],
):
    """Append LE32(length) and the input bytes to H0 (RFC 9106, sec. 3.2, step 1)."""
    _h0_update_u32(ctx, len(data), scratch)
    ctx.update(data)


def variable_length_hash_into(
    t_len: Int, input: Span[UInt8, ...], output: Span[mut=True, UInt8, ...]
) raises:
    """Write H′ with the requested length prefixed as LE32 (RFC 9106, sec. 3.3)."""
    # Outputs up to 64 bytes use one BLAKE2b invocation with that digest length (RFC 9106, sec.
    # 3.3).
    if t_len < 1:
        raise Error("Argon2 variable-length hash output must not be empty")
    if t_len > len(output):
        raise Error("Argon2 variable-length hash output exceeds destination")
    if t_len >= (1 << 32):
        raise Error("Argon2 variable-length hash output must fit in 32 bits")

    var out_ptr = output.unsafe_ptr()

    if t_len <= 64:
        var le_buf = StackBuffer[UInt8, 4](fill=0)
        try:
            var ctx = Blake2b(t_len)
            store_le32(le_buf.ptr(), 0, t_len)
            ctx.update(Span[UInt8, ...](unsafe_ptr=le_buf.ptr(), length=4))
            ctx.update(input)
            ctx.finalize_into(output)
        finally:
            zero_buffer(le_buf.ptr(), 4)
        return

    var le_buf = StackBuffer[UInt8, 4](fill=0)
    var r = (t_len + 31) // 32 - 2
    var v_buf = StackBuffer[UInt8, 64](fill=0)
    try:
        var ctx1 = Blake2b(64)
        store_le32(le_buf.ptr(), 0, t_len)
        ctx1.update(Span[UInt8, ...](unsafe_ptr=le_buf.ptr(), length=4))
        ctx1.update(input)
        ctx1.finalize_into(
            Span[mut=True, UInt8, ...](unsafe_ptr=v_buf.ptr(), length=64)
        )

        var out_offset = 0
        # Emit 32-byte prefixes of chained digests, then a final digest sized to the remainder (RFC
        # 9106, sec. 3.3).
        for _ in range(r - 1):
            for j in range(32):
                out_ptr[unsafe_offset=out_offset + j] = v_buf.ptr()[unsafe_offset=j]
            out_offset += 32

            var ctx = Blake2b(64)
            ctx.update(Span[UInt8, ...](unsafe_ptr=v_buf.ptr(), length=64))
            ctx.finalize_into(
                Span[mut=True, UInt8, ...](unsafe_ptr=v_buf.ptr(), length=64)
            )

        for j in range(32):
            out_ptr[unsafe_offset=out_offset + j] = v_buf.ptr()[unsafe_offset=j]
        out_offset += 32

        var last_len = t_len - 32 * r
        var ctx_last = Blake2b(last_len)
        ctx_last.update(Span[UInt8, ...](unsafe_ptr=v_buf.ptr(), length=64))
        ctx_last.finalize_into(
            Span[mut=True, UInt8, ...](
                unsafe_ptr=out_ptr.unsafe_offset(out_offset), length=last_len
            )
        )
    finally:
        zero_buffer(v_buf.ptr(), 64)
        zero_buffer(le_buf.ptr(), 4)


def variable_length_hash(t_len: Int, input: Span[UInt8, ...]) raises -> List[UInt8]:
    """Return H′ in an owned list of the requested length (RFC 9106, sec. 3.3)."""
    if t_len < 1:
        raise Error("Argon2 variable-length hash output must not be empty")
    if t_len >= (1 << 32):
        raise Error("Argon2 variable-length hash output must fit in 32 bits")
    var result = List[UInt8](unsafe_uninit_length=t_len)
    variable_length_hash_into(
        t_len,
        input,
        Span[mut=True, UInt8, ...](result)
    )
    return result^


@always_inline
def _argon2_process_lane(
    scratch: Pointer[mut=True, UInt64, _],
    memory: Pointer[mut=True, UInt64, _],
    lane: Int,
    pass_index: Int,
    slice_idx: Int,
    seg_start: Int,
    seg_end: Int,
    segment_length: Int,
    lane_length: Int,
    m_prime_blocks: Int,
    iterations: Int,
    type_code: Int,
    parallelism: Int
):
    """Fill one lane segment. Argon2id uses independent addresses in the first two slices of pass
    zero; later segments derive addresses from the previous block (RFC 9106, sec. 3.4.1.3).
    """
    # Each lane uses a private slice of the hash-owned scratch region.
    var lane_scratch = scratch.unsafe_offset(lane * 768).unsafe_origin_cast[MutUntrackedOrigin]()
    var addressing_block = lane_scratch
    var address_input = lane_scratch.unsafe_offset(128)
    var zero_block = lane_scratch.unsafe_offset(256)
    var address_tmp = lane_scratch.unsafe_offset(384)
    var pool = MemoryPool(
        lane_scratch.unsafe_offset(512).unsafe_origin_cast[MutUntrackedOrigin](),
        lane_scratch.unsafe_offset(640).unsafe_origin_cast[MutUntrackedOrigin]()
    )
    var has_addressing_block = False
    if pass_index == 0 and slice_idx < 2:
        zero_buffer_u64(zero_block, 128)

    for index in range(seg_start, seg_end):
        if pass_index == 0 and index < 2:
            continue
        var prev_index = index - 1 if index > 0 else lane_length - 1
        var data_independent = pass_index == 0 and slice_idx < 2

        var j1: UInt32
        var j2: UInt32

        if data_independent:
            var seg_offset = index % segment_length
            if not has_addressing_block or (
                seg_offset % 128 == 0
            ):
                zero_buffer_u64(address_input, 128)
                address_input[unsafe_offset=0] = UInt64(pass_index)
                address_input[unsafe_offset=1] = UInt64(lane)
                address_input[unsafe_offset=2] = UInt64(slice_idx)
                address_input[unsafe_offset=3] = UInt64(m_prime_blocks)
                address_input[unsafe_offset=4] = UInt64(iterations)
                address_input[unsafe_offset=5] = UInt64(type_code)
                address_input[unsafe_offset=6] = UInt64((seg_offset // 128) + 1)

                compression_g_with_pool(address_tmp, zero_block, address_input, False, pool)
                compression_g_with_pool(addressing_block, zero_block, address_tmp, False, pool)
                has_addressing_block = True

            var pseudo_random = addressing_block[unsafe_offset=seg_offset % 128]
            j1 = UInt32(pseudo_random & 0xFFFFFFFF)
            j2 = UInt32(pseudo_random >> 32)
        else:
            var previous_word = memory[
                unsafe_offset=lane * lane_length * 128 + prev_index * 128
            ]
            j1 = UInt32(previous_word & 0xFFFFFFFF)
            j2 = UInt32(previous_word >> 32)

        var ref_lane = Int(j2) % parallelism
        if pass_index == 0 and slice_idx == 0:
            ref_lane = lane

        var window_size: Int
        if pass_index == 0:
            if slice_idx == 0:
                window_size = index
            elif ref_lane == lane:
                window_size = slice_idx * segment_length + (
                    index % segment_length
                )
            else:
                window_size = slice_idx * segment_length
        else:
            if ref_lane == lane:
                window_size = lane_length
                    - segment_length
                    + (index % segment_length)
            else:
                window_size = lane_length - segment_length

        if ref_lane == lane:
            window_size -= 1
        elif (index % segment_length) == 0:
            window_size -= 1

        var ref_index: Int
        if window_size <= 0:
            ref_index = 0
        else:
            var x = (UInt64(j1) * UInt64(j1)) >> 32
            var y = (UInt64(window_size) * x) >> 32
            var zz = UInt64(window_size) - 1 - y
            var start_pos = 0
            if pass_index > 0:
                start_pos = (
                    (slice_idx + 1) % 4
                ) * segment_length
            ref_index = (start_pos + Int(zz)) % lane_length

        var previous_block = memory.unsafe_offset(
            lane * lane_length * 128 + prev_index * 128
        )
        var reference_block = memory.unsafe_offset(
            ref_lane * lane_length * 128 + ref_index * 128
        )
        var current_block = memory.unsafe_offset(
            lane * lane_length * 128 + index * 128
        )

        compression_g_with_pool(
            current_block,
            previous_block.unsafe_origin_cast[MutAnyOrigin](),
            reference_block.unsafe_origin_cast[MutAnyOrigin](),
            pass_index > 0,
            pool
        )

    # The hash owner wipes and frees the scratch region on every exit path.


def _validate_params(parallelism: Int, tag_length: Int, memory_size_kb: Int, iterations: Int, version: Int
) raises:
    # Parameter bounds (RFC 9106, sec. 3.1).
    if parallelism < 1 or parallelism >= (1 << 24):
        raise Error("Argon2 parallelism must be in [1, 2^24)")
    if tag_length < 4 or tag_length >= (1 << 32):
        raise Error("Argon2 tag length must be in [4, 2^32)")
    if memory_size_kb < 8 * parallelism or memory_size_kb >= (1 << 32):
        raise Error("Argon2 memory must be in [8*parallelism, 2^32) KiB")
    if iterations < 1 or iterations >= (1 << 32):
        raise Error("Argon2 iterations must be in [1, 2^32)")
    if version != 0x13:
        raise Error("Argon2 version must be 0x13")


struct Argon2id:
    """Argon2id parameters, salt, and optional secret/associated data for repeated hashing."""
    var parallelism: Int
    var tag_length: Int
    var memory_size_kb: Int
    var iterations: Int
    var version: Int
    var type_code: Int
    var salt: List[UInt8]
    var secret: List[UInt8]
    var ad: List[UInt8]

    def __deinit__(deinit self):
        var secret_ptr = self.secret.unsafe_ptr()
        for i in range(len(self.secret)):
            secret_ptr.unsafe_store[volatile=True](i, UInt8(0))

    def __init__(
        out self,
        salt: Span[UInt8, ...],
        parallelism: Int = 4,
        tag_length: Int = 32,
        memory_size_kb: Int = 65536,
        iterations: Int = 3,
        version: Int = 0x13
    ) raises:
        _validate_params(parallelism, tag_length, memory_size_kb, iterations, version)
        self.parallelism = parallelism
        self.tag_length = tag_length
        self.memory_size_kb = memory_size_kb
        self.iterations = iterations
        self.version = version
        self.type_code = 2
        self.salt = List[UInt8](capacity=len(salt))
        for i in range(len(salt)):
            self.salt.append(salt[i])
        self.secret = List[UInt8]()
        self.ad = List[UInt8]()

    def __init__(
        out self,
        salt: Span[UInt8, ...],
        secret: Span[UInt8, ...],
        ad: Span[UInt8, ...],
        parallelism: Int = 4,
        tag_length: Int = 32,
        memory_size_kb: Int = 65536,
        iterations: Int = 3,
        version: Int = 0x13
    ) raises:
        _validate_params(parallelism, tag_length, memory_size_kb, iterations, version)
        self.parallelism = parallelism
        self.tag_length = tag_length
        self.memory_size_kb = memory_size_kb
        self.iterations = iterations
        self.version = version
        self.type_code = 2
        self.salt = List[UInt8](capacity=len(salt))
        for i in range(len(salt)):
            self.salt.append(salt[i])
        self.secret = List[UInt8](capacity=len(secret))
        for i in range(len(secret)):
            self.secret.append(secret[i])
        self.ad = List[UInt8](capacity=len(ad))
        for i in range(len(ad)):
            self.ad.append(ad[i])

    def hash(self, password: Span[UInt8, ...]) raises -> List[UInt8]:
        """Derive a tag using the configured Argon2id costs and salt; wipe working memory on
        exit.
        """
        if (
            len(password) >= (1 << 32)
            or len(self.salt) >= (1 << 32)
            or len(self.secret) >= (1 << 32)
            or len(self.ad) >= (1 << 32)
        ):
            raise Error("Argon2 input lengths must fit in 32 bits")

        # Stack buffers hold password-derived state for the full hash operation.
        # The enclosing finally wipes them on every exit path.
        var word_bytes = StackBuffer[UInt8, 4](fill=0)
        var h0_buf = StackBuffer[UInt8, 64](fill=0)
        var initial_block_input = StackBuffer[UInt8, 72](fill=0)
        var initial_block_bytes = StackBuffer[UInt8, 1024](fill=0)
        var final_block = StackBuffer[UInt64, 128](fill=0)
        var final_bytes = StackBuffer[UInt8, 1024](fill=0)
        try:
            # H0 binds parameters and length-prefixed inputs (RFC 9106, sec. 3.2, step 1).
            var h0_ctx = Blake2b(64)
            _h0_update_u32(h0_ctx, self.parallelism, word_bytes.ptr())
            _h0_update_u32(h0_ctx, self.tag_length, word_bytes.ptr())
            _h0_update_u32(h0_ctx, self.memory_size_kb, word_bytes.ptr())
            _h0_update_u32(h0_ctx, self.iterations, word_bytes.ptr())
            _h0_update_u32(h0_ctx, self.version, word_bytes.ptr())
            _h0_update_u32(h0_ctx, self.type_code, word_bytes.ptr())
            _h0_update_field(h0_ctx, password, word_bytes.ptr())
            _h0_update_field(h0_ctx, Span[UInt8, ...](self.salt), word_bytes.ptr())
            _h0_update_field(h0_ctx, Span[UInt8, ...](self.secret), word_bytes.ptr())
            _h0_update_field(h0_ctx, Span[UInt8, ...](self.ad), word_bytes.ptr())
            h0_ctx.finalize_into(Span[mut=True, UInt8, ...](unsafe_ptr=h0_buf.ptr(), length=64))

            var memory_blocks = (
                4 * self.parallelism * (self.memory_size_kb // (4 * self.parallelism))
            )
            if memory_blocks < 8 * self.parallelism:
                memory_blocks = 8 * self.parallelism
            var lane_length = memory_blocks // self.parallelism
            var segment_length = lane_length // 4

            var memory = alloc(Layout[UInt64](count=memory_blocks * 128)).unsafe_leak()
            try:
                var scratch = alloc(Layout[UInt64](count=self.parallelism * 768)).unsafe_leak()
                try:
                    # Seed each lane with H′(H0 || LE32(block) || LE32(lane)) for blocks 0 and 1 (RFC
                    # 9106, sec. 3.2, steps 3-4).
                    unsafe_memcpy(dest=initial_block_input.ptr(), src=h0_buf.ptr(), count=64)
                    for lane in range(self.parallelism):
                        for block_idx in range(2):
                            store_le32(initial_block_input.ptr(), 64, block_idx)
                            store_le32(initial_block_input.ptr(), 68, lane)
                            variable_length_hash_into(
                                1024,
                                Span[UInt8, ...](unsafe_ptr=initial_block_input.ptr(), length=72),
                                Span[mut=True, UInt8, ...](
                                    unsafe_ptr=initial_block_bytes.ptr(), length=1024
                                ),
                            )
                            for k in range(128):
                                var word = (
                                    initial_block_bytes.ptr()
                                    .unsafe_offset(k * 8)
                                    .unsafe_bitcast[UInt64]()
                                    .unsafe_load[width=1, alignment=1]()
                                )
                                memory[
                                    unsafe_offset=lane * lane_length * 128 + block_idx * 128 + k
                                ] = word
                            zero_buffer(initial_block_bytes.ptr(), 1024)

                    var iterations = self.iterations
                    var type_code = self.type_code
                    var parallelism = self.parallelism

                    # Synchronize lanes at each slice boundary before cross-lane references advance (RFC
                    # 9106, sec. 3.4).
                    for pass_index in range(iterations):
                        for slice_idx in range(4):
                            var seg_start = slice_idx * segment_length
                            var seg_end = (slice_idx + 1) * segment_length

                            @always_inline
                            def process_lane(lane: Int) {
                                var scratch,
                                var memory,
                                var seg_start,
                                var seg_end,
                                var segment_length,
                                var lane_length,
                                var memory_blocks,
                                var pass_index,
                                var slice_idx,
                                var iterations,
                                var type_code,
                                var parallelism,
                            }:
                                _argon2_process_lane(
                                    scratch,
                                    memory,
                                    lane,
                                    pass_index,
                                    slice_idx,
                                    seg_start,
                                    seg_end,
                                    segment_length,
                                    lane_length,
                                    memory_blocks,
                                    iterations,
                                    type_code,
                                    parallelism,
                                )

                            if parallelism == 1:
                                process_lane(0)
                            else:
                                parallelize(process_lane, parallelism)

                    # XOR the final block of every lane, then apply H′ to produce the tag (RFC 9106,
                    # sec. 3.2, steps 7-8).
                    zero_buffer_u64(final_block.ptr(), 128)
                    for lane in range(self.parallelism):
                        var last_ptr = memory.unsafe_offset(
                            lane * lane_length * 128 + (lane_length - 1) * 128
                        )
                        for k in range(128):
                            final_block.ptr()[unsafe_offset=k] ^= last_ptr[unsafe_offset=k]

                    for k in range(128):
                        (final_bytes.ptr().unsafe_offset(k * 8)).unsafe_bitcast[UInt64]().unsafe_store[
                            alignment=1
                        ](0, final_block.ptr()[unsafe_offset=k])
                    return variable_length_hash(
                        self.tag_length,
                        Span[UInt8, ...](unsafe_ptr=final_bytes.ptr(), length=1024),
                    )
                finally:
                    zero_and_free_u64(scratch, self.parallelism * 768)
            finally:
                zero_and_free_u64(memory, memory_blocks * 128)
        finally:
            zero_buffer(word_bytes.ptr(), 4)
            zero_buffer(h0_buf.ptr(), 64)
            zero_buffer(initial_block_input.ptr(), 72)
            zero_buffer(initial_block_bytes.ptr(), 1024)
            zero_buffer_u64(final_block.ptr(), 128)
            zero_buffer(final_bytes.ptr(), 1024)


def argon2id_hash_string(password: String, salt: String) raises -> String:
    """Return a hexadecimal Argon2id tag using the supplied salt and default costs."""
    var password_bytes = password.as_bytes()
    var salt_bytes = salt.as_bytes()
    var ctx = Argon2id(salt_bytes)
    var digest = ctx.hash(password_bytes)
    return bytes_to_hex(digest)


def _phc_base64(data: Span[mut=False, UInt8, _]) -> String:
    # PHC base64 omits trailing padding.
    var encoded = b64encode(data)
    return String(encoded[byte=:(len(data) * 8 + 5) // 6])


def _phc_decode(text: String) raises -> List[UInt8]:
    # Require canonical unpadded base64 by decoding and checking the re-encoding.
    var padded = text
    while padded.byte_length() % 4 != 0:
        padded += "="
    var decoded = b64decode(padded)
    if _phc_base64(Span[UInt8](decoded)) != text:
        raise Error("Noncanonical PHC base64")
    return decoded^


def _phc_cost(text: String, name: String, maximum: Int) raises -> Int:
    var bytes = text.as_bytes()
    if len(bytes) < 3 or String(text[byte=:2]) != name or bytes[2] == 48:
        raise Error("Invalid PHC parameter")
    var value = 0
    for i in range(2, len(bytes)):
        var digit = Int(bytes[i]) - 48
        if digit < 0 or digit > 9 or value > (maximum - digit) // 10:
            raise Error("PHC parameter exceeds verification limits")
        value = value * 10 + digit
    if value < 1 or value > maximum:
        raise Error("Invalid PHC parameter")
    return value


def argon2id_hash_password(
    password: String, *, memory_size_kb: Int = 65536, iterations: Int = 3, parallelism: Int = 4
) raises -> String:
    """Return an Argon2id PHC string containing the costs, a fresh 16-byte salt, and a 32-byte
    tag.
    """
    var salt = random_bytes(16)
    var ctx = Argon2id(
        Span[UInt8](salt),
        parallelism=parallelism,
        tag_length=32,
        memory_size_kb=memory_size_kb,
        iterations=iterations,
    )
    var digest = ctx.hash(password.as_bytes())
    try:
        return (
            "$argon2id$v=19$m=" + String(memory_size_kb)
            + ",t=" + String(iterations)
            + ",p=" + String(parallelism)
            + "$" + _phc_base64(Span[UInt8](salt))
            + "$" + _phc_base64(Span[UInt8](digest))
        )
    finally:
        volatile_wipe(digest.unsafe_ptr(), len(digest))


def argon2id_verify_password(
    password: String,
    encoded: String,
    *,
    max_memory_size_kb: Int = 262144,
    max_iterations: Int = 10,
    max_parallelism: Int = 16,
) raises -> Bool:
    """Verify an Argon2id PHC hash within the supplied memory, iteration, and lane limits."""
    # Validate parameter bounds before using attacker-controlled hashing costs.
    if (
        encoded.byte_length() > 512
        or max_memory_size_kb < 8
        or max_iterations < 1
        or max_parallelism < 1
    ):
        return False
    var salt = List[UInt8]()
    var expected = List[UInt8]()
    var memory_size_kb: Int
    var iterations: Int
    var parallelism: Int
    try:
        var fields = encoded.split("$")
        if (
            len(fields) != 6
            or String(fields[0]) != ""
            or String(fields[1]) != "argon2id"
            or String(fields[2]) != "v=19"
        ):
            return False
        var costs = String(fields[3]).split(",")
        if len(costs) != 3:
            return False
        memory_size_kb = _phc_cost(String(costs[0]), "m=", max_memory_size_kb)
        iterations = _phc_cost(String(costs[1]), "t=", max_iterations)
        parallelism = _phc_cost(
            String(costs[2]), "p=", min(max_parallelism, memory_size_kb // 8)
        )
        salt = _phc_decode(String(fields[4]))
        expected = _phc_decode(String(fields[5]))
        if len(salt) < 8 or len(salt) > 64 or len(expected) < 16 or len(expected) > 64:
            return False
    except:
        return False
    var ctx = Argon2id(
        Span[UInt8](salt),
        parallelism=parallelism,
        tag_length=len(expected),
        memory_size_kb=memory_size_kb,
        iterations=iterations,
    )
    var actual = ctx.hash(password.as_bytes())
    try:
        # Scan the entire tag with volatile loads; do not exit on the first mismatch.
        var diff = UInt8(0)
        for i in range(len(expected)):
            diff |= actual.unsafe_ptr().unsafe_load[volatile=True](i) ^ expected[i]
        return diff == 0
    finally:
        volatile_wipe(actual.unsafe_ptr(), len(actual))
