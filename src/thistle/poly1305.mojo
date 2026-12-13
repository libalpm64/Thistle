"""Poly1305 one-time authenticator (RFC 8439, sec. 2.5)."""

from std.memory import Pointer
from std.collections import Array
from std.os import abort
from std.sys import simd_width_of
from std.utils import StaticTuple
from .utils import volatile_wipe, ct_mask_u64

# Masks for the 44/44/42-bit representation modulo 2^130 - 5.
comptime _M44: UInt64 = 0xFFFFFFFFFFF
comptime _M42: UInt64 = 0x3FFFFFFFFFF
comptime _V4 = SIMD[DType.uint64, 4]
comptime _M26 = _V4(0x3FFFFFF)
comptime _M32 = _V4(0xFFFFFFFF)


@always_inline
def _mul32_v4(a: _V4, b: _V4) -> _V4:
    """32x32->64 SIMD multiply (lowers to single AVX2 vpmuludq / NEON umull)."""
    return (a & _M32) * (b & _M32)


@always_inline
def _load4_r26(p: Pointer[mut=False, UInt8, _, address_space=_]) -> Tuple[_V4, _V4, _V4, _V4, _V4]:
    var v0 = p.unsafe_offset(0).unsafe_bitcast[UInt64]().unsafe_load[width=4, alignment=1]()
    var v1 = p.unsafe_offset(32).unsafe_bitcast[UInt64]().unsafe_load[width=4, alignment=1]()
    var lo = v0.shuffle[0, 2, 4, 6](v1)
    var hi = v0.shuffle[1, 3, 5, 7](v1)
    var m0 = lo & _M26
    var m1 = (lo >> 26) & _M26
    var m2 = ((lo >> 52) | (hi << 12)) & _M26
    var m3 = (hi >> 14) & _M26
    var m4 = (hi >> 40) | _V4(UInt64(1) << 24)
    return Tuple(m0, m1, m2, m3, m4)


@always_inline
def _limbs44_to_26(h0_in: UInt64, h1_in: UInt64, h2_in: UInt64) -> StaticTuple[UInt64, 5]:
    var h0 = h0_in
    var h1 = h1_in
    var h2 = h2_in
    var c = h1 >> 44; h1 &= _M44; h2 += c
    c = h2 >> 42; h2 &= _M42; h0 += c * 5
    c = h0 >> 44; h0 &= _M44; h1 += c
    c = h1 >> 44; h1 &= _M44; h2 += c
    var b0 = h0 & 0x3FFFFFF
    var b1 = ((h0 >> 26) | (h1 << 18)) & 0x3FFFFFF
    var b2 = (h1 >> 8) & 0x3FFFFFF
    var t3 = (h1 >> 34) + ((h2 & 0xFFFF) << 10)
    var b3 = t3 & 0x3FFFFFF
    var b4 = (h2 >> 16) + (t3 >> 26)
    return StaticTuple[UInt64, 5](b0, b1, b2, b3, b4)


@no_inline
def _poly1305_simd4_run(
    mut h0: _V4, mut h1: _V4, mut h2: _V4, mut h3: _V4, mut h4: _V4,
    r0: _V4, r1: _V4, r2: _V4, r3: _V4, r4: _V4,
    s1: _V4, s2: _V4, s3: _V4, s4: _V4,
    p: Pointer[mut=False, UInt8, _, address_space=_],
    count: Int,
):
    var cur = p
    for _ in range(count):
        var m = _load4_r26(cur)
        var d0 = _mul32_v4(h0, r0) + _mul32_v4(h1, s4) + _mul32_v4(h2, s3) + _mul32_v4(h3, s2) + _mul32_v4(h4, s1)
        var d1 = _mul32_v4(h0, r1) + _mul32_v4(h1, r0) + _mul32_v4(h2, s4) + _mul32_v4(h3, s3) + _mul32_v4(h4, s2)
        var d2 = _mul32_v4(h0, r2) + _mul32_v4(h1, r1) + _mul32_v4(h2, r0) + _mul32_v4(h3, s4) + _mul32_v4(h4, s3)
        var d3 = _mul32_v4(h0, r3) + _mul32_v4(h1, r2) + _mul32_v4(h2, r1) + _mul32_v4(h3, r0) + _mul32_v4(h4, s4)
        var d4 = _mul32_v4(h0, r4) + _mul32_v4(h1, r3) + _mul32_v4(h2, r2) + _mul32_v4(h3, r1) + _mul32_v4(h4, r0)
        var c = d0 >> 26; h0 = (d0 & _M26) + m[0]; d1 += c
        c = d1 >> 26; h1 = (d1 & _M26) + m[1]; d2 += c
        c = d2 >> 26; h2 = (d2 & _M26) + m[2]; d3 += c
        c = d3 >> 26; h3 = (d3 & _M26) + m[3]; d4 += c
        c = d4 >> 26; h4 = (d4 & _M26) + m[4]; h0 += c + (c << 2)
        c = h0 >> 26; h0 &= _M26; h1 += c
        cur = cur.unsafe_offset(64)


@always_inline
def _le64(ptr: Pointer[mut=False, UInt8, _, address_space=_], offset: Int) -> UInt64:
    return (ptr.unsafe_offset(offset)).unsafe_bitcast[UInt64]().unsafe_load[width=1, alignment=1]()


struct _RPower(ImplicitlyCopyable):
    var r0: UInt64
    var r1: UInt64
    var r2: UInt64
    var s1: UInt64
    var s2: UInt64

    @always_inline
    def __init__(out self, r0: UInt64, r1: UInt64, r2: UInt64):
        self.r0 = r0
        self.r1 = r1
        self.r2 = r2
        self.s1 = r1 * 20
        self.s2 = r2 * 20

    @always_inline
    def wipe(mut self):
        Pointer(to=self.r0).unsafe_store[volatile=True](0, UInt64(0))
        Pointer(to=self.r1).unsafe_store[volatile=True](0, UInt64(0))
        Pointer(to=self.r2).unsafe_store[volatile=True](0, UInt64(0))
        Pointer(to=self.s1).unsafe_store[volatile=True](0, UInt64(0))
        Pointer(to=self.s2).unsafe_store[volatile=True](0, UInt64(0))


@always_inline
def _mul_acc(
    h0: UInt64,
    h1: UInt64,
    h2: UInt64,
    r: _RPower,
    mut d0: UInt128,
    mut d1: UInt128,
    mut d2: UInt128,
):
    d0 += UInt128(h0) * UInt128(r.r0) + UInt128(h1) * UInt128(r.s2) + UInt128(h2) * UInt128(r.s1)
    d1 += UInt128(h0) * UInt128(r.r1) + UInt128(h1) * UInt128(r.r0) + UInt128(h2) * UInt128(r.s2)
    d2 += UInt128(h0) * UInt128(r.r2) + UInt128(h1) * UInt128(r.r1) + UInt128(h2) * UInt128(r.r0)


@always_inline
def _reduce(mut h0: UInt64, mut h1: UInt64, mut h2: UInt64, d0: UInt128, d1: UInt128, d2: UInt128):
    var c = d0 >> 44
    h0 = d0.cast[DType.uint64]() & _M44
    var e1 = d1 + c
    c = e1 >> 44
    h1 = e1.cast[DType.uint64]() & _M44
    var e2 = d2 + c
    c = e2 >> 42
    h2 = e2.cast[DType.uint64]() & _M42
    h0 += c.cast[DType.uint64]() * 5
    var c64 = h0 >> 44
    h0 &= _M44
    h1 += c64


@always_inline
def _limbs_at(
    ptr: Pointer[mut=False, UInt8, _, address_space=_], offset: Int, hibit: UInt64
) -> SIMD[DType.uint64, 4]:
    var t0 = _le64(ptr, offset)
    var t1 = _le64(ptr, offset + 8)
    return SIMD[DType.uint64, 4](
        t0 & _M44, ((t0 >> 44) | (t1 << 20)) & _M44, ((t1 >> 24) & _M42) | hibit, 0
    )


@always_inline
def _mul_block_acc(
    ptr: Pointer[mut=False, UInt8, _, address_space=_], offset: Int, r: _RPower,
    mut d0: UInt128, mut d1: UInt128, mut d2: UInt128
):
    var m = _limbs_at(ptr, offset, UInt64(1) << 40)
    _mul_acc(m[0], m[1], m[2], r, d0, d1, d2)


struct Poly1305:
    """Use a fresh 32-byte key for each message. You can retry with a larger output
    buffer until you finish the tag or wipe the state.
    """

    var r: _RPower
    var r2: _RPower
    var r3: _RPower
    var r4: _RPower
    var r5: _RPower
    var r6: _RPower
    var r7: _RPower
    var r8: _RPower
    var pad0: UInt64
    var pad1: UInt64
    var h0: UInt64
    var h1: UInt64
    var h2: UInt64
    var buf: Array[UInt8, 16]
    var buf_len: Int
    var powers4_ready: Bool
    var powers8_ready: Bool
    var finalized: Bool

    def __init__(out self, key: Span[UInt8, ...]) raises:
        if len(key) != 32:
            raise Error("Poly1305 key must be 32 bytes")
        var kp = key.unsafe_ptr()
        var t0 = _le64(kp, 0)
        var t1 = _le64(kp, 8)
        self.r = _RPower(
            t0 & 0xFFC0FFFFFFF,
            ((t0 >> 44) | (t1 << 20)) & 0xFFFFFC0FFFF,
            (t1 >> 24) & 0x00FFFFFFC0F,
        )
        self.pad0 = _le64(kp, 16)
        self.pad1 = _le64(kp, 24)
        self.h0 = 0
        self.h1 = 0
        self.h2 = 0
        self.buf = Array[UInt8, 16](fill=0)
        self.buf_len = 0
        var zero_r = _RPower(0, 0, 0)
        self.r2 = zero_r
        self.r3 = zero_r
        self.r4 = zero_r
        self.r5 = zero_r
        self.r6 = zero_r
        self.r7 = zero_r
        self.r8 = zero_r
        self.powers4_ready = False
        self.powers8_ready = False
        self.finalized = False

    def __deinit__(deinit self):
        self.wipe()

    @no_inline
    def _make_powers4(mut self):
        self.r2 = Poly1305._rmul(self.r, self.r)
        self.r3 = Poly1305._rmul(self.r2, self.r)
        self.r4 = Poly1305._rmul(self.r2, self.r2)
        self.powers4_ready = True

    @no_inline
    def _make_powers8(mut self):
        if not self.powers4_ready:
            self._make_powers4()
        self.r5 = Poly1305._rmul(self.r4, self.r)
        self.r6 = Poly1305._rmul(self.r4, self.r2)
        self.r7 = Poly1305._rmul(self.r4, self.r3)
        self.r8 = Poly1305._rmul(self.r4, self.r4)
        self.powers8_ready = True

    @staticmethod
    def _rmul(a: _RPower, b: _RPower) -> _RPower:
        var d0 = UInt128(0)
        var d1 = UInt128(0)
        var d2 = UInt128(0)
        _mul_acc(a.r0, a.r1, a.r2, b, d0, d1, d2)
        var x0: UInt64 = 0
        var x1: UInt64 = 0
        var x2: UInt64 = 0
        _reduce(x0, x1, x2, d0, d1, d2)
        var c = x1 >> 44
        x1 &= _M44
        x2 += c
        c = x2 >> 42
        x2 &= _M42
        x0 += c * 5
        c = x0 >> 44
        x0 &= _M44
        x1 += c
        return _RPower(x0, x1, x2)

    @always_inline
    def _block(mut self, t0: UInt64, t1: UInt64, hibit: UInt64):
        self.h0 += t0 & _M44
        self.h1 += ((t0 >> 44) | (t1 << 20)) & _M44
        self.h2 += ((t1 >> 24) & _M42) | hibit
        var d0 = UInt128(0)
        var d1 = UInt128(0)
        var d2 = UInt128(0)
        _mul_acc(self.h0, self.h1, self.h2, self.r, d0, d1, d2)
        _reduce(self.h0, self.h1, self.h2, d0, d1, d2)

    @no_inline
    def _blocks8(mut self, ptr: Pointer[mut=False, UInt8, _, address_space=_], count8: Int):
        var h0 = self.h0
        var h1 = self.h1
        var h2 = self.h2
        var p = ptr
        for _ in range(count8):
            var d0 = UInt128(0)
            var d1 = UInt128(0)
            var d2 = UInt128(0)

            var m = _limbs_at(p, 0, UInt64(1) << 40)
            _mul_acc(h0 + m[0], h1 + m[1], h2 + m[2], self.r8, d0, d1, d2)
            _mul_block_acc(p, 16, self.r7, d0, d1, d2)
            _mul_block_acc(p, 32, self.r6, d0, d1, d2)
            _mul_block_acc(p, 48, self.r5, d0, d1, d2)
            _mul_block_acc(p, 64, self.r4, d0, d1, d2)
            _mul_block_acc(p, 80, self.r3, d0, d1, d2)
            _mul_block_acc(p, 96, self.r2, d0, d1, d2)
            _mul_block_acc(p, 112, self.r, d0, d1, d2)
            _reduce(h0, h1, h2, d0, d1, d2)
            p = p.unsafe_offset(128)
        self.h0 = h0
        self.h1 = h1
        self.h2 = h2

    @no_inline
    def _blocks4(mut self, ptr: Pointer[mut=False, UInt8, _, address_space=_], count4: Int):
        var h0 = self.h0
        var h1 = self.h1
        var h2 = self.h2
        var p = ptr
        for _ in range(count4):
            var d0 = UInt128(0)
            var d1 = UInt128(0)
            var d2 = UInt128(0)
            var m0 = _limbs_at(p, 0, UInt64(1) << 40)
            _mul_acc(h0 + m0[0], h1 + m0[1], h2 + m0[2], self.r4, d0, d1, d2)
            _mul_block_acc(p, 16, self.r3, d0, d1, d2)
            _mul_block_acc(p, 32, self.r2, d0, d1, d2)
            _mul_block_acc(p, 48, self.r, d0, d1, d2)
            _reduce(h0, h1, h2, d0, d1, d2)
            p = p.unsafe_offset(64)
        self.h0 = h0
        self.h1 = h1
        self.h2 = h2

    @no_inline
    def _blocks4_simd(mut self, ptr: Pointer[mut=False, UInt8, _, address_space=_], groups4: Int):
        """Process four 16-byte blocks at a time, one per SIMD lane."""
        var r4_26 = _limbs44_to_26(self.r4.r0, self.r4.r1, self.r4.r2)
        var r0 = _V4(r4_26[0]); var r1 = _V4(r4_26[1]); var r2 = _V4(r4_26[2])
        var r3 = _V4(r4_26[3]); var r4 = _V4(r4_26[4])
        var s1 = r1 + (r1 << 2); var s2 = r2 + (r2 << 2)
        var s3 = r3 + (r3 << 2); var s4 = r4 + (r4 << 2)

        var init = _load4_r26(ptr)
        var h_init = _limbs44_to_26(self.h0, self.h1, self.h2)
        var h0 = init[0]; var h1 = init[1]; var h2 = init[2]; var h3 = init[3]; var h4 = init[4]
        h0[0] += h_init[0]; h1[0] += h_init[1]; h2[0] += h_init[2]
        h3[0] += h_init[3]; h4[0] += h_init[4]

        if groups4 > 1:
            _poly1305_simd4_run(
                h0, h1, h2, h3, h4, r0, r1, r2, r3, r4, s1, s2, s3, s4,
                ptr.unsafe_offset(64), groups4 - 1,
            )

        # Normalize carries before converting the 4 lanes back to 44/44/42-bit and folding.
        var c = h0 >> 26; h0 &= _M26; h1 += c
        c = h1 >> 26; h1 &= _M26; h2 += c
        c = h2 >> 26; h2 &= _M26; h3 += c
        c = h3 >> 26; h3 &= _M26; h4 += c
        c = h4 >> 26; h4 &= _M26; h0 += c + (c << 2)
        c = h0 >> 26; h0 &= _M26; h1 += c

        var d0 = UInt128(0)
        var d1 = UInt128(0)
        var d2 = UInt128(0)
        comptime for lane in range(4):
            var l0 = h0[lane] + ((h1[lane] & 0x3FFFF) << 26)
            var l1 = (h1[lane] >> 18) + (h2[lane] << 8) + ((h3[lane] & 0x3FF) << 34)
            var l2 = (h3[lane] >> 10) + (h4[lane] << 16)
            comptime if lane == 0:
                _mul_acc(l0, l1, l2, self.r4, d0, d1, d2)
            elif lane == 1:
                _mul_acc(l0, l1, l2, self.r3, d0, d1, d2)
            elif lane == 2:
                _mul_acc(l0, l1, l2, self.r2, d0, d1, d2)
            else:
                _mul_acc(l0, l1, l2, self.r, d0, d1, d2)
        _reduce(self.h0, self.h1, self.h2, d0, d1, d2)

    def update(mut self, data: Span[UInt8, ...]):
        if self.finalized:
            abort("Poly1305 context is already finalized or wiped")
        var input_len = len(data)
        if input_len == 0:
            return
        var input_ptr = data.unsafe_ptr()
        var offset = 0

        if self.buf_len > 0:
            while self.buf_len < 16 and offset < input_len:
                self.buf[self.buf_len] = input_ptr[unsafe_offset=offset]
                self.buf_len += 1
                offset += 1
            if self.buf_len == 16:
                var bp = self.buf.unsafe_ptr()
                self._block(_le64(bp, 0), _le64(bp, 8), UInt64(1) << 40)
                self.buf_len = 0

        comptime if simd_width_of[DType.uint64]() >= 4:
            var groups4 = (input_len - offset) >> 6
            if groups4 >= 2:
                if not self.powers4_ready:
                    self._make_powers4()
                self._blocks4_simd(input_ptr.unsafe_offset(offset), groups4)
                offset += groups4 << 6
        else:
            var groups8 = (input_len - offset) >> 7
            if groups8 > 0:
                if not self.powers8_ready:
                    self._make_powers8()
                self._blocks8(input_ptr.unsafe_offset(offset), groups8)
                offset += groups8 << 7

            var groups4 = (input_len - offset) >> 6
            if groups4 > 0 and (self.powers4_ready or groups4 > 1):
                if not self.powers4_ready:
                    self._make_powers4()
                self._blocks4(input_ptr.unsafe_offset(offset), groups4)
                offset += groups4 << 6

        while offset + 16 <= input_len:
            self._block(_le64(input_ptr, offset), _le64(input_ptr, offset + 8), UInt64(1) << 40)
            offset += 16

        while offset < input_len:
            self.buf[self.buf_len] = input_ptr[unsafe_offset=offset]
            self.buf_len += 1
            offset += 1

    def _update_padded(mut self, data: Span[UInt8, ...]):
        """Start at a block boundary. The tag covers both the data and its zero padding."""
        if self.finalized or self.buf_len != 0:
            abort("Poly1305 padded update requires active block-aligned state")
        var n = len(data)
        var full = n & ~15
        if full != 0:
            self.update(data[:full])
        var rem = n - full
        if rem == 0:
            return
        var p = data.unsafe_ptr().unsafe_offset(full)
        var lo = UInt64(0)
        var hi = UInt64(0)
        if rem >= 8:
            lo = _le64(p, 0)
            for i in range(rem - 8):
                hi |= UInt64(p[unsafe_offset=8 + i]) << UInt64(i * 8)
        else:
            for i in range(rem):
                lo |= UInt64(p[unsafe_offset=i]) << UInt64(i * 8)
        self._block(lo, hi, UInt64(1) << 40)

    @always_inline
    def _update_aead_lengths(mut self, aad_len: Int, text_len: Int):
        """Finish the tag input with the two little-endian lengths (RFC 8439)."""
        if self.finalized or self.buf_len != 0:
            abort("Poly1305 AEAD lengths require active block-aligned state")
        self._block(UInt64(aad_len), UInt64(text_len), UInt64(1) << 40)

    def _finalize_into_unchecked(mut self, output: Pointer[mut=True, UInt8, _, address_space=_]):
        if self.buf_len > 0:
            self.buf[self.buf_len] = 1
            for j in range(self.buf_len + 1, 16):
                self.buf[j] = 0
            var bp = self.buf.unsafe_ptr()
            self._block(_le64(bp, 0), _le64(bp, 8), 0)

        var h0 = self.h0
        var h1 = self.h1
        var h2 = self.h2
        var c = h1 >> 44
        h1 &= _M44
        h2 += c
        c = h2 >> 42
        h2 &= _M42
        h0 += c * 5
        c = h0 >> 44
        h0 &= _M44
        h1 += c
        c = h1 >> 44
        h1 &= _M44
        h2 += c
        c = h2 >> 42
        h2 &= _M42
        h0 += c * 5
        c = h0 >> 44
        h0 &= _M44
        h1 += c

        var g0 = h0 + 5
        c = g0 >> 44
        g0 &= _M44
        var g1 = h1 + c
        c = g1 >> 44
        g1 &= _M44
        var g2 = (h2 + c) - (UInt64(1) << 42)

        var mask = ct_mask_u64(g2 >> 63)
        g0 = (g0 & ~mask) | (h0 & mask)
        g1 = (g1 & ~mask) | (h1 & mask)
        g2 = (g2 & ~mask) | (h2 & mask)

        var t0 = self.pad0
        var t1 = self.pad1
        var f0 = UInt128(g0) + UInt128(t0 & _M44)
        var f1 = UInt128(g1) + UInt128(((t0 >> 44) | (t1 << 20)) & _M44) + (f0 >> 44)
        var f2 = UInt128(g2) + UInt128((t1 >> 24) & _M42) + (f1 >> 44)
        h0 = f0.cast[DType.uint64]() & _M44
        h1 = f1.cast[DType.uint64]() & _M44
        h2 = f2.cast[DType.uint64]() & _M42

        var o0 = h0 | (h1 << 44)
        var o1 = (h1 >> 20) | (h2 << 24)
        output.unsafe_bitcast[UInt64]().unsafe_store[alignment=1](0, o0)
        (output.unsafe_offset(8)).unsafe_bitcast[UInt64]().unsafe_store[alignment=1](0, o1)
        self.wipe()

    def finalize_into(mut self, output: Span[mut=True, UInt8, ...]) raises:
        if self.finalized:
            raise Error("Poly1305 context is already finalized or wiped")
        if len(output) < 16:
            raise Error("Poly1305 output needs at least 16 writable bytes")
        self._finalize_into_unchecked(output.unsafe_ptr())

    def wipe(mut self):
        self.r.wipe()
        if self.powers4_ready:
            self.r2.wipe()
            self.r3.wipe()
            self.r4.wipe()
        if self.powers8_ready:
            self.r5.wipe()
            self.r6.wipe()
            self.r7.wipe()
            self.r8.wipe()
        Pointer(to=self.h0).unsafe_store[volatile=True](0, UInt64(0))
        Pointer(to=self.h1).unsafe_store[volatile=True](0, UInt64(0))
        Pointer(to=self.h2).unsafe_store[volatile=True](0, UInt64(0))
        Pointer(to=self.pad0).unsafe_store[volatile=True](0, UInt64(0))
        Pointer(to=self.pad1).unsafe_store[volatile=True](0, UInt64(0))
        volatile_wipe(self.buf.unsafe_ptr(), 16)
        self.buf_len = 0
        self.powers4_ready = False
        self.powers8_ready = False
        self.finalized = True


def poly1305_mac(
    key: Span[UInt8, ...], message: Span[UInt8, ...], output: Span[mut=True, UInt8, ...]
) raises:
    """Write a 16-byte tag. Use a fresh 32-byte key for each message (RFC 8439)."""
    if len(output) < 16:
        raise Error("Poly1305 output needs at least 16 writable bytes")
    var p = Poly1305(key)
    p.update(message)
    p.finalize_into(output)
