"""SHA-3 and SHAKE sponge functions (FIPS 202)."""

from std.bit import rotate_bits_left
from std.builtin.dtype import DType
from std.simd import SIMD
from std.collections import List
from std.memory import Pointer, unsafe_memcpy, unsafe_memset_zero
from std.os import abort
from std.sys import llvm_intrinsic, CompilationTarget, simd_width_of
from std.utils import StaticTuple
from .utils import StackBuffer, bytes_to_hex, string_to_bytes

# Round constants for the 24 rounds of Keccak-f[1600] (FIPS 202, sec. 3.2.5).
comptime KECCAK_RC = StaticTuple[UInt64, 24](
    0x0000000000000001, 0x0000000000008082,
    0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088,
    0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B,
    0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080,
    0x0000000080000001, 0x8000000080008008
)


@always_inline
def rotl64[n: Int](x: UInt64) -> UInt64:
    return rotate_bits_left[n](x)


comptime _U64x2 = SIMD[DType.uint64, 2]

comptime _has_sha3_ext = (
    CompilationTarget.has_neon()
    and not CompilationTarget.is_x86()
    and CompilationTarget._has_feature["sha3"]()
)


@always_inline
def _eor3(a: _U64x2, b: _U64x2, c: _U64x2) -> _U64x2:
    return llvm_intrinsic["llvm.aarch64.crypto.eor3u", _U64x2, has_side_effect=False](a, b, c)


@always_inline
def _rax1(a: _U64x2, b: _U64x2) -> _U64x2:
    return llvm_intrinsic["llvm.aarch64.crypto.rax1", _U64x2, has_side_effect=False](a, b)


@always_inline
def _xar[r: Int](a: _U64x2, b: _U64x2) -> _U64x2:
    return llvm_intrinsic["llvm.aarch64.crypto.xar", _U64x2, has_side_effect=False](a, b, Int64(64 - r))


@always_inline
def _bcax(a: _U64x2, b: _U64x2, c: _U64x2) -> _U64x2:
    return llvm_intrinsic["llvm.aarch64.crypto.bcaxu", _U64x2, has_side_effect=False](a, b, c)


def _keccak_f1600_hw(state: Pointer[mut=True, UInt64, _, address_space=_]):
    var a0 = _U64x2(state[unsafe_offset=0], 0)
    var a1 = _U64x2(state[unsafe_offset=1], 0)
    var a2 = _U64x2(state[unsafe_offset=2], 0)
    var a3 = _U64x2(state[unsafe_offset=3], 0)
    var a4 = _U64x2(state[unsafe_offset=4], 0)
    var a5 = _U64x2(state[unsafe_offset=5], 0)
    var a6 = _U64x2(state[unsafe_offset=6], 0)
    var a7 = _U64x2(state[unsafe_offset=7], 0)
    var a8 = _U64x2(state[unsafe_offset=8], 0)
    var a9 = _U64x2(state[unsafe_offset=9], 0)
    var a10 = _U64x2(state[unsafe_offset=10], 0)
    var a11 = _U64x2(state[unsafe_offset=11], 0)
    var a12 = _U64x2(state[unsafe_offset=12], 0)
    var a13 = _U64x2(state[unsafe_offset=13], 0)
    var a14 = _U64x2(state[unsafe_offset=14], 0)
    var a15 = _U64x2(state[unsafe_offset=15], 0)
    var a16 = _U64x2(state[unsafe_offset=16], 0)
    var a17 = _U64x2(state[unsafe_offset=17], 0)
    var a18 = _U64x2(state[unsafe_offset=18], 0)
    var a19 = _U64x2(state[unsafe_offset=19], 0)
    var a20 = _U64x2(state[unsafe_offset=20], 0)
    var a21 = _U64x2(state[unsafe_offset=21], 0)
    var a22 = _U64x2(state[unsafe_offset=22], 0)
    var a23 = _U64x2(state[unsafe_offset=23], 0)
    var a24 = _U64x2(state[unsafe_offset=24], 0)

    comptime for round in range(24):
        var c0 = _eor3(a0, a5, _eor3(a10, a15, a20))
        var c1 = _eor3(a1, a6, _eor3(a11, a16, a21))
        var c2 = _eor3(a2, a7, _eor3(a12, a17, a22))
        var c3 = _eor3(a3, a8, _eor3(a13, a18, a23))
        var c4 = _eor3(a4, a9, _eor3(a14, a19, a24))

        var d0 = _rax1(c4, c1)
        var d1 = _rax1(c0, c2)
        var d2 = _rax1(c1, c3)
        var d3 = _rax1(c2, c4)
        var d4 = _rax1(c3, c0)

        # Fuse theta XOR, rho rotation, and pi permutation into one XAR per lane.
        var b0 = a0 ^ d0
        var b1 = _xar[44](a6, d1)
        var b2 = _xar[43](a12, d2)
        var b3 = _xar[21](a18, d3)
        var b4 = _xar[14](a24, d4)
        var b5 = _xar[28](a3, d3)
        var b6 = _xar[20](a9, d4)
        var b7 = _xar[3](a10, d0)
        var b8 = _xar[45](a16, d1)
        var b9 = _xar[61](a22, d2)
        var b10 = _xar[1](a1, d1)
        var b11 = _xar[6](a7, d2)
        var b12 = _xar[25](a13, d3)
        var b13 = _xar[8](a19, d4)
        var b14 = _xar[18](a20, d0)
        var b15 = _xar[27](a4, d4)
        var b16 = _xar[36](a5, d0)
        var b17 = _xar[10](a11, d1)
        var b18 = _xar[15](a17, d2)
        var b19 = _xar[56](a23, d3)
        var b20 = _xar[62](a2, d2)
        var b21 = _xar[55](a8, d3)
        var b22 = _xar[39](a14, d4)
        var b23 = _xar[41](a15, d0)
        var b24 = _xar[2](a21, d1)

        a0 = _bcax(b0, b2, b1) ^ _U64x2(KECCAK_RC[round], 0)
        a1 = _bcax(b1, b3, b2)
        a2 = _bcax(b2, b4, b3)
        a3 = _bcax(b3, b0, b4)
        a4 = _bcax(b4, b1, b0)
        a5 = _bcax(b5, b7, b6)
        a6 = _bcax(b6, b8, b7)
        a7 = _bcax(b7, b9, b8)
        a8 = _bcax(b8, b5, b9)
        a9 = _bcax(b9, b6, b5)
        a10 = _bcax(b10, b12, b11)
        a11 = _bcax(b11, b13, b12)
        a12 = _bcax(b12, b14, b13)
        a13 = _bcax(b13, b10, b14)
        a14 = _bcax(b14, b11, b10)
        a15 = _bcax(b15, b17, b16)
        a16 = _bcax(b16, b18, b17)
        a17 = _bcax(b17, b19, b18)
        a18 = _bcax(b18, b15, b19)
        a19 = _bcax(b19, b16, b15)
        a20 = _bcax(b20, b22, b21)
        a21 = _bcax(b21, b23, b22)
        a22 = _bcax(b22, b24, b23)
        a23 = _bcax(b23, b20, b24)
        a24 = _bcax(b24, b21, b20)

    state[unsafe_offset=0] = a0[0]
    state[unsafe_offset=1] = a1[0]
    state[unsafe_offset=2] = a2[0]
    state[unsafe_offset=3] = a3[0]
    state[unsafe_offset=4] = a4[0]
    state[unsafe_offset=5] = a5[0]
    state[unsafe_offset=6] = a6[0]
    state[unsafe_offset=7] = a7[0]
    state[unsafe_offset=8] = a8[0]
    state[unsafe_offset=9] = a9[0]
    state[unsafe_offset=10] = a10[0]
    state[unsafe_offset=11] = a11[0]
    state[unsafe_offset=12] = a12[0]
    state[unsafe_offset=13] = a13[0]
    state[unsafe_offset=14] = a14[0]
    state[unsafe_offset=15] = a15[0]
    state[unsafe_offset=16] = a16[0]
    state[unsafe_offset=17] = a17[0]
    state[unsafe_offset=18] = a18[0]
    state[unsafe_offset=19] = a19[0]
    state[unsafe_offset=20] = a20[0]
    state[unsafe_offset=21] = a21[0]
    state[unsafe_offset=22] = a22[0]
    state[unsafe_offset=23] = a23[0]
    state[unsafe_offset=24] = a24[0]


def keccak_f1600(state: Pointer[mut=True, UInt64, _, address_space=_]):
    """Apply all 24 rounds of Keccak-f[1600] to the 25-lane state (FIPS 202, sec. 3.3)."""
    comptime if _has_sha3_ext:
        _keccak_f1600_hw(state)
        return
    _keccak_f1600_scalar(state)


@no_inline
def _keccak_f1600_scalar(state: Pointer[mut=True, UInt64, _, address_space=_]):
    var a0 = state[unsafe_offset=0]
    var a1 = state[unsafe_offset=1]
    var a2 = state[unsafe_offset=2]
    var a3 = state[unsafe_offset=3]
    var a4 = state[unsafe_offset=4]
    var a5 = state[unsafe_offset=5]
    var a6 = state[unsafe_offset=6]
    var a7 = state[unsafe_offset=7]
    var a8 = state[unsafe_offset=8]
    var a9 = state[unsafe_offset=9]
    var a10 = state[unsafe_offset=10]
    var a11 = state[unsafe_offset=11]
    var a12 = state[unsafe_offset=12]
    var a13 = state[unsafe_offset=13]
    var a14 = state[unsafe_offset=14]
    var a15 = state[unsafe_offset=15]
    var a16 = state[unsafe_offset=16]
    var a17 = state[unsafe_offset=17]
    var a18 = state[unsafe_offset=18]
    var a19 = state[unsafe_offset=19]
    var a20 = state[unsafe_offset=20]
    var a21 = state[unsafe_offset=21]
    var a22 = state[unsafe_offset=22]
    var a23 = state[unsafe_offset=23]
    var a24 = state[unsafe_offset=24]

    for round in range(24):
        var c0 = a0 ^ a5 ^ a10 ^ a15 ^ a20
        var c1 = a1 ^ a6 ^ a11 ^ a16 ^ a21
        var c2 = a2 ^ a7 ^ a12 ^ a17 ^ a22
        var c3 = a3 ^ a8 ^ a13 ^ a18 ^ a23
        var c4 = a4 ^ a9 ^ a14 ^ a19 ^ a24

        var d0 = c4 ^ rotl64[1](c1)
        var d1 = c0 ^ rotl64[1](c2)
        var d2 = c1 ^ rotl64[1](c3)
        var d3 = c2 ^ rotl64[1](c4)
        var d4 = c3 ^ rotl64[1](c0)

        var b0 = a0 ^ d0
        var b1 = rotl64[44](a6 ^ d1)
        var b2 = rotl64[43](a12 ^ d2)
        var b3 = rotl64[21](a18 ^ d3)
        var b4 = rotl64[14](a24 ^ d4)
        var n0 = b0 ^ (~b1 & b2) ^ KECCAK_RC[round]
        var n1 = b1 ^ (~b2 & b3)
        var n2 = b2 ^ (~b3 & b4)
        var n3 = b3 ^ (~b4 & b0)
        var n4 = b4 ^ (~b0 & b1)

        b0 = rotl64[28](a3 ^ d3)
        b1 = rotl64[20](a9 ^ d4)
        b2 = rotl64[3](a10 ^ d0)
        b3 = rotl64[45](a16 ^ d1)
        b4 = rotl64[61](a22 ^ d2)
        var n5 = b0 ^ (~b1 & b2)
        var n6 = b1 ^ (~b2 & b3)
        var n7 = b2 ^ (~b3 & b4)
        var n8 = b3 ^ (~b4 & b0)
        var n9 = b4 ^ (~b0 & b1)

        b0 = rotl64[1](a1 ^ d1)
        b1 = rotl64[6](a7 ^ d2)
        b2 = rotl64[25](a13 ^ d3)
        b3 = rotl64[8](a19 ^ d4)
        b4 = rotl64[18](a20 ^ d0)
        var n10 = b0 ^ (~b1 & b2)
        var n11 = b1 ^ (~b2 & b3)
        var n12 = b2 ^ (~b3 & b4)
        var n13 = b3 ^ (~b4 & b0)
        var n14 = b4 ^ (~b0 & b1)

        b0 = rotl64[27](a4 ^ d4)
        b1 = rotl64[36](a5 ^ d0)
        b2 = rotl64[10](a11 ^ d1)
        b3 = rotl64[15](a17 ^ d2)
        b4 = rotl64[56](a23 ^ d3)
        var n15 = b0 ^ (~b1 & b2)
        var n16 = b1 ^ (~b2 & b3)
        var n17 = b2 ^ (~b3 & b4)
        var n18 = b3 ^ (~b4 & b0)
        var n19 = b4 ^ (~b0 & b1)

        b0 = rotl64[62](a2 ^ d2)
        b1 = rotl64[55](a8 ^ d3)
        b2 = rotl64[39](a14 ^ d4)
        b3 = rotl64[41](a15 ^ d0)
        b4 = rotl64[2](a21 ^ d1)
        var n20 = b0 ^ (~b1 & b2)
        var n21 = b1 ^ (~b2 & b3)
        var n22 = b2 ^ (~b3 & b4)
        var n23 = b3 ^ (~b4 & b0)
        var n24 = b4 ^ (~b0 & b1)

        a0 = n0; a1 = n1; a2 = n2; a3 = n3; a4 = n4
        a5 = n5; a6 = n6; a7 = n7; a8 = n8; a9 = n9
        a10 = n10; a11 = n11; a12 = n12; a13 = n13; a14 = n14
        a15 = n15; a16 = n16; a17 = n17; a18 = n18; a19 = n19
        a20 = n20; a21 = n21; a22 = n22; a23 = n23; a24 = n24

    state[unsafe_offset=0] = a0
    state[unsafe_offset=1] = a1
    state[unsafe_offset=2] = a2
    state[unsafe_offset=3] = a3
    state[unsafe_offset=4] = a4
    state[unsafe_offset=5] = a5
    state[unsafe_offset=6] = a6
    state[unsafe_offset=7] = a7
    state[unsafe_offset=8] = a8
    state[unsafe_offset=9] = a9
    state[unsafe_offset=10] = a10
    state[unsafe_offset=11] = a11
    state[unsafe_offset=12] = a12
    state[unsafe_offset=13] = a13
    state[unsafe_offset=14] = a14
    state[unsafe_offset=15] = a15
    state[unsafe_offset=16] = a16
    state[unsafe_offset=17] = a17
    state[unsafe_offset=18] = a18
    state[unsafe_offset=19] = a19
    state[unsafe_offset=20] = a20
    state[unsafe_offset=21] = a21
    state[unsafe_offset=22] = a22
    state[unsafe_offset=23] = a23
    state[unsafe_offset=24] = a24


comptime _U64x4 = SIMD[DType.uint64, 4]


@always_inline
def _rotl[n: Int](x: _U64x4) -> _U64x4:
    return (x << _U64x4(n)) | (x >> _U64x4(64 - n))


@no_inline
def keccak_f1600_x4(mut state: Array[SIMD[DType.uint64, 4], 25]):
    """Run four Keccak permutations in parallel. Each lane holds one state.

    For state j, word (x, y) lives at state[x + 5*y][j].
    """
    var a0 = state[0]
    var a1 = state[1]
    var a2 = state[2]
    var a3 = state[3]
    var a4 = state[4]
    var a5 = state[5]
    var a6 = state[6]
    var a7 = state[7]
    var a8 = state[8]
    var a9 = state[9]
    var a10 = state[10]
    var a11 = state[11]
    var a12 = state[12]
    var a13 = state[13]
    var a14 = state[14]
    var a15 = state[15]
    var a16 = state[16]
    var a17 = state[17]
    var a18 = state[18]
    var a19 = state[19]
    var a20 = state[20]
    var a21 = state[21]
    var a22 = state[22]
    var a23 = state[23]
    var a24 = state[24]

    for round in range(24):
        # Theta mixes each column with the parity of its neighbors.
        var c0 = a0 ^ a5 ^ a10 ^ a15 ^ a20
        var c1 = a1 ^ a6 ^ a11 ^ a16 ^ a21
        var c2 = a2 ^ a7 ^ a12 ^ a17 ^ a22
        var c3 = a3 ^ a8 ^ a13 ^ a18 ^ a23
        var c4 = a4 ^ a9 ^ a14 ^ a19 ^ a24
        var d0 = c4 ^ _rotl[1](c1)
        var d1 = c0 ^ _rotl[1](c2)
        var d2 = c1 ^ _rotl[1](c3)
        var d3 = c2 ^ _rotl[1](c4)
        var d4 = c3 ^ _rotl[1](c0)

        # Apply Rho, Pi and Chi one row at a time.
        var b0 = a0 ^ d0
        var b1 = _rotl[44](a6 ^ d1)
        var b2 = _rotl[43](a12 ^ d2)
        var b3 = _rotl[21](a18 ^ d3)
        var b4 = _rotl[14](a24 ^ d4)
        var n0 = b0 ^ (~b1 & b2) ^ _U64x4(KECCAK_RC[round])
        var n1 = b1 ^ (~b2 & b3)
        var n2 = b2 ^ (~b3 & b4)
        var n3 = b3 ^ (~b4 & b0)
        var n4 = b4 ^ (~b0 & b1)

        b0 = _rotl[28](a3 ^ d3)
        b1 = _rotl[20](a9 ^ d4)
        b2 = _rotl[3](a10 ^ d0)
        b3 = _rotl[45](a16 ^ d1)
        b4 = _rotl[61](a22 ^ d2)
        var n5 = b0 ^ (~b1 & b2)
        var n6 = b1 ^ (~b2 & b3)
        var n7 = b2 ^ (~b3 & b4)
        var n8 = b3 ^ (~b4 & b0)
        var n9 = b4 ^ (~b0 & b1)

        b0 = _rotl[1](a1 ^ d1)
        b1 = _rotl[6](a7 ^ d2)
        b2 = _rotl[25](a13 ^ d3)
        b3 = _rotl[8](a19 ^ d4)
        b4 = _rotl[18](a20 ^ d0)
        var n10 = b0 ^ (~b1 & b2)
        var n11 = b1 ^ (~b2 & b3)
        var n12 = b2 ^ (~b3 & b4)
        var n13 = b3 ^ (~b4 & b0)
        var n14 = b4 ^ (~b0 & b1)

        b0 = _rotl[27](a4 ^ d4)
        b1 = _rotl[36](a5 ^ d0)
        b2 = _rotl[10](a11 ^ d1)
        b3 = _rotl[15](a17 ^ d2)
        b4 = _rotl[56](a23 ^ d3)
        var n15 = b0 ^ (~b1 & b2)
        var n16 = b1 ^ (~b2 & b3)
        var n17 = b2 ^ (~b3 & b4)
        var n18 = b3 ^ (~b4 & b0)
        var n19 = b4 ^ (~b0 & b1)

        b0 = _rotl[62](a2 ^ d2)
        b1 = _rotl[55](a8 ^ d3)
        b2 = _rotl[39](a14 ^ d4)
        b3 = _rotl[41](a15 ^ d0)
        b4 = _rotl[2](a21 ^ d1)
        var n20 = b0 ^ (~b1 & b2)
        var n21 = b1 ^ (~b2 & b3)
        var n22 = b2 ^ (~b3 & b4)
        var n23 = b3 ^ (~b4 & b0)
        var n24 = b4 ^ (~b0 & b1)

        a0 = n0; a1 = n1; a2 = n2; a3 = n3; a4 = n4
        a5 = n5; a6 = n6; a7 = n7; a8 = n8; a9 = n9
        a10 = n10; a11 = n11; a12 = n12; a13 = n13; a14 = n14
        a15 = n15; a16 = n16; a17 = n17; a18 = n18; a19 = n19
        a20 = n20; a21 = n21; a22 = n22; a23 = n23; a24 = n24

    state[0] = a0
    state[1] = a1
    state[2] = a2
    state[3] = a3
    state[4] = a4
    state[5] = a5
    state[6] = a6
    state[7] = a7
    state[8] = a8
    state[9] = a9
    state[10] = a10
    state[11] = a11
    state[12] = a12
    state[13] = a13
    state[14] = a14
    state[15] = a15
    state[16] = a16
    state[17] = a17
    state[18] = a18
    state[19] = a19
    state[20] = a20
    state[21] = a21
    state[22] = a22
    state[23] = a23
    state[24] = a24


struct SHA3Context:
    """Pass the rate in bits. The context stores it in bytes."""
    var state: StackBuffer[UInt64, 25]
    var rate_bytes: Int
    var buffer: StackBuffer[UInt8, 168]
    var buffer_len: Int
    var finalized: Bool

    def __init__(out self, rate_bits: Int):
        if not (0 < rate_bits <= 1344 and rate_bits % 64 == 0):
            abort(
                "SHA-3 rate must be a positive multiple of 64 no larger than 1344 bits"
            )
        self.state = StackBuffer[UInt64, 25](fill=0)
        self.rate_bytes = rate_bits // 8
        self.buffer = StackBuffer[UInt8, 168](fill=0)
        self.buffer_len = 0
        self.finalized = False

    def __init__(out self, *, deinit move: Self):
        self.state = move.state^
        self.rate_bytes = move.rate_bytes
        self.buffer = move.buffer^
        self.buffer_len = move.buffer_len
        self.finalized = move.finalized

    def __deinit__(deinit self):
        comptime W64 = simd_width_of[DType.uint64]()
        comptime W8 = simd_width_of[DType.uint8]()
        var state_ptr = self.state.ptr()
        var i = 0
        while i + W64 <= 25:
            state_ptr.unsafe_store[width=W64, volatile=True](
                i, SIMD[DType.uint64, W64](0)
            )
            i += W64
        while i < 25:
            state_ptr.unsafe_store[volatile=True](i, UInt64(0))
            i += 1
        var buffer_ptr = self.buffer.ptr()
        i = 0
        while i + W8 <= 168:
            buffer_ptr.unsafe_store[width=W8, volatile=True](
                i, SIMD[DType.uint8, W8](0)
            )
            i += W8
        while i < 168:
            buffer_ptr.unsafe_store[volatile=True](i, UInt8(0))
            i += 1


@always_inline
def sha3_absorb_block(state: Pointer[mut=True, UInt64, _, address_space=_], block: Pointer[mut=False, UInt8, _, address_space=_], rate_bytes: Int
):
    comptime W64 = simd_width_of[DType.uint64]()
    var full_lanes = rate_bytes // 8
    var blk64 = block.unsafe_bitcast[UInt64]()
    var i = 0
    while i + W64 <= full_lanes:
        var s = state.unsafe_load[width=W64](i)
        var b = blk64.unsafe_load[width=W64, alignment=1](i)
        state.unsafe_store[width=W64](i, s ^ b)
        i += W64
    while i < full_lanes:
        state[unsafe_offset=i] ^= blk64.unsafe_load[width=1, alignment=1](i)
        i += 1
    keccak_f1600(state)


def sha3_update(mut ctx: SHA3Context, data: Span[UInt8, ...]):
    if ctx.finalized:
        abort("SHA-3 context cannot be updated after finalization")
    var total_len = len(data)
    if total_len == 0:
        return
    var i = 0

    if ctx.buffer_len > 0:
        var available = ctx.rate_bytes - ctx.buffer_len
        var take = min(total_len, available)
        if take == 1:
            ctx.buffer[ctx.buffer_len] = data[0]
        else:
            unsafe_memcpy(
                dest=ctx.buffer.ptr().unsafe_offset(ctx.buffer_len),
                src=data.unsafe_ptr().unsafe_address_space_cast[AddressSpace.GENERIC](),
                count=take
            )
        if take == available:
            sha3_absorb_block(ctx.state.ptr(), ctx.buffer.ptr(), ctx.rate_bytes)
            ctx.buffer_len = 0
            i += available
        else:
            ctx.buffer_len += total_len
            return

    while i + ctx.rate_bytes <= total_len:
        sha3_absorb_block(ctx.state.ptr(), data.unsafe_ptr().unsafe_offset(i), ctx.rate_bytes)
        i += ctx.rate_bytes

    if i < total_len:
        var remaining = total_len - i
        if remaining == 1:
            ctx.buffer[0] = data[i]
        else:
            unsafe_memcpy(
                dest=ctx.buffer.ptr(),
                src=data.unsafe_ptr().unsafe_offset(i).unsafe_address_space_cast[AddressSpace.GENERIC](),
                count=remaining
            )
        ctx.buffer_len = remaining


def sha3_final(mut ctx: SHA3Context, output_len_bytes: Int) -> List[UInt8]:
    if ctx.finalized:
        abort("SHA-3 context has already been finalized")
    if output_len_bytes < 0:
        abort("SHA-3 output length cannot be negative")
    ctx.finalized = True
    ctx.buffer[ctx.buffer_len] = 0x06
    ctx.buffer_len += 1

    var pad_len = ctx.rate_bytes - ctx.buffer_len
    if pad_len > 0:
        unsafe_memset_zero(ctx.buffer.ptr().unsafe_offset(ctx.buffer_len), pad_len)
        ctx.buffer_len = ctx.rate_bytes

    ctx.buffer[ctx.rate_bytes - 1] |= 0x80
    sha3_absorb_block(ctx.state.ptr(), ctx.buffer.ptr(), ctx.rate_bytes)

    var output = List[UInt8](unsafe_uninit_length=output_len_bytes)

    var offset = 0
    while offset < output_len_bytes:
        var limit = ctx.rate_bytes
        if output_len_bytes - offset < limit:
            limit = output_len_bytes - offset

        unsafe_memcpy(
            dest=output.unsafe_ptr().unsafe_offset(offset),
            src=ctx.state.ptr().unsafe_bitcast[UInt8](),
            count=limit
        )

        offset += limit
        if offset < output_len_bytes:
            keccak_f1600(ctx.state.ptr())

    return output^


@always_inline
def sha3_final_into(mut ctx: SHA3Context, mut output: StackBuffer[UInt8, ...], output_len_bytes: Int
):
    if ctx.finalized:
        abort("SHA-3 context has already been finalized")
    if output_len_bytes < 0 or output_len_bytes > output.capacity():
        abort("SHA-3 output length exceeds destination capacity")
    ctx.finalized = True
    output.clear()
    ctx.buffer[ctx.buffer_len] = 0x06
    ctx.buffer_len += 1

    var pad_len = ctx.rate_bytes - ctx.buffer_len
    if pad_len > 0:
        unsafe_memset_zero(ctx.buffer.ptr().unsafe_offset(ctx.buffer_len), pad_len)
        ctx.buffer_len = ctx.rate_bytes

    ctx.buffer[ctx.rate_bytes - 1] |= 0x80
    sha3_absorb_block(ctx.state.ptr(), ctx.buffer.ptr(), ctx.rate_bytes)

    output.set_len(output_len_bytes)

    var offset = 0
    while offset < output_len_bytes:
        var limit = ctx.rate_bytes
        if output_len_bytes - offset < limit:
            limit = output_len_bytes - offset

        unsafe_memcpy(
            dest=output.ptr().unsafe_offset(offset),
            src=ctx.state.ptr().unsafe_bitcast[UInt8](),
            count=limit
        )

        offset += limit
        if offset < output_len_bytes:
            keccak_f1600(ctx.state.ptr())


@always_inline
def sha3_hash(rate_bits: Int, data: Span[UInt8, ...], output_len: Int) -> List[UInt8]:
    """Hash the message with the SHA-3 suffix 0x06. Specify the rate in bits."""
    var ctx = SHA3Context(rate_bits)
    sha3_update(ctx, data)
    return sha3_final(ctx, output_len)


@always_inline
def sha3_hash_into(mut output: StackBuffer[UInt8, ...], rate_bits: Int, data: Span[UInt8, ...], output_len: Int
):
    var ctx = SHA3Context(rate_bits)
    sha3_update(ctx, data)
    sha3_final_into(ctx, output, output_len)


def sha3_224(data: Span[UInt8, ...]) -> List[UInt8]:
    """Return a 28-byte SHA3-224 digest (FIPS 202, sec. 6.1)."""
    return sha3_hash(1152, data, 28)


def sha3_256(data: Span[UInt8, ...]) -> List[UInt8]:
    """Return a 32-byte SHA3-256 digest (FIPS 202, sec. 6.1)."""
    return sha3_hash(1088, data, 32)


def sha3_384(data: Span[UInt8, ...]) -> List[UInt8]:
    """Return a 48-byte SHA3-384 digest (FIPS 202, sec. 6.1)."""
    return sha3_hash(832, data, 48)


def sha3_512(data: Span[UInt8, ...]) -> List[UInt8]:
    """Return a 64-byte SHA3-512 digest (FIPS 202, sec. 6.1)."""
    return sha3_hash(576, data, 64)


@always_inline
def sha3_256_into(mut output: StackBuffer[UInt8, ...], data: Span[UInt8, ...]):
    sha3_hash_into(output, 1088, data, 32)


@always_inline
def sha3_512_into(mut output: StackBuffer[UInt8, ...], data: Span[UInt8, ...]):
    sha3_hash_into(output, 576, data, 64)


def sha3_224_hash_string(s: String) -> String:
    var data = string_to_bytes(s)
    var hash = sha3_224(Span[UInt8, ...](data))
    return bytes_to_hex(hash)


def sha3_256_hash_string(s: String) -> String:
    var data = string_to_bytes(s)
    var hash = sha3_256(Span[UInt8, ...](data))
    return bytes_to_hex(hash)


def sha3_384_hash_string(s: String) -> String:
    var data = string_to_bytes(s)
    var hash = sha3_384(Span[UInt8, ...](data))
    return bytes_to_hex(hash)


def sha3_512_hash_string(s: String) -> String:
    var data = string_to_bytes(s)
    var hash = sha3_512(Span[UInt8, ...](data))
    return bytes_to_hex(hash)


@always_inline
def shake_finalize(mut ctx: SHA3Context):
    if ctx.finalized:
        abort("SHAKE context has already been finalized")
    ctx.finalized = True
    ctx.buffer[ctx.buffer_len] = 0x1F
    ctx.buffer_len += 1

    var pad_len = ctx.rate_bytes - ctx.buffer_len
    if pad_len > 0:
        unsafe_memset_zero(ctx.buffer.ptr().unsafe_offset(ctx.buffer_len), pad_len)
        ctx.buffer_len = ctx.rate_bytes

    ctx.buffer[ctx.rate_bytes - 1] |= 0x80
    sha3_absorb_block(ctx.state.ptr(), ctx.buffer.ptr(), ctx.rate_bytes)
    ctx.buffer_len = 0


@always_inline
def shake_squeeze_prefix_into(mut ctx: SHA3Context, mut output: StackBuffer[UInt8, ...], output_len: Int):
    if not ctx.finalized:
        abort("SHAKE context must be finalized before squeezing")
    if output_len < 0 or output_len > output.capacity():
        abort("SHAKE output length exceeds destination capacity")
    output.clear()
    output.set_len(output_len)

    var offset = 0
    while offset < output_len:
        var limit = ctx.rate_bytes
        if output_len - offset < limit:
            limit = output_len - offset

        unsafe_memcpy(
            dest=output.ptr().unsafe_offset(offset),
            src=ctx.state.ptr().unsafe_bitcast[UInt8](),
            count=limit
        )

        offset += limit
        if offset < output_len:
            keccak_f1600(ctx.state.ptr())


@always_inline
def shake_advance(mut ctx: SHA3Context):
    if not ctx.finalized:
        abort("SHAKE context must be finalized before advancing")
    keccak_f1600(ctx.state.ptr())


@always_inline
def shake_final(mut ctx: SHA3Context, output_len: Int) -> List[UInt8]:
    if output_len < 0:
        abort("SHAKE output length cannot be negative")
    shake_finalize(ctx)

    var output = List[UInt8](unsafe_uninit_length=output_len)

    var offset = 0
    while offset < output_len:
        var limit = ctx.rate_bytes
        if output_len - offset < limit:
            limit = output_len - offset

        unsafe_memcpy(
            dest=output.unsafe_ptr().unsafe_offset(offset),
            src=ctx.state.ptr().unsafe_bitcast[UInt8](),
            count=limit
        )

        offset += limit
        if offset < output_len:
            keccak_f1600(ctx.state.ptr())

    return output^


@always_inline
def shake_final_into(mut ctx: SHA3Context, mut output: StackBuffer[UInt8, ...], output_len: Int):
    if output_len < 0 or output_len > output.capacity():
        abort("SHAKE output length exceeds destination capacity")
    output.clear()
    shake_finalize(ctx)

    output.set_len(output_len)

    var offset = 0
    while offset < output_len:
        var limit = ctx.rate_bytes
        if output_len - offset < limit:
            limit = output_len - offset

        unsafe_memcpy(
            dest=output.ptr().unsafe_offset(offset),
            src=ctx.state.ptr().unsafe_bitcast[UInt8](),
            count=limit
        )

        offset += limit
        if offset < output_len:
            keccak_f1600(ctx.state.ptr())


@always_inline
def shake_hash(rate_bits: Int, data: Span[UInt8, ...], output_len: Int) -> List[UInt8]:
    """Use the SHAKE suffix 0x1F. Specify the rate in bits and the output length in bytes."""
    var ctx = SHA3Context(rate_bits)
    sha3_update(ctx, data)
    return shake_final(ctx, output_len)


@always_inline
def shake_hash_into(mut output: StackBuffer[UInt8, ...], rate_bits: Int, data: Span[UInt8, ...], output_len: Int
):
    var ctx = SHA3Context(rate_bits)
    sha3_update(ctx, data)
    shake_final_into(ctx, output, output_len)


def shake128(data: Span[UInt8, ...], output_len_bytes: Int) -> List[UInt8]:
    """Return the requested number of SHAKE128 output bytes (FIPS 202, sec. 6.2)."""
    return shake_hash(1344, data, output_len_bytes)


def shake256(data: Span[UInt8, ...], output_len_bytes: Int) -> List[UInt8]:
    """Return the requested number of SHAKE256 output bytes (FIPS 202, sec. 6.2)."""
    return shake_hash(1088, data, output_len_bytes)


@always_inline
def shake128_into(mut output: StackBuffer[UInt8, ...], data: Span[UInt8, ...], output_len_bytes: Int
):
    shake_hash_into(output, 1344, data, output_len_bytes)


@always_inline
def shake256_into(mut output: StackBuffer[UInt8, ...], data: Span[UInt8, ...], output_len_bytes: Int
):
    shake_hash_into(output, 1088, data, output_len_bytes)
