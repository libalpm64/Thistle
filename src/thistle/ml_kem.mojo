"""ML-KEM key encapsulation (FIPS 203)."""

from std.collections import List
from std.algorithm.functional import vectorize
from std.builtin.globals import global_constant
from std.sys import inlined_assembly, simd_width_of, CompilationTarget
from std.os import abort
from std.memory import unsafe_memcpy
from .sha3 import (
    keccak_f1600_x4,
    SHA3Context,
    sha3_256_into,
    sha3_512_into,
    sha3_update,
    shake128,
    shake256,
    shake256_into,
    shake_advance,
    shake_finalize,
    shake_squeeze_prefix_into
)
from .random import random_bytes
from .utils import StackBuffer, zero_list_u8, zero_stack_u8

comptime K_512 = 2
comptime K_768 = 3
comptime K_1024 = 4
comptime K_MAX = K_1024

comptime N = 256
comptime Q = 3329

comptime ETA1_512 = 3
comptime ETA1 = 2
comptime ETA2 = 2

comptime POLYBYTES = 384
comptime SYMBYTES = 32

comptime POLYCOMPRESSEDBYTES_512 = 128
comptime POLYCOMPRESSEDBYTES_768 = 128
comptime POLYCOMPRESSEDBYTES_1024 = 160

comptime POLYVECBYTES_512 = K_512 * POLYBYTES
comptime POLYVECBYTES_768 = K_768 * POLYBYTES
comptime POLYVECBYTES_1024 = K_1024 * POLYBYTES

comptime POLYVECCOMPRESSEDBYTES_512 = K_512 * 320
comptime POLYVECCOMPRESSEDBYTES_768 = K_768 * 320
comptime POLYVECCOMPRESSEDBYTES_1024 = K_1024 * 352

comptime INDCPA_MSGBYTES = SYMBYTES
comptime INDCPA_PUBLICKEYBYTES_512 = POLYVECBYTES_512 + SYMBYTES
comptime INDCPA_SECRETKEYBYTES_512 = POLYVECBYTES_512
comptime INDCPA_PUBLICKEYBYTES_768 = POLYVECBYTES_768 + SYMBYTES
comptime INDCPA_SECRETKEYBYTES_768 = POLYVECBYTES_768
comptime INDCPA_PUBLICKEYBYTES_1024 = POLYVECBYTES_1024 + SYMBYTES
comptime INDCPA_SECRETKEYBYTES_1024 = POLYVECBYTES_1024
comptime INDCPA_PUBLICKEYBYTES_MAX = INDCPA_PUBLICKEYBYTES_1024
comptime INDCPA_BYTES_512 = POLYVECCOMPRESSEDBYTES_512 + POLYCOMPRESSEDBYTES_512
comptime INDCPA_BYTES_768 = POLYVECCOMPRESSEDBYTES_768 + POLYCOMPRESSEDBYTES_768
comptime INDCPA_BYTES_1024 = POLYVECCOMPRESSEDBYTES_1024 + POLYCOMPRESSEDBYTES_1024

comptime ENCAPSKEYBYTES_512 = INDCPA_PUBLICKEYBYTES_512
comptime ENCAPSKEYBYTES_768 = INDCPA_PUBLICKEYBYTES_768
comptime ENCAPSKEYBYTES_1024 = INDCPA_PUBLICKEYBYTES_1024

comptime DECAPSKEYBYTES_512 = INDCPA_SECRETKEYBYTES_512 + INDCPA_PUBLICKEYBYTES_512 + 2 * SYMBYTES
comptime DECAPSKEYBYTES_768 = INDCPA_SECRETKEYBYTES_768 + INDCPA_PUBLICKEYBYTES_768 + 2 * SYMBYTES
comptime DECAPSKEYBYTES_1024 = INDCPA_SECRETKEYBYTES_1024 + INDCPA_PUBLICKEYBYTES_1024 + 2 * SYMBYTES
comptime DECAPSKEYBYTES_MAX = DECAPSKEYBYTES_1024

comptime CIPHERTEXTBYTES_512 = INDCPA_BYTES_512
comptime CIPHERTEXTBYTES_768 = INDCPA_BYTES_768
comptime CIPHERTEXTBYTES_1024 = INDCPA_BYTES_1024
comptime CIPHERTEXTBYTES_MAX = INDCPA_BYTES_1024

comptime MLKEM512_PUBLICKEYBYTES = ENCAPSKEYBYTES_512
comptime MLKEM512_SECRETKEYBYTES = DECAPSKEYBYTES_512
comptime MLKEM512_CIPHERTEXTBYTES = CIPHERTEXTBYTES_512
comptime MLKEM768_PUBLICKEYBYTES = ENCAPSKEYBYTES_768
comptime MLKEM768_SECRETKEYBYTES = DECAPSKEYBYTES_768
comptime MLKEM768_CIPHERTEXTBYTES = CIPHERTEXTBYTES_768
comptime MLKEM1024_PUBLICKEYBYTES = ENCAPSKEYBYTES_1024
comptime MLKEM1024_SECRETKEYBYTES = DECAPSKEYBYTES_1024
comptime MLKEM1024_CIPHERTEXTBYTES = CIPHERTEXTBYTES_1024
comptime MLKEM_BYTES = 32


@always_inline
def _valid_k(k: Int) -> Bool:
    return k == K_512 or k == K_768 or k == K_1024


@always_inline
def _require_valid_k(k: Int):
    if not _valid_k(k):
        abort("invalid ML-KEM parameter k")


comptime ZETAS_TABLE: Array[Int16, 128] = [
    -1044, -758, -359, -1517, 1493, 1422, 287, 202,
    -171, 622, 1577, 182, 962, -1202, -1474, 1468,
    573, -1325, 264, 383, -829, 1458, -1602, -130,
    -681, 1017, 732, 608, -1542, 411, -205, -1571,
    1223, 652, -552, 1015, -1293, 1491, -282, -1544,
    516, -8, -320, -666, -1618, -1162, 126, 1469,
    -853, -90, -271, 830, 107, -1421, -247, -951,
    -398, 961, -1508, -725, 448, -1065, 677, -1275,
    -1103, 430, 555, 843, -1251, 871, 1550, 105,
    422, 587, 177, -235, -291, -460, 1574, 1653,
    -246, 778, 1159, -147, -777, 1483, -602, 1119,
    -1590, 644, -872, 349, 418, 329, -156, -75,
    817, 1097, 603, 610, 1322, -1285, -1465, 384,
    -1215, -136, 1218, -1335, -874, 220, -1187, -1659,
    -1185, -1530, -1278, 794, -1510, -854, -870, 478,
    -108, -308, 996, 991, 958, -1460, 1522, 1628
]


@always_inline
def _zeta(i: Int) -> Int16:
    debug_assert(i >= 0 and i < 128, "ML-KEM zeta index out of bounds")
    ref zetas = global_constant[ZETAS_TABLE]()
    return zetas.unsafe_ptr()[unsafe_offset=i]


struct Poly(Copyable):
    """Polynomial with 256 coefficients modulo q = 3329 (FIPS 203, sec. 2.4.4)."""
    var coeffs: Array[Int16, N]

    @always_inline
    def __init__(out self):
        self.coeffs = Array[Int16, N](fill=0)

struct Polyvec(Copyable):
    var vec: Array[Poly, K_MAX]

    @always_inline
    def __init__(out self):
        self.vec = Array[Poly, K_MAX](fill=Poly())


@always_inline
def _wipe_poly(mut p: Poly):
    comptime W = simd_width_of[DType.int16]()
    var ptr = p.coeffs.unsafe_ptr()
    var i = 0
    while i + W <= N:
        ptr.unsafe_store[width=W, volatile=True](i, SIMD[DType.int16, W](0))
        i += W
    while i < N:
        ptr.unsafe_store[volatile=True](i, Int16(0))
        i += 1


@always_inline
def _wipe_polyvec(mut v: Polyvec, k: Int):
    # Wipe only the active rows of a temporary buffer, but all K_MAX rows of a stored key.
    for i in range(k):
        _wipe_poly(v.vec[i])


@always_inline
def montgomery_reduce(a: Int32) -> Int16:
    """Compute a * 2^-16 modulo q using Montgomery reduction."""
    # QINV = -3327 = q^-1 mod 2^16.
    var t = Int16(a) * Int16(-3327)
    return Int16((a - Int32(t) * Int32(Q)) >> 16)


@always_inline
def montgomery_reduce_simd[w: Int](a: SIMD[DType.int32, w]) -> SIMD[DType.int16, w]:
    var t = a.cast[DType.int16]() * SIMD[DType.int16, w](Int16(-3327))
    return ((a - t.cast[DType.int32]() * SIMD[DType.int32, w](Int32(Q))) >> 16).cast[DType.int16]()


@always_inline
def barrett_reduce(a: Int16) -> Int16:
    """Reduce a coefficient modulo q using the precomputed Barrett reciprocal V."""
    comptime V: Int16 = Int16(((1 << 26) + Q // 2) // Q)
    var t = Int16((Int32(V) * Int32(a) + (1 << 25)) >> 26)
    t *= Int16(Q)
    return a - t


@always_inline
def fqmul(a: Int16, b: Int16) -> Int16:
    return montgomery_reduce(Int32(a) * Int32(b))


@always_inline
def fqmul_simd[w: Int](a: SIMD[DType.int16, w], b: SIMD[DType.int16, w]) -> SIMD[DType.int16, w]:
    return montgomery_reduce_simd(a.cast[DType.int32]() * b.cast[DType.int32]())


@always_inline
def barrett_reduce_simd[w: Int](a: SIMD[DType.int16, w]) -> SIMD[DType.int16, w]:
    comptime V: Int16 = Int16(((1 << 26) + Q // 2) // Q)
    var v = SIMD[DType.int16, w](V)
    var qv = SIMD[DType.int16, w](Int16(Q))
    var t = ((a.cast[DType.int32]() * v.cast[DType.int32]() + (1 << 25)) >> 26).cast[DType.int16]()
    return a - t * qv


def cbd3(mut r: Poly, buf: Span[UInt8, ...]) raises:
    if len(buf) != ETA1_512 * N // 4:
        raise Error("ML-KEM cbd3 invalid buffer length")
    var bp = buf.unsafe_ptr()
    var rp = r.coeffs.unsafe_ptr()
    for i in range(N // 4):
        var off = 3 * i
        var t = UInt32(bp[unsafe_offset=off]) | (UInt32(bp[unsafe_offset=off + 1]) << 8) | (UInt32(bp[unsafe_offset=off + 2]) << 16)
        var d = t & 0x00249249
        d += (t >> 1) & 0x00249249
        d += (t >> 2) & 0x00249249
        var a0 = Int16((d >> 0) & 0x7)
        var b0 = Int16((d >> 3) & 0x7)
        var a1 = Int16((d >> 6) & 0x7)
        var b1 = Int16((d >> 9) & 0x7)
        var a2 = Int16((d >> 12) & 0x7)
        var b2 = Int16((d >> 15) & 0x7)
        var a3 = Int16((d >> 18) & 0x7)
        var b3 = Int16((d >> 21) & 0x7)
        var base = 4 * i
        rp.unsafe_store(base + 0, a0 - b0)
        rp.unsafe_store(base + 1, a1 - b1)
        rp.unsafe_store(base + 2, a2 - b2)
        rp.unsafe_store(base + 3, a3 - b3)


def cbd2(mut r: Poly, buf: Span[UInt8, ...]) raises:
    if len(buf) != ETA1 * N // 4:
        raise Error("ML-KEM cbd2 invalid buffer length")
    var bp = buf.unsafe_ptr()
    var rp = r.coeffs.unsafe_ptr()
    for i in range(N // 8):
        var off = 4 * i
        var t = UInt32(bp[unsafe_offset=off]) | (UInt32(bp[unsafe_offset=off + 1]) << 8) | (UInt32(bp[unsafe_offset=off + 2]) << 16) | (UInt32(bp[unsafe_offset=off + 3]) << 24)
        var d = t & 0x55555555
        d += (t >> 1) & 0x55555555
        var base = 8 * i
        var a0 = Int16((d >> 0) & 0x3)
        var b0 = Int16((d >> 2) & 0x3)
        var a1 = Int16((d >> 4) & 0x3)
        var b1 = Int16((d >> 6) & 0x3)
        var a2 = Int16((d >> 8) & 0x3)
        var b2 = Int16((d >> 10) & 0x3)
        var a3 = Int16((d >> 12) & 0x3)
        var b3 = Int16((d >> 14) & 0x3)
        var a4 = Int16((d >> 16) & 0x3)
        var b4 = Int16((d >> 18) & 0x3)
        var a5 = Int16((d >> 20) & 0x3)
        var b5 = Int16((d >> 22) & 0x3)
        var a6 = Int16((d >> 24) & 0x3)
        var b6 = Int16((d >> 26) & 0x3)
        var a7 = Int16((d >> 28) & 0x3)
        var b7 = Int16((d >> 30) & 0x3)
        rp.unsafe_store(base + 0, a0 - b0)
        rp.unsafe_store(base + 1, a1 - b1)
        rp.unsafe_store(base + 2, a2 - b2)
        rp.unsafe_store(base + 3, a3 - b3)
        rp.unsafe_store(base + 4, a4 - b4)
        rp.unsafe_store(base + 5, a5 - b5)
        rp.unsafe_store(base + 6, a6 - b6)
        rp.unsafe_store(base + 7, a7 - b7)


def poly_cbd_eta1_512(mut r: Poly, buf: Span[UInt8, ...]) raises:
    cbd3(r, buf)


def poly_cbd_eta1(mut r: Poly, buf: Span[UInt8, ...]) raises:
    cbd2(r, buf)


def poly_cbd_eta2(mut r: Poly, buf: Span[UInt8, ...]) raises:
    cbd2(r, buf)


def ntt(mut r: Array[Int16, N]):
    """Apply the seven-layer NTT using bit-reversed zetas (FIPS 203, Algorithm 9)."""
    comptime W = simd_width_of[DType.int16]()
    var ptr = r.unsafe_ptr()

    comptime for stage in range(7):
        comptime l = 128 >> stage
        comptime blocks = N // (2 * l)
        comptime for block in range(blocks):
            comptime start = block * 2 * l
            comptime zeta_idx = (1 << stage) + block
            var zeta = _zeta(zeta_idx)
            comptime if l >= 4:
                comptime vw = W if l >= W else l
                var off = 0
                while off < l:
                    var lo = ptr.unsafe_load[width=vw](start + off)
                    var hi = ptr.unsafe_load[width=vw](start + l + off)
                    var t = fqmul_simd(SIMD[DType.int16, vw](zeta), hi)
                    ptr.unsafe_store[width=vw](start + l + off, lo - t)
                    ptr.unsafe_store[width=vw](start + off, lo + t)
                    off += vw
            else:
                comptime for off in range(l):
                    comptime j = start + off
                    var t = fqmul(zeta, r[j + l])
                    r[j + l] = r[j] - t
                    r[j] = r[j] + t


def invntt(mut r: Array[Int16, N]):
    """Apply the inverse NTT (FIPS 203, Algorithm 10), using Montgomery-scaled factor 1441."""
    comptime F: Int16 = 1441
    comptime W = simd_width_of[DType.int16]()
    var ptr = r.unsafe_ptr()

    comptime for stage in range(7):
        comptime l = 2 << stage
        comptime blocks = N // (2 * l)
        comptime for block in range(blocks):
            comptime start = block * 2 * l
            comptime zeta_idx = (128 >> stage) - 1 - block
            var zeta = _zeta(zeta_idx)
            comptime if l >= 4:
                comptime vw = W if l >= W else l
                var off = 0
                while off < l:
                    var lo = ptr.unsafe_load[width=vw](start + off)
                    var hi = ptr.unsafe_load[width=vw](start + l + off)
                    ptr.unsafe_store[width=vw](start + off, barrett_reduce_simd(lo + hi))
                    ptr.unsafe_store[width=vw](start + l + off, fqmul_simd(SIMD[DType.int16, vw](zeta), hi - lo))
                    off += vw
            else:
                comptime for off in range(l):
                    comptime j = start + off
                    var t = r[j]
                    r[j] = barrett_reduce(t + r[j + l])
                    r[j + l] = r[j + l] - t
                    r[j + l] = fqmul(zeta, r[j + l])

    var fi = 0
    while fi < N:
        var a = ptr.unsafe_load[width=W](fi)
        ptr.unsafe_store[width=W](fi, fqmul_simd(a, SIMD[DType.int16, W](F)))
        fi += W


@always_inline
def base_case_multiply(a0: Int16, a1: Int16, b0: Int16, b1: Int16, zeta: Int16) -> Tuple[Int16, Int16]:
    var r0 = fqmul(a1, b1)
    r0 = fqmul(r0, zeta)
    r0 += fqmul(a0, b0)
    var r1 = fqmul(a0, b1)
    r1 += fqmul(a1, b0)
    return (r0, r1)


def poly_reduce(mut r: Poly):
    comptime W = simd_width_of[DType.int16]()
    var ptr = r.coeffs.unsafe_ptr()
    var i = 0
    while i < N:
        ptr.unsafe_store[width=W](i, barrett_reduce_simd(ptr.unsafe_load[width=W](i)))
        i += W


def poly_ntt(mut r: Poly):
    ntt(r.coeffs)
    poly_reduce(r)


def poly_invntt_tomont(mut r: Poly):
    invntt(r.coeffs)


def poly_basemul_montgomery(mut r: Poly, ref a: Poly, ref b: Poly):
    var rp = r.coeffs.unsafe_ptr()
    var ap = a.coeffs.unsafe_ptr()
    var bp = b.coeffs.unsafe_ptr()
    for i in range(0, N // 4, 4):
        var j = 4 * i
        var av = ap.unsafe_load[width=16](j)
        var bv = bp.unsafe_load[width=16](j)
        var a_parts = av.deinterleave()
        var b_parts = bv.deinterleave()
        var a0 = a_parts[0]
        var a1 = a_parts[1]
        var b0 = b_parts[0]
        var b1 = b_parts[1]
        var z0 = _zeta(64 + i)
        var z1 = _zeta(65 + i)
        var z2 = _zeta(66 + i)
        var z3 = _zeta(67 + i)
        var zv = SIMD[DType.int16, 8](z0, -z0, z1, -z1, z2, -z2, z3, -z3)
        var r0 = fqmul_simd[8](fqmul_simd[8](a1, b1), zv) + fqmul_simd[8](a0, b0)
        var r1 = fqmul_simd[8](a0, b1) + fqmul_simd[8](a1, b0)
        rp.unsafe_store[width=16](j, r0.interleave(r1))


def poly_tomont(mut r: Poly):
    comptime F: Int16 = Int16((1 << 32) % Q)
    comptime W = simd_width_of[DType.int16]()
    var ptr = r.coeffs.unsafe_ptr()
    var fv = SIMD[DType.int16, W](F)
    var i = 0
    while i < N:
        var a = ptr.unsafe_load[width=W](i)
        ptr.unsafe_store[width=W](i, fqmul_simd(a, fv))
        i += W


def poly_add_inplace(mut r: Poly, ref b: Poly):
    comptime W = simd_width_of[DType.int16]()
    var rp = r.coeffs.unsafe_ptr()
    var bp = b.coeffs.unsafe_ptr()
    var i = 0
    while i < N:
        rp.unsafe_store[width=W](i, rp.unsafe_load[width=W](i) + bp.unsafe_load[width=W](i))
        i += W


def poly_sub_from(mut r: Poly, ref a: Poly):
    comptime W = simd_width_of[DType.int16]()
    var rp = r.coeffs.unsafe_ptr()
    var ap = a.coeffs.unsafe_ptr()
    var i = 0
    while i < N:
        rp.unsafe_store[width=W](i, ap.unsafe_load[width=W](i) - rp.unsafe_load[width=W](i))
        i += W


@always_inline
def _positive_coeff(x: Int16) -> UInt16:
    var u = x
    u += (u >> 15) & Int16(Q)
    return UInt16(u)


def poly_tobytes(mut out: List[UInt8], a: Poly):
    for i in range(N // 2):
        var t0 = _positive_coeff(a.coeffs[2 * i])
        var t1 = _positive_coeff(a.coeffs[2 * i + 1])
        out.append(UInt8(t0))
        out.append(UInt8((t0 >> 8) | (t1 << 4)))
        out.append(UInt8(t1 >> 4))


def poly_tobytes_stack(mut out: StackBuffer[UInt8, ...], a: Poly):
    if out.remaining() < POLYBYTES:
        abort("ML-KEM serialization destination is too small")
    var base = out.len()
    out.set_len(base + POLYBYTES)
    var op = out.ptr().unsafe_offset(base)
    for i in range(N // 2):
        var t0 = _positive_coeff(a.coeffs[2 * i])
        var t1 = _positive_coeff(a.coeffs[2 * i + 1])
        var off = 3 * i
        op.unsafe_store(off, UInt8(t0))
        op.unsafe_store(off + 1, UInt8((t0 >> 8) | (t1 << 4)))
        op.unsafe_store(off + 2, UInt8(t1 >> 4))


def poly_frombytes(mut r: Poly, a: Span[UInt8, ...]) raises -> Bool:
    if len(a) != POLYBYTES:
        raise Error("ML-KEM poly_frombytes invalid buffer length")
    var ok = True
    var ap = a.unsafe_ptr()
    for i in range(N // 2 - 1):
        var off = 3 * i
        var t = ap.unsafe_offset(off).unsafe_bitcast[UInt32]().unsafe_load[alignment=1]().cast[DType.uint32]() & 0x00FFFFFF
        r.coeffs[2 * i] = Int16(t & 0xFFF)
        r.coeffs[2 * i + 1] = Int16((t >> 12) & 0xFFF)
        ok = ok & (r.coeffs[2 * i] < Int16(Q)) & (r.coeffs[2 * i + 1] < Int16(Q))
    comptime i = N // 2 - 1
    comptime off = 3 * i
    var t = UInt32(ap[unsafe_offset=off]) | (UInt32(ap[unsafe_offset=off + 1]) << 8) | (UInt32(ap[unsafe_offset=off + 2]) << 16)
    r.coeffs[2 * i] = Int16(t & 0xFFF)
    r.coeffs[2 * i + 1] = Int16((t >> 12) & 0xFFF)
    ok = ok & (r.coeffs[2 * i] < Int16(Q)) & (r.coeffs[2 * i + 1] < Int16(Q))
    return ok


def polyvec_tobytes_stack(mut out: StackBuffer[UInt8, ...], ref a: Polyvec, k: Int):
    _require_valid_k(k)
    if out.remaining() < k * POLYBYTES:
        abort("ML-KEM serialization destination is too small")
    for i in range(k):
        poly_tobytes_stack(out, a.vec[i])


def polyvec_frombytes(mut r: Polyvec, a: Span[UInt8, ...], k: Int) raises -> Bool:
    if not _valid_k(k):
        raise Error("ML-KEM polyvec_frombytes invalid k")
    if len(a) != k * POLYBYTES:
        raise Error("ML-KEM polyvec_frombytes invalid buffer length")
    var ok = True
    for i in range(k):
        ok = poly_frombytes(r.vec[i], a[i * POLYBYTES : (i + 1) * POLYBYTES]) & ok
    return ok


def polyvec_compress(mut out: List[UInt8], ref a: Polyvec, k: Int) raises:
    if k == K_512 or k == K_768:
        for i in range(k):
            for j in range(N // 4):
                var t = Array[UInt16, 4](fill=0)
                for l in range(4):
                    t[l] = _positive_coeff(a.vec[i].coeffs[4 * j + l])
                    var d0 = UInt64(t[l]) << 10
                    d0 += 1665
                    d0 *= 1290167
                    d0 >>= 32
                    t[l] = UInt16(d0 & 0x3FF)
                out.append(UInt8(t[0] >> 0))
                out.append(UInt8((t[0] >> 8) | (t[1] << 2)))
                out.append(UInt8((t[1] >> 6) | (t[2] << 4)))
                out.append(UInt8((t[2] >> 4) | (t[3] << 6)))
                out.append(UInt8(t[3] >> 2))
    elif k == K_1024:
        for i in range(k):
            for j in range(N // 8):
                var t = Array[UInt16, 8](fill=0)
                for l in range(8):
                    t[l] = _positive_coeff(a.vec[i].coeffs[8 * j + l])
                    var d0 = UInt64(t[l]) << 11
                    d0 += 1664
                    d0 *= 645084
                    d0 >>= 31
                    t[l] = UInt16(d0 & 0x7FF)
                out.append(UInt8(t[0] >> 0))
                out.append(UInt8((t[0] >> 8) | (t[1] << 3)))
                out.append(UInt8((t[1] >> 5) | (t[2] << 6)))
                out.append(UInt8(t[2] >> 2))
                out.append(UInt8((t[2] >> 10) | (t[3] << 1)))
                out.append(UInt8((t[3] >> 7) | (t[4] << 4)))
                out.append(UInt8((t[4] >> 4) | (t[5] << 7)))
                out.append(UInt8(t[5] >> 1))
                out.append(UInt8((t[5] >> 9) | (t[6] << 2)))
                out.append(UInt8((t[6] >> 6) | (t[7] << 5)))
                out.append(UInt8(t[7] >> 3))
    else:
        raise Error("ML-KEM polyvec_compress invalid k")


def polyvec_compress_stack(mut out: StackBuffer[UInt8, CIPHERTEXTBYTES_MAX], ref a: Polyvec, k: Int) raises:
    var required = polyvec_compressed_byte_size(k)
    if required == 0:
        raise Error("ML-KEM polyvec_compress invalid k")
    if out.remaining() < required:
        raise Error("ML-KEM compressed destination is too small")
    if k == K_512 or k == K_768:
        for i in range(k):
            for j in range(N // 4):
                var t = Array[UInt16, 4](fill=0)
                for l in range(4):
                    t[l] = _positive_coeff(a.vec[i].coeffs[4 * j + l])
                    var d0 = UInt64(t[l]) << 10
                    d0 += 1665
                    d0 *= 1290167
                    d0 >>= 32
                    t[l] = UInt16(d0 & 0x3FF)
                out.push_unchecked(UInt8(t[0] >> 0))
                out.push_unchecked(UInt8((t[0] >> 8) | (t[1] << 2)))
                out.push_unchecked(UInt8((t[1] >> 6) | (t[2] << 4)))
                out.push_unchecked(UInt8((t[2] >> 4) | (t[3] << 6)))
                out.push_unchecked(UInt8(t[3] >> 2))
    elif k == K_1024:
        for i in range(k):
            for j in range(N // 8):
                var t = Array[UInt16, 8](fill=0)
                for l in range(8):
                    t[l] = _positive_coeff(a.vec[i].coeffs[8 * j + l])
                    var d0 = UInt64(t[l]) << 11
                    d0 += 1664
                    d0 *= 645084
                    d0 >>= 31
                    t[l] = UInt16(d0 & 0x7FF)
                out.push_unchecked(UInt8(t[0] >> 0))
                out.push_unchecked(UInt8((t[0] >> 8) | (t[1] << 3)))
                out.push_unchecked(UInt8((t[1] >> 5) | (t[2] << 6)))
                out.push_unchecked(UInt8(t[2] >> 2))
                out.push_unchecked(UInt8((t[2] >> 10) | (t[3] << 1)))
                out.push_unchecked(UInt8((t[3] >> 7) | (t[4] << 4)))
                out.push_unchecked(UInt8((t[4] >> 4) | (t[5] << 7)))
                out.push_unchecked(UInt8(t[5] >> 1))
                out.push_unchecked(UInt8((t[5] >> 9) | (t[6] << 2)))
                out.push_unchecked(UInt8((t[6] >> 6) | (t[7] << 5)))
                out.push_unchecked(UInt8(t[7] >> 3))
    else:
        raise Error("ML-KEM polyvec_compress invalid k")


def polyvec_decompress(mut r: Polyvec, a: Span[UInt8, ...], k: Int) raises:
    if k == K_512 or k == K_768:
        if len(a) != polyvec_compressed_byte_size(k):
            raise Error("ML-KEM polyvec_decompress invalid buffer length")
        var off = 0
        for i in range(k):
            for j in range(N // 4):
                var t0 = UInt16(a[off + 0]) | (UInt16(a[off + 1]) << 8)
                var t1 = (UInt16(a[off + 1]) >> 2) | (UInt16(a[off + 2]) << 6)
                var t2 = (UInt16(a[off + 2]) >> 4) | (UInt16(a[off + 3]) << 4)
                var t3 = (UInt16(a[off + 3]) >> 6) | (UInt16(a[off + 4]) << 2)
                off += 5
                r.vec[i].coeffs[4 * j + 0] = Int16((UInt32(t0 & 0x3FF) * Q + 512) >> 10)
                r.vec[i].coeffs[4 * j + 1] = Int16((UInt32(t1 & 0x3FF) * Q + 512) >> 10)
                r.vec[i].coeffs[4 * j + 2] = Int16((UInt32(t2 & 0x3FF) * Q + 512) >> 10)
                r.vec[i].coeffs[4 * j + 3] = Int16((UInt32(t3 & 0x3FF) * Q + 512) >> 10)
    elif k == K_1024:
        if len(a) != POLYVECCOMPRESSEDBYTES_1024:
            raise Error("ML-KEM polyvec_decompress invalid buffer length")
        var off = 0
        for i in range(k):
            for j in range(N // 8):
                var t0 = UInt16(a[off + 0]) | (UInt16(a[off + 1]) << 8)
                var t1 = (UInt16(a[off + 1]) >> 3) | (UInt16(a[off + 2]) << 5)
                var t2 = (UInt16(a[off + 2]) >> 6) | (UInt16(a[off + 3]) << 2) | (UInt16(a[off + 4]) << 10)
                var t3 = (UInt16(a[off + 4]) >> 1) | (UInt16(a[off + 5]) << 7)
                var t4 = (UInt16(a[off + 5]) >> 4) | (UInt16(a[off + 6]) << 4)
                var t5 = (UInt16(a[off + 6]) >> 7) | (UInt16(a[off + 7]) << 1) | (UInt16(a[off + 8]) << 9)
                var t6 = (UInt16(a[off + 8]) >> 2) | (UInt16(a[off + 9]) << 6)
                var t7 = (UInt16(a[off + 9]) >> 5) | (UInt16(a[off + 10]) << 3)
                off += 11
                r.vec[i].coeffs[8 * j + 0] = Int16((UInt32(t0 & 0x7FF) * Q + 1024) >> 11)
                r.vec[i].coeffs[8 * j + 1] = Int16((UInt32(t1 & 0x7FF) * Q + 1024) >> 11)
                r.vec[i].coeffs[8 * j + 2] = Int16((UInt32(t2 & 0x7FF) * Q + 1024) >> 11)
                r.vec[i].coeffs[8 * j + 3] = Int16((UInt32(t3 & 0x7FF) * Q + 1024) >> 11)
                r.vec[i].coeffs[8 * j + 4] = Int16((UInt32(t4 & 0x7FF) * Q + 1024) >> 11)
                r.vec[i].coeffs[8 * j + 5] = Int16((UInt32(t5 & 0x7FF) * Q + 1024) >> 11)
                r.vec[i].coeffs[8 * j + 6] = Int16((UInt32(t6 & 0x7FF) * Q + 1024) >> 11)
                r.vec[i].coeffs[8 * j + 7] = Int16((UInt32(t7 & 0x7FF) * Q + 1024) >> 11)
    else:
        raise Error("ML-KEM polyvec_decompress invalid k")


def poly_frommsg(mut r: Poly, msg: Span[UInt8, ...]) raises:
    if len(msg) != INDCPA_MSGBYTES:
        raise Error("ML-KEM poly_frommsg invalid message length")
    for i in range(N // 8):
        for j in range(8):
            # Avoid branching on secret message bits during decapsulation.
            var mask = Int16(0) - Int16((msg[i] >> UInt8(j)) & 1)
            r.coeffs[8 * i + j] = mask & Int16((Q + 1) // 2)


def poly_tomsg(mut msg: List[UInt8], a: Poly):
    for _ in range(INDCPA_MSGBYTES):
        msg.append(0)
    for i in range(N // 8):
        for j in range(8):
            var u = Int32(a.coeffs[8 * i + j])
            u += (u >> 31) & Int32(Q)
            var t = UInt32(u)
            t <<= 1
            t += 1665
            t *= 80635
            t >>= 28
            t &= 1
            msg[i] |= UInt8(t << UInt32(j))


def poly_tomsg_stack(mut msg: StackBuffer[UInt8, SYMBYTES], a: Poly):
    msg.clear()
    for _ in range(INDCPA_MSGBYTES):
        msg.push_unchecked(UInt8(0))
    for i in range(N // 8):
        for j in range(8):
            var u = Int32(a.coeffs[8 * i + j])
            u += (u >> 31) & Int32(Q)
            var t = UInt32(u)
            t <<= 1
            t += 1665
            t *= 80635
            t >>= 28
            t &= 1
            msg[i] = msg[i] | UInt8(t << UInt32(j))


def poly_compress(mut out: List[UInt8], ref a: Poly, k: Int) raises:
    if k == K_512 or k == K_768:
        for i in range(N // 8):
            var t = Array[UInt8, 8](fill=0)
            for j in range(8):
                var u = a.coeffs[8 * i + j]
                u += (u >> 15) & Int16(Q)
                var d0 = UInt32(u) << 4
                d0 += 1665
                d0 *= 80635
                d0 >>= 28
                t[j] = UInt8(d0) & 0x0F
            out.append(t[0] | (t[1] << 4))
            out.append(t[2] | (t[3] << 4))
            out.append(t[4] | (t[5] << 4))
            out.append(t[6] | (t[7] << 4))
    elif k == K_1024:
        for i in range(N // 8):
            var t = Array[UInt8, 8](fill=0)
            for j in range(8):
                var u = a.coeffs[8 * i + j]
                u += (u >> 15) & Int16(Q)
                var d0 = UInt32(u) << 5
                d0 += 1664
                d0 *= 40318
                d0 >>= 27
                t[j] = UInt8(d0) & 0x1F
            out.append((t[0] >> 0) | (t[1] << 5))
            out.append((t[1] >> 3) | (t[2] << 2) | (t[3] << 7))
            out.append((t[3] >> 1) | (t[4] << 4))
            out.append((t[4] >> 4) | (t[5] << 1) | (t[6] << 6))
            out.append((t[6] >> 2) | (t[7] << 3))
    else:
        raise Error("ML-KEM poly_compress invalid k")


def poly_compress_stack(mut out: StackBuffer[UInt8, CIPHERTEXTBYTES_MAX], ref a: Poly, k: Int) raises:
    var required = poly_compressed_bytes(k)
    if required == 0:
        raise Error("ML-KEM poly_compress invalid k")
    if out.remaining() < required:
        raise Error("ML-KEM compressed destination is too small")
    if k == K_512 or k == K_768:
        for i in range(N // 8):
            var t = Array[UInt8, 8](fill=0)
            for j in range(8):
                var u = a.coeffs[8 * i + j]
                u += (u >> 15) & Int16(Q)
                var d0 = UInt32(u) << 4
                d0 += 1665
                d0 *= 80635
                d0 >>= 28
                t[j] = UInt8(d0) & 0x0F
            out.push_unchecked(t[0] | (t[1] << 4))
            out.push_unchecked(t[2] | (t[3] << 4))
            out.push_unchecked(t[4] | (t[5] << 4))
            out.push_unchecked(t[6] | (t[7] << 4))
    elif k == K_1024:
        for i in range(N // 8):
            var t = Array[UInt8, 8](fill=0)
            for j in range(8):
                var u = a.coeffs[8 * i + j]
                u += (u >> 15) & Int16(Q)
                var d0 = UInt32(u) << 5
                d0 += 1664
                d0 *= 40318
                d0 >>= 27
                t[j] = UInt8(d0) & 0x1F
            out.push_unchecked((t[0] >> 0) | (t[1] << 5))
            out.push_unchecked((t[1] >> 3) | (t[2] << 2) | (t[3] << 7))
            out.push_unchecked((t[3] >> 1) | (t[4] << 4))
            out.push_unchecked((t[4] >> 4) | (t[5] << 1) | (t[6] << 6))
            out.push_unchecked((t[6] >> 2) | (t[7] << 3))
    else:
        raise Error("ML-KEM poly_compress invalid k")


def poly_decompress(mut r: Poly, a: Span[UInt8, ...], k: Int) raises:
    if k == K_512 or k == K_768:
        if len(a) != POLYCOMPRESSEDBYTES_512:
            raise Error("ML-KEM poly_decompress invalid buffer length")
        for i in range(N // 2):
            r.coeffs[2 * i] = Int16(((UInt16(a[i] & 15) * Q) + 8) >> 4)
            r.coeffs[2 * i + 1] = Int16(((UInt16(a[i] >> 4) * Q) + 8) >> 4)
    elif k == K_1024:
        if len(a) != POLYCOMPRESSEDBYTES_1024:
            raise Error("ML-KEM poly_decompress invalid buffer length")
        for i in range(N // 8):
            var off = 5 * i
            var t0 = a[off + 0] >> 0
            var t1 = (a[off + 0] >> 5) | (a[off + 1] << 3)
            var t2 = a[off + 1] >> 2
            var t3 = (a[off + 1] >> 7) | (a[off + 2] << 1)
            var t4 = (a[off + 2] >> 4) | (a[off + 3] << 4)
            var t5 = a[off + 3] >> 1
            var t6 = (a[off + 3] >> 6) | (a[off + 4] << 2)
            var t7 = a[off + 4] >> 3
            r.coeffs[8 * i + 0] = Int16((UInt32(t0 & 31) * Q + 16) >> 5)
            r.coeffs[8 * i + 1] = Int16((UInt32(t1 & 31) * Q + 16) >> 5)
            r.coeffs[8 * i + 2] = Int16((UInt32(t2 & 31) * Q + 16) >> 5)
            r.coeffs[8 * i + 3] = Int16((UInt32(t3 & 31) * Q + 16) >> 5)
            r.coeffs[8 * i + 4] = Int16((UInt32(t4 & 31) * Q + 16) >> 5)
            r.coeffs[8 * i + 5] = Int16((UInt32(t5 & 31) * Q + 16) >> 5)
            r.coeffs[8 * i + 6] = Int16((UInt32(t6 & 31) * Q + 16) >> 5)
            r.coeffs[8 * i + 7] = Int16((UInt32(t7 & 31) * Q + 16) >> 5)
    else:
        raise Error("ML-KEM poly_decompress invalid k")


def poly_compressed_bytes(k: Int) -> Int:
    if k == K_512:
        return POLYCOMPRESSEDBYTES_512
    if k == K_768:
        return POLYCOMPRESSEDBYTES_768
    if k == K_1024:
        return POLYCOMPRESSEDBYTES_1024
    return 0


def polyvec_byte_size(k: Int) -> Int:
    if k == K_512 or k == K_768 or k == K_1024:
        return k * POLYBYTES
    return 0


def polyvec_compressed_byte_size(k: Int) -> Int:
    if k == K_512:
        return POLYVECCOMPRESSEDBYTES_512
    if k == K_768:
        return POLYVECCOMPRESSEDBYTES_768
    if k == K_1024:
        return POLYVECCOMPRESSEDBYTES_1024
    return 0


def polyvec_reduce(mut r: Polyvec, k: Int):
    _require_valid_k(k)
    for i in range(k):
        poly_reduce(r.vec[i])


def polyvec_reduce_k[k: Int](mut r: Polyvec):
    comptime assert k == K_512 or k == K_768 or k == K_1024, "invalid ML-KEM k"
    comptime for i in range(k):
        poly_reduce(r.vec[i])


def polyvec_ntt(mut r: Polyvec, k: Int):
    _require_valid_k(k)
    for i in range(k):
        poly_ntt(r.vec[i])


def polyvec_ntt_k[k: Int](mut r: Polyvec):
    comptime assert k == K_512 or k == K_768 or k == K_1024, "invalid ML-KEM k"
    comptime for i in range(k):
        poly_ntt(r.vec[i])


def polyvec_invntt_tomont(mut r: Polyvec, k: Int):
    _require_valid_k(k)
    for i in range(k):
        poly_invntt_tomont(r.vec[i])


def polyvec_invntt_tomont_k[k: Int](mut r: Polyvec):
    comptime assert k == K_512 or k == K_768 or k == K_1024, "invalid ML-KEM k"
    comptime for i in range(k):
        poly_invntt_tomont(r.vec[i])


def polyvec_basemul_acc_montgomery(mut r: Poly, ref a: Polyvec, ref b: Polyvec, k: Int):
    _require_valid_k(k)
    var t = Poly()
    poly_basemul_montgomery(r, a.vec[0], b.vec[0])
    for i in range(1, k):
        poly_basemul_montgomery(t, a.vec[i], b.vec[i])
        poly_add_inplace(r, t)
    poly_reduce(r)
    _wipe_poly(t)


def polyvec_basemul_acc_montgomery_k[k: Int](mut r: Poly, ref a: Polyvec, ref b: Polyvec):
    comptime assert k == K_512 or k == K_768 or k == K_1024, "invalid ML-KEM k"
    var t = Poly()
    poly_basemul_montgomery(r, a.vec[0], b.vec[0])
    comptime for i in range(1, k):
        poly_basemul_montgomery(t, a.vec[i], b.vec[i])
        poly_add_inplace(r, t)
    poly_reduce(r)
    _wipe_poly(t)


def prf(key: Span[UInt8, ...], iv: UInt8, out_len: Int) raises -> List[UInt8]:
    if len(key) != SYMBYTES:
        raise Error("ML-KEM prf key must be 32 bytes")
    var input = StackBuffer[UInt8, SYMBYTES + 1]()
    for i in range(SYMBYTES):
        input.push_unchecked(key[i])
    input.push_unchecked(iv)
    try:
        return shake256(Span[UInt8, ...](unsafe_ptr=input.ptr(), length=input.len()), out_len)
    finally:
        zero_stack_u8(input)


def prf_into(mut out: StackBuffer[UInt8, ...], key: Span[UInt8, ...], iv: UInt8, out_len: Int
) raises:
    if len(key) != SYMBYTES:
        raise Error("ML-KEM prf key must be 32 bytes")
    var input = StackBuffer[UInt8, SYMBYTES + 1]()
    for i in range(SYMBYTES):
        input.push_unchecked(key[i])
    input.push_unchecked(iv)
    try:
        shake256_into(out, Span[UInt8, ...](unsafe_ptr=input.ptr(), length=input.len()), out_len)
    finally:
        zero_stack_u8(input)


def rkprf(key: Span[UInt8, ...], input: Span[UInt8, ...]) raises -> List[UInt8]:
    if len(key) != SYMBYTES:
        raise Error("ML-KEM rkprf key must be 32 bytes")
    if len(input) > CIPHERTEXTBYTES_MAX:
        raise Error("ML-KEM rkprf input too long")
    var buf = StackBuffer[UInt8, SYMBYTES + CIPHERTEXTBYTES_MAX]()
    for i in range(SYMBYTES):
        buf.push_unchecked(key[i])
    for i in range(len(input)):
        buf.push_unchecked(input[i])
    try:
        return shake256(Span[UInt8, ...](unsafe_ptr=buf.ptr(), length=buf.len()), SYMBYTES)
    finally:
        zero_stack_u8(buf)


def rkprf_into(mut out: StackBuffer[UInt8, SYMBYTES], key: Span[UInt8, ...], input: Span[UInt8, ...]
) raises:
    if len(key) != SYMBYTES:
        raise Error("ML-KEM rkprf key must be 32 bytes")
    if len(input) > CIPHERTEXTBYTES_MAX:
        raise Error("ML-KEM rkprf input too long")
    # SHAKE256 absorbs the rejection key followed by the ciphertext as consecutive inputs.
    var ctx = SHA3Context(1088)
    sha3_update(ctx, key)
    sha3_update(ctx, input)
    shake_finalize(ctx)
    shake_squeeze_prefix_into(ctx, out, SYMBYTES)


def hash_h_into(mut out: StackBuffer[UInt8, SYMBYTES], input: Span[UInt8, ...]):
    sha3_256_into(out, input)


def hash_g_into(mut out: StackBuffer[UInt8, 2 * SYMBYTES], input: Span[UInt8, ...]):
    sha3_512_into(out, input)


def xof(seed: Span[UInt8, ...], x: UInt8, y: UInt8, out_len: Int) raises -> List[UInt8]:
    if len(seed) != SYMBYTES:
        raise Error("ML-KEM xof seed must be 32 bytes")
    var extseed = StackBuffer[UInt8, SYMBYTES + 2]()
    for i in range(SYMBYTES):
        extseed.push_unchecked(seed[i])
    extseed.push_unchecked(x)
    extseed.push_unchecked(y)
    return shake128(Span[UInt8, ...](unsafe_ptr=extseed.ptr(), length=extseed.len()), out_len)


def rej_uniform(mut r: Poly, start: Int, buf: Span[UInt8, ...]) -> Int:
    if start < 0 or start > N:
        abort("ML-KEM rejection-sampling offset out of bounds")
    var ctr = start
    var pos = 0
    while ctr < N and pos + 3 <= len(buf):
        var val0 = (UInt16(buf[pos]) | (UInt16(buf[pos + 1]) << 8)) & 0xFFF
        var val1 = (UInt16(buf[pos + 1] >> 4) | (UInt16(buf[pos + 2]) << 4)) & 0xFFF
        pos += 3
        if val0 < UInt16(Q):
            r.coeffs[ctr] = Int16(val0)
            ctr += 1
        if ctr < N and val1 < UInt16(Q):
            r.coeffs[ctr] = Int16(val1)
            ctr += 1
    return ctr - start


def sample_ntt_into(mut out: Poly, seed: Span[UInt8, ...], x: UInt8, y: UInt8) raises:
    if len(seed) != SYMBYTES:
        raise Error("ML-KEM xof seed must be 32 bytes")

    # The seed and both indices fit in the first SHAKE128 block.
    var ctx = SHA3Context(1344)
    for i in range(SYMBYTES):
        ctx.buffer[i] = seed[i]
    ctx.buffer[SYMBYTES] = x
    ctx.buffer[SYMBYTES + 1] = y
    ctx.buffer_len = SYMBYTES + 2
    shake_finalize(ctx)

    var block = StackBuffer[UInt8, 504]()
    shake_squeeze_prefix_into(ctx, block, 504)
    var ctr = rej_uniform(out, 0, block.as_span())
    while ctr < N:
        shake_advance(ctx)
        shake_squeeze_prefix_into(ctx, block, 168)
        ctr += rej_uniform(out, ctr, block.as_span())


def poly_getnoise_eta1_512(mut r: Poly, seed: Span[UInt8, ...], iv: UInt8) raises:
    var buf = StackBuffer[UInt8, ETA1_512 * N // 4]()
    try:
        prf_into(buf, seed, iv, ETA1_512 * N // 4)
        poly_cbd_eta1_512(r, Span[UInt8, ...](unsafe_ptr=buf.ptr(), length=buf.len()))
    finally:
        zero_stack_u8(buf)


def poly_getnoise_eta1(mut r: Poly, seed: Span[UInt8, ...], iv: UInt8) raises:
    var buf = StackBuffer[UInt8, ETA1 * N // 4]()
    try:
        prf_into(buf, seed, iv, ETA1 * N // 4)
        poly_cbd_eta1(r, Span[UInt8, ...](unsafe_ptr=buf.ptr(), length=buf.len()))
    finally:
        zero_stack_u8(buf)


def poly_getnoise_eta2(mut r: Poly, seed: Span[UInt8, ...], iv: UInt8) raises:
    var buf = StackBuffer[UInt8, ETA2 * N // 4]()
    try:
        prf_into(buf, seed, iv, ETA2 * N // 4)
        poly_cbd_eta2(r, Span[UInt8, ...](unsafe_ptr=buf.ptr(), length=buf.len()))
    finally:
        zero_stack_u8(buf)


def gen_matrix(mut a: Array[Polyvec, K_MAX], seed: Span[UInt8, ...], transposed: Bool, k: Int
) raises:
    if not _valid_k(k):
        raise Error("ML-KEM gen_matrix invalid k")
    comptime if CompilationTarget.is_x86() and CompilationTarget._has_feature["avx2"]():
        if transposed:
            if k == K_512:
                gen_matrix_k_static[K_512, True](a, seed)
            elif k == K_768:
                gen_matrix_k_static[K_768, True](a, seed)
            else:
                gen_matrix_k_static[K_1024, True](a, seed)
        else:
            if k == K_512:
                gen_matrix_k_static[K_512, False](a, seed)
            elif k == K_768:
                gen_matrix_k_static[K_768, False](a, seed)
            else:
                gen_matrix_k_static[K_1024, False](a, seed)
        return
    for i in range(k):
        for j in range(k):
            if transposed:
                sample_ntt_into(a[i].vec[j], seed, UInt8(i), UInt8(j))
            else:
                sample_ntt_into(a[i].vec[j], seed, UInt8(j), UInt8(i))


def gen_matrix_k_static[k: Int, transposed: Bool](mut a: Array[Polyvec, K_MAX], seed: Span[UInt8, ...]) raises:
    comptime assert k == K_512 or k == K_768 or k == K_1024, "invalid ML-KEM k"
    comptime if CompilationTarget.is_x86() and CompilationTarget._has_feature["avx2"]():
        if len(seed) != SYMBYTES:
            raise Error("ML-KEM xof seed must be 32 bytes")
        for first in range(0, k*k - k*k%4, 4):
            _sample_matrix_x4[k, transposed](a, seed, first)
        comptime for index in range(k*k - k*k%4, k*k):
            comptime i = index // k
            comptime j = index % k
            comptime if transposed:
                sample_ntt_into(a[i].vec[j], seed, UInt8(i), UInt8(j))
            else:
                sample_ntt_into(a[i].vec[j], seed, UInt8(j), UInt8(i))
    else:
        comptime for i in range(k):
            comptime for j in range(k):
                comptime if transposed:
                    sample_ntt_into(a[i].vec[j], seed, UInt8(i), UInt8(j))
                else:
                    sample_ntt_into(a[i].vec[j], seed, UInt8(j), UInt8(i))


def _sample_matrix_x4[k: Int, transposed: Bool](
    mut a: Array[Polyvec, K_MAX], seed: Span[UInt8, ...], first: Int
):
    # Each public matrix entry draws samples from its own SHAKE128 stream.
    comptime Word4 = SIMD[DType.uint64, 4]
    var state = Array[Word4, 25](fill=Word4(0))
    comptime for word in range(4):
        var v = UInt64(0)
        comptime for byte in range(8):
            v |= UInt64(seed[word*8+byte]) << UInt64(8*byte)
        state[word] = Word4(v)
    comptime for lane in range(4):
        var row = (first+lane)//k
        var col = (first+lane)%k
        comptime if transposed:
            state[4][lane] = UInt64(row) | (UInt64(col) << 8) | (UInt64(0x1f) << 16)
        else:
            state[4][lane] = UInt64(col) | (UInt64(row) << 8) | (UInt64(0x1f) << 16)
    state[20] = Word4(0x8000000000000000)
    var counts = Array[Int, 4](fill=0)
    var block = StackBuffer[UInt8, 168](fill=0)
    while counts[0] < N or counts[1] < N or counts[2] < N or counts[3] < N:
        keccak_f1600_x4(state)
        comptime for lane in range(4):
            if counts[lane] < N:
                # Copy one 168-byte block from this lane in little-endian order.
                comptime for word in range(21):
                    block.ptr().unsafe_bitcast[UInt64]().unsafe_store[alignment=1](word, state[word][lane])
                var row = (first+lane)//k
                var col = (first+lane)%k
                counts[lane] += rej_uniform(a[row].vec[col], counts[lane], block.as_span())


struct KPKEEncryptionKey(Copyable):
    var pv: Polyvec
    var p: Array[UInt8, SYMBYTES]
    var k: Int

    def __init__(out self):
        self.pv = Polyvec()
        self.p = Array[UInt8, SYMBYTES](fill=0)
        self.k = 0


struct KPKEDecapsulationKey(Copyable):
    var pv: Polyvec
    var k: Int

    def __init__(out self):
        self.pv = Polyvec()
        self.k = 0


struct EncapsulationKey(Copyable):
    var pke_ek: KPKEEncryptionKey
    var raw_bytes: Array[UInt8, INDCPA_PUBLICKEYBYTES_MAX]
    var h: Array[UInt8, SYMBYTES]

    def __init__(out self):
        self.pke_ek = KPKEEncryptionKey()
        self.raw_bytes = Array[UInt8, INDCPA_PUBLICKEYBYTES_MAX](fill=0)
        self.h = Array[UInt8, SYMBYTES](fill=0)


struct DecapsulationKey(Copyable):
    var pke_dk: KPKEDecapsulationKey
    var ek: EncapsulationKey
    var z: Array[UInt8, SYMBYTES]

    def __init__(out self):
        self.pke_dk = KPKEDecapsulationKey()
        self.ek = EncapsulationKey()
        self.z = Array[UInt8, SYMBYTES](fill=0)

    def __deinit__(deinit self):
        _wipe_polyvec(self.pke_dk.pv, K_MAX)
        var z_ptr = self.z.unsafe_ptr()
        for i in range(SYMBYTES):
            z_ptr.unsafe_store[volatile=True](i, UInt8(0))


def pack_pk_stack(mut out: StackBuffer[UInt8, ...], ref pk: Polyvec, seed: Array[UInt8, SYMBYTES], k: Int
) -> Bool:
    var pk_len = polyvec_byte_size(k)
    if pk_len == 0 or out.remaining() < pk_len + SYMBYTES:
        return False
    polyvec_tobytes_stack(out, pk, k)
    var off = out.len()
    out.set_len(off + SYMBYTES)
    unsafe_memcpy(
        dest=out.ptr().unsafe_offset(off), src=seed.unsafe_ptr(), count=SYMBYTES
    )
    return True


def unpack_pk(mut pk: KPKEEncryptionKey, input: Span[UInt8, ...], k: Int) raises -> Bool:
    var pk_len = polyvec_byte_size(k)
    if pk_len == 0 or len(input) != pk_len + SYMBYTES:
        return False
    if not polyvec_frombytes(pk.pv, input[0:pk_len], k):
        return False
    for i in range(SYMBYTES):
        pk.p[i] = input[pk_len + i]
    pk.k = k
    return True


def pack_ciphertext_stack(mut out: StackBuffer[UInt8, CIPHERTEXTBYTES_MAX], ref b: Polyvec, ref v: Poly, k: Int
) raises -> Bool:
    var b_len = polyvec_compressed_byte_size(k)
    var v_len = poly_compressed_bytes(k)
    if b_len == 0 or v_len == 0 or out.remaining() < b_len + v_len:
        return False
    polyvec_compress_stack(out, b, k)
    poly_compress_stack(out, v, k)
    return True


def unpack_ciphertext(mut b: Polyvec, mut v: Poly, c: Span[UInt8, ...], k: Int) raises -> Bool:
    var b_len = polyvec_compressed_byte_size(k)
    var v_len = poly_compressed_bytes(k)
    if b_len == 0 or v_len == 0 or len(c) != b_len + v_len:
        return False
    polyvec_decompress(b, c[0:b_len], k)
    poly_decompress(v, c[b_len:b_len + v_len], k)
    return True


def k_pke_keygen(mut ek: KPKEEncryptionKey, mut dk: KPKEDecapsulationKey, d: Span[UInt8, ...], k: Int
) raises:
    if len(d) != SYMBYTES:
        raise Error("ML-KEM K-PKE keygen d must be 32 bytes")
    if k != K_512 and k != K_768 and k != K_1024:
        raise Error("ML-KEM invalid k")

    var g_input = StackBuffer[UInt8, SYMBYTES + 1]()
    var g = StackBuffer[UInt8, 2 * SYMBYTES]()
    var e = Polyvec()
    try:
        for i in range(SYMBYTES):
            g_input.push_unchecked(d[i])
        g_input.push_unchecked(UInt8(k))
        hash_g_into(g, g_input.as_span())
        var g_span = g.as_span()
        var rho = g_span[0:SYMBYTES]
        var sigma = g_span[SYMBYTES : 2 * SYMBYTES]

        var a = Array[Polyvec, K_MAX](fill=Polyvec())
        gen_matrix(a, rho, False, k)

        var nonce = UInt8(0)
        for i in range(k):
            if k == K_512:
                poly_getnoise_eta1_512(dk.pv.vec[i], sigma, nonce)
            else:
                poly_getnoise_eta1(dk.pv.vec[i], sigma, nonce)
            nonce += 1

        for i in range(k):
            if k == K_512:
                poly_getnoise_eta1_512(e.vec[i], sigma, nonce)
            else:
                poly_getnoise_eta1(e.vec[i], sigma, nonce)
            nonce += 1

        polyvec_ntt(dk.pv, k)
        polyvec_ntt(e, k)

        for i in range(k):
            polyvec_basemul_acc_montgomery(ek.pv.vec[i], a[i], dk.pv, k)
            poly_tomont(ek.pv.vec[i])

        for i in range(k):
            poly_add_inplace(ek.pv.vec[i], e.vec[i])
        polyvec_reduce(ek.pv, k)

        for i in range(SYMBYTES):
            ek.p[i] = rho[i]

        dk.k = k
        ek.k = k
    finally:
        zero_stack_u8(g_input)
        zero_stack_u8(g)
        _wipe_polyvec(e, k)


def k_pke_keygen_k[k: Int](mut ek: KPKEEncryptionKey, mut dk: KPKEDecapsulationKey, d: Span[UInt8, ...]) raises:
    comptime assert k == K_512 or k == K_768 or k == K_1024, "invalid ML-KEM k"
    if len(d) != SYMBYTES:
        raise Error("ML-KEM K-PKE keygen d must be 32 bytes")

    var g_input = StackBuffer[UInt8, SYMBYTES + 1]()
    var g = StackBuffer[UInt8, 2 * SYMBYTES]()
    var e = Polyvec()
    try:
        for i in range(SYMBYTES):
            g_input.push_unchecked(d[i])
        g_input.push_unchecked(UInt8(k))
        hash_g_into(g, g_input.as_span())
        var g_span = g.as_span()
        var rho = g_span[0:SYMBYTES]
        var sigma = g_span[SYMBYTES : 2 * SYMBYTES]

        var a = Array[Polyvec, K_MAX](fill=Polyvec())
        gen_matrix_k_static[k, False](a, rho)

        var nonce = UInt8(0)
        comptime for i in range(k):
            comptime if k == K_512:
                poly_getnoise_eta1_512(dk.pv.vec[i], sigma, nonce)
            else:
                poly_getnoise_eta1(dk.pv.vec[i], sigma, nonce)
            nonce += 1

        comptime for i in range(k):
            comptime if k == K_512:
                poly_getnoise_eta1_512(e.vec[i], sigma, nonce)
            else:
                poly_getnoise_eta1(e.vec[i], sigma, nonce)
            nonce += 1

        polyvec_ntt_k[k](dk.pv)
        polyvec_ntt_k[k](e)

        comptime for i in range(k):
            polyvec_basemul_acc_montgomery_k[k](ek.pv.vec[i], a[i], dk.pv)
            poly_tomont(ek.pv.vec[i])

        comptime for i in range(k):
            poly_add_inplace(ek.pv.vec[i], e.vec[i])
        polyvec_reduce_k[k](ek.pv)

        for i in range(SYMBYTES):
            ek.p[i] = rho[i]

        dk.k = k
        ek.k = k
    finally:
        zero_stack_u8(g_input)
        zero_stack_u8(g)
        _wipe_polyvec(e, k)


def k_pke_encrypt_into(mut ciphertext: StackBuffer[UInt8, CIPHERTEXTBYTES_MAX], ref ek: KPKEEncryptionKey, m: Span[UInt8, ...], r: Span[UInt8, ...]
) raises -> Bool:
    if len(m) != INDCPA_MSGBYTES or len(r) != SYMBYTES:
        return False
    var k = ek.k
    if k != K_512 and k != K_768 and k != K_1024:
        return False

    var message_poly = Poly()
    var epp = Poly()
    var v = Poly()
    var at = Array[Polyvec, K_MAX](fill=Polyvec())
    var sp = Polyvec()
    var ep = Polyvec()
    var b = Polyvec()

    try:
        poly_frommsg(message_poly, m)
        gen_matrix(at, ek.p, True, k)

        var nonce = UInt8(0)
        for i in range(k):
            if k == K_512:
                poly_getnoise_eta1_512(sp.vec[i], r, nonce)
            else:
                poly_getnoise_eta1(sp.vec[i], r, nonce)
            nonce += 1
        for i in range(k):
            poly_getnoise_eta2(ep.vec[i], r, nonce)
            nonce += 1
        poly_getnoise_eta2(epp, r, nonce)

        polyvec_ntt(sp, k)

        for i in range(k):
            polyvec_basemul_acc_montgomery(b.vec[i], at[i], sp, k)

        polyvec_basemul_acc_montgomery(v, ek.pv, sp, k)

        polyvec_invntt_tomont(b, k)
        poly_invntt_tomont(v)

        for i in range(k):
            poly_add_inplace(b.vec[i], ep.vec[i])
        poly_add_inplace(v, epp)
        poly_add_inplace(v, message_poly)
        polyvec_reduce(b, k)
        poly_reduce(v)

        return pack_ciphertext_stack(ciphertext, b, v, k)
    finally:
        _wipe_poly(message_poly)
        _wipe_poly(epp)
        _wipe_poly(v)
        _wipe_polyvec(sp, k)
        _wipe_polyvec(ep, k)
        _wipe_polyvec(b, k)


def k_pke_encrypt_into_k[k: Int](mut ciphertext: StackBuffer[UInt8, CIPHERTEXTBYTES_MAX], ref ek: KPKEEncryptionKey, m: Span[UInt8, ...], r: Span[UInt8, ...]) raises -> Bool:
    comptime assert k == K_512 or k == K_768 or k == K_1024, "invalid ML-KEM k"
    if len(m) != INDCPA_MSGBYTES or len(r) != SYMBYTES:
        return False
    if ek.k != k:
        return False

    var message_poly = Poly()
    var epp = Poly()
    var v = Poly()
    var at = Array[Polyvec, K_MAX](fill=Polyvec())
    var sp = Polyvec()
    var ep = Polyvec()
    var b = Polyvec()

    try:
        poly_frommsg(message_poly, m)
        gen_matrix_k_static[k, True](at, ek.p)

        var nonce = UInt8(0)
        comptime for i in range(k):
            comptime if k == K_512:
                poly_getnoise_eta1_512(sp.vec[i], r, nonce)
            else:
                poly_getnoise_eta1(sp.vec[i], r, nonce)
            nonce += 1
        comptime for i in range(k):
            poly_getnoise_eta2(ep.vec[i], r, nonce)
            nonce += 1
        poly_getnoise_eta2(epp, r, nonce)

        polyvec_ntt_k[k](sp)

        comptime for i in range(k):
            polyvec_basemul_acc_montgomery_k[k](b.vec[i], at[i], sp)

        polyvec_basemul_acc_montgomery_k[k](v, ek.pv, sp)

        polyvec_invntt_tomont_k[k](b)
        poly_invntt_tomont(v)

        comptime for i in range(k):
            poly_add_inplace(b.vec[i], ep.vec[i])
        poly_add_inplace(v, epp)
        poly_add_inplace(v, message_poly)
        polyvec_reduce_k[k](b)
        poly_reduce(v)

        return pack_ciphertext_stack(ciphertext, b, v, k)
    finally:
        _wipe_poly(message_poly)
        _wipe_poly(epp)
        _wipe_poly(v)
        _wipe_polyvec(sp, k)
        _wipe_polyvec(ep, k)
        _wipe_polyvec(b, k)


def k_pke_decrypt_msg(mut plaintext: StackBuffer[UInt8, SYMBYTES], ref dk: KPKEDecapsulationKey, c: Span[UInt8, ...]
) raises -> Bool:
    var k = dk.k
    if k != K_512 and k != K_768 and k != K_1024:
        return False

    var b = Polyvec()
    var v = Poly()
    var mp = Poly()
    try:
        if not unpack_ciphertext(b, v, c, k):
            return False

        polyvec_ntt(b, k)
        polyvec_basemul_acc_montgomery(mp, dk.pv, b, k)
        poly_invntt_tomont(mp)

        poly_sub_from(mp, v)
        poly_reduce(mp)
        poly_tomsg_stack(plaintext, mp)
        return True
    finally:
        # The ciphertext reveals b and v. Only mp needs wiping.
        _wipe_poly(mp)


def k_pke_decrypt_msg_k[k: Int](mut plaintext: StackBuffer[UInt8, SYMBYTES], ref dk: KPKEDecapsulationKey, c: Span[UInt8, ...]) raises -> Bool:
    comptime assert k == K_512 or k == K_768 or k == K_1024, "invalid ML-KEM k"
    if dk.k != k:
        return False

    var b = Polyvec()
    var v = Poly()
    var mp = Poly()
    try:
        if not unpack_ciphertext(b, v, c, k):
            return False

        polyvec_ntt_k[k](b)
        polyvec_basemul_acc_montgomery_k[k](mp, dk.pv, b)
        poly_invntt_tomont(mp)

        poly_sub_from(mp, v)
        poly_reduce(mp)
        poly_tomsg_stack(plaintext, mp)
        return True
    finally:
        # The ciphertext reveals b and v. Only mp needs wiping.
        _wipe_poly(mp)


def kem_keygen_internal(seed: Span[UInt8, ...], k: Int) raises -> DecapsulationKey:
    if len(seed) != 2 * SYMBYTES:
        raise Error("ML-KEM keygen seed must be d || z")
    var dk = DecapsulationKey()
    var d = seed[0:SYMBYTES]
    var z = seed[SYMBYTES:2 * SYMBYTES]
    k_pke_keygen(dk.ek.pke_ek, dk.pke_dk, d, k)

    var ek_bytes = StackBuffer[UInt8, INDCPA_PUBLICKEYBYTES_MAX]()
    if not pack_pk_stack(ek_bytes, dk.ek.pke_ek.pv, dk.ek.pke_ek.p, k):
        raise Error("ML-KEM failed to pack public key")
    unsafe_memcpy(
        dest=dk.ek.raw_bytes.unsafe_ptr(), src=ek_bytes.ptr(), count=ek_bytes.len()
    )
    var h = StackBuffer[UInt8, SYMBYTES]()
    hash_h_into(h, Span[UInt8, ...](unsafe_ptr=ek_bytes.ptr(), length=ek_bytes.len()))
    for i in range(SYMBYTES):
        dk.ek.h[i] = h[i]
        dk.z[i] = z[i]
    return dk^


def kem_keygen_internal_k[k: Int](seed: Span[UInt8, ...]) raises -> DecapsulationKey:
    comptime assert k == K_512 or k == K_768 or k == K_1024, "invalid ML-KEM k"
    if len(seed) != 2 * SYMBYTES:
        raise Error("ML-KEM keygen seed must be d || z")
    var dk = DecapsulationKey()
    var d = seed[0:SYMBYTES]
    var z = seed[SYMBYTES:2 * SYMBYTES]
    k_pke_keygen_k[k](dk.ek.pke_ek, dk.pke_dk, d)

    var ek_bytes = StackBuffer[UInt8, INDCPA_PUBLICKEYBYTES_MAX]()
    if not pack_pk_stack(ek_bytes, dk.ek.pke_ek.pv, dk.ek.pke_ek.p, k):
        raise Error("ML-KEM failed to pack public key")
    unsafe_memcpy(
        dest=dk.ek.raw_bytes.unsafe_ptr(), src=ek_bytes.ptr(), count=ek_bytes.len()
    )
    var h = StackBuffer[UInt8, SYMBYTES]()
    hash_h_into(h, Span[UInt8, ...](unsafe_ptr=ek_bytes.ptr(), length=ek_bytes.len()))
    for i in range(SYMBYTES):
        dk.ek.h[i] = h[i]
        dk.z[i] = z[i]
    return dk^


def encapsulation_key_bytes_into(mut out: StackBuffer[UInt8, INDCPA_PUBLICKEYBYTES_MAX], ref dk: DecapsulationKey
) -> Bool:
    out.clear()
    var pv_len = polyvec_byte_size(dk.pke_dk.k)
    if pv_len == 0 or dk.ek.pke_ek.k != dk.pke_dk.k:
        return False
    var ek_len = pv_len + SYMBYTES
    out.set_len(ek_len)
    unsafe_memcpy(dest=out.ptr(), src=dk.ek.raw_bytes.unsafe_ptr(), count=ek_len)
    return True


def decapsulation_key_expanded_bytes_into(mut out: StackBuffer[UInt8, DECAPSKEYBYTES_MAX], ref dk: DecapsulationKey) -> Bool:
    out.clear()
    var k = dk.pke_dk.k
    var dk_len = _decapsulation_key_size(k)
    if dk_len == 0:
        return False
    polyvec_tobytes_stack(out, dk.pke_dk.pv, k)
    var ek_len = polyvec_byte_size(k) + SYMBYTES
    var off = out.len()
    out.set_len(off + ek_len + 2 * SYMBYTES)
    unsafe_memcpy(
        dest=out.ptr().unsafe_offset(off),
        src=dk.ek.raw_bytes.unsafe_ptr(),
        count=ek_len,
    )
    unsafe_memcpy(
        dest=out.ptr().unsafe_offset(off + ek_len),
        src=dk.ek.h.unsafe_ptr(),
        count=SYMBYTES,
    )
    unsafe_memcpy(
        dest=out.ptr().unsafe_offset(off + ek_len + SYMBYTES),
        src=dk.z.unsafe_ptr(),
        count=SYMBYTES,
    )
    return True


def _parameter_set_k(parameter_set: String) raises -> Int:
    if parameter_set == "ML-KEM-512":
        return K_512
    if parameter_set == "ML-KEM-768":
        return K_768
    if parameter_set == "ML-KEM-1024":
        return K_1024
    raise Error("ML-KEM unsupported parameter set")


def _ciphertext_size(k: Int) -> Int:
    if k == K_512:
        return CIPHERTEXTBYTES_512
    if k == K_768:
        return CIPHERTEXTBYTES_768
    if k == K_1024:
        return CIPHERTEXTBYTES_1024
    return 0


def _decapsulation_key_size(k: Int) -> Int:
    if k == K_512:
        return DECAPSKEYBYTES_512
    if k == K_768:
        return DECAPSKEYBYTES_768
    if k == K_1024:
        return DECAPSKEYBYTES_1024
    return 0


def _bytes_diff(a: Span[UInt8, ...], b: Span[UInt8, ...]) -> UInt8:
    comptime W = simd_width_of[DType.uint8]()
    var diff = UInt8(1) if len(a) != len(b) else UInt8(0)
    var n = len(a)
    if len(b) < n:
        n = len(b)
    var ap = a.unsafe_ptr()
    var bp = b.unsafe_ptr()
    var acc = SIMD[DType.uint8, W](0)
    var i = 0
    while i + W <= n:
        acc |= ap.unsafe_load[width=W](i) ^ bp.unsafe_load[width=W](i)
        i += W
    diff |= acc.reduce_or()
    while i < n:
        diff |= ap[unsafe_offset=i] ^ bp[unsafe_offset=i]
        i += 1
    return diff


@always_inline
def _ct_is_zero_u8(x: UInt8) -> UInt8:
    var y = UInt32(x)
    return UInt8(((y | (UInt32(0) - y)) >> 31) ^ 1)


@always_inline
def _ct_select_u8(a: UInt8, b: UInt8, choice: UInt8) -> UInt8:
    # Read both secrets and use a mask to select one without branching on validity.
    var mask = UInt8(inlined_assembly[
        "", UInt32, constraints="=r,0", has_side_effect=True
    ](UInt32(0) - UInt32(choice & 1)))
    return a ^ (mask & (a ^ b))


def decapsulation_key_decode(mut dk: DecapsulationKey, input: Span[UInt8, ...], k: Int) raises -> Bool:
    var dk_len = _decapsulation_key_size(k)
    var sk_len = polyvec_byte_size(k)
    var ek_len = polyvec_byte_size(k) + SYMBYTES
    if dk_len == 0 or len(input) != dk_len:
        return False
    if not polyvec_frombytes(dk.pke_dk.pv, input[0:sk_len], k):
        return False
    dk.pke_dk.k = k
    if not unpack_pk(dk.ek.pke_ek, input[sk_len:sk_len + ek_len], k):
        return False
    for i in range(ek_len):
        dk.ek.raw_bytes[i] = input[sk_len + i]
    var h = StackBuffer[UInt8, SYMBYTES]()
    hash_h_into(h, input[sk_len:sk_len + ek_len])
    var h_diff = UInt8(0)
    for i in range(SYMBYTES):
        dk.ek.h[i] = input[sk_len + ek_len + i]
        dk.z[i] = input[sk_len + ek_len + SYMBYTES + i]
        h_diff |= dk.ek.h[i] ^ h[i]
    if h_diff != 0:
        return False
    return True


def mlkem_keygen_seed_into(mut ek_out: StackBuffer[UInt8, INDCPA_PUBLICKEYBYTES_MAX], mut dk_out: StackBuffer[UInt8, DECAPSKEYBYTES_MAX], seed: Span[UInt8, ...], parameter_set: String
) raises -> Bool:
    ek_out.clear()
    dk_out.clear()
    var k = _parameter_set_k(parameter_set)
    var dk = kem_keygen_internal(seed, k)
    if not encapsulation_key_bytes_into(ek_out, dk):
        return False
    if not decapsulation_key_expanded_bytes_into(dk_out, dk):
        zero_stack_u8(ek_out)
        return False
    return True


def mlkem_keygen_seed_into_k[k: Int](mut ek_out: StackBuffer[UInt8, INDCPA_PUBLICKEYBYTES_MAX], mut dk_out: StackBuffer[UInt8, DECAPSKEYBYTES_MAX], seed: Span[UInt8, ...]) raises -> Bool:
    comptime assert k == K_512 or k == K_768 or k == K_1024, "invalid ML-KEM k"
    ek_out.clear()
    dk_out.clear()
    var dk = kem_keygen_internal_k[k](seed)
    if not encapsulation_key_bytes_into(ek_out, dk):
        return False
    if not decapsulation_key_expanded_bytes_into(dk_out, dk):
        zero_stack_u8(ek_out)
        return False
    return True


def mlkem_keygen_seed(seed: Span[UInt8, ...], parameter_set: String) raises -> Tuple[List[UInt8], List[UInt8]]:
    var ek_buf = StackBuffer[UInt8, INDCPA_PUBLICKEYBYTES_MAX]()
    var dk_buf = StackBuffer[UInt8, DECAPSKEYBYTES_MAX]()
    try:
        if not mlkem_keygen_seed_into(ek_buf, dk_buf, seed, parameter_set):
            return (List[UInt8](), List[UInt8]())

        var ek = List[UInt8](capacity=ek_buf.len())
        for i in range(ek_buf.len()):
            ek.append(ek_buf[i])
        var dk = List[UInt8](capacity=dk_buf.len())
        for i in range(dk_buf.len()):
            dk.append(dk_buf[i])
        return (ek^, dk^)
    finally:
        zero_stack_u8(ek_buf)
        zero_stack_u8(dk_buf)




def mlkem_keygen(parameter_set: String
) raises -> Tuple[List[UInt8], List[UInt8]]:
    """Generate an ML-KEM keypair from fresh OS randomness (FIPS 203, sec. 7.1)."""
    var seed = random_bytes(2 * SYMBYTES)
    try:
        return mlkem_keygen_seed(Span[UInt8, ...](seed), parameter_set)
    finally:
        zero_list_u8(seed)


def _mlkem_keygen_random_k[k: Int]() raises -> Tuple[List[UInt8], List[UInt8]]:
    comptime assert _valid_k(k), "invalid ML-KEM k"
    var seed = random_bytes(2 * SYMBYTES)
    var ek_buf = StackBuffer[UInt8, INDCPA_PUBLICKEYBYTES_MAX]()
    var dk_buf = StackBuffer[UInt8, DECAPSKEYBYTES_MAX]()
    try:
        if not mlkem_keygen_seed_into_k[k](ek_buf, dk_buf, Span[UInt8, ...](seed)):
            return (List[UInt8](), List[UInt8]())
        var ek = List[UInt8](capacity=ek_buf.len())
        for i in range(ek_buf.len()):
            ek.append(ek_buf[i])
        var dk = List[UInt8](capacity=dk_buf.len())
        for i in range(dk_buf.len()):
            dk.append(dk_buf[i])
        return (ek^, dk^)
    finally:
        zero_list_u8(seed)
        zero_stack_u8(ek_buf)
        zero_stack_u8(dk_buf)


def mlkem512_keygen() raises -> Tuple[List[UInt8], List[UInt8]]:
    """Generate an ML-KEM-512 keypair (k = 2) (FIPS 203, Table 2)."""
    return _mlkem_keygen_random_k[K_512]()


def mlkem768_keygen() raises -> Tuple[List[UInt8], List[UInt8]]:
    """Generate an ML-KEM-768 keypair (k = 3) (FIPS 203, Table 2)."""
    return _mlkem_keygen_random_k[K_768]()


def mlkem1024_keygen() raises -> Tuple[List[UInt8], List[UInt8]]:
    """Generate an ML-KEM-1024 keypair (k = 4) (FIPS 203, Table 2)."""
    return _mlkem_keygen_random_k[K_1024]()




def mlkem_encaps(ek_bytes: Span[UInt8, ...], parameter_set: String) raises -> Tuple[List[UInt8], List[UInt8], Bool]:
    """Encapsulate with fresh randomness, returning (ciphertext, shared_secret, valid) (FIPS 203,
    sec. 7.2).
    """
    var m = random_bytes(SYMBYTES)
    try:
        var result = mlkem_encaps_seed(ek_bytes, Span[UInt8, ...](m), parameter_set)
        return result^
    finally:
        zero_list_u8(m)


def _mlkem_encaps_random_k[k: Int](ek_bytes: Span[UInt8, ...]) raises -> Tuple[List[UInt8], List[UInt8], Bool]:
    comptime assert _valid_k(k), "invalid ML-KEM k"
    var m = random_bytes(SYMBYTES)
    var shared_buf = StackBuffer[UInt8, SYMBYTES]()
    var ciphertext_buf = StackBuffer[UInt8, CIPHERTEXTBYTES_MAX]()
    try:
        if not mlkem_encaps_seed_into_k[k](ciphertext_buf, shared_buf, ek_bytes, Span[UInt8, ...](m)):
            return (List[UInt8](), List[UInt8](), False)
        var ciphertext = List[UInt8](capacity=ciphertext_buf.len())
        for i in range(ciphertext_buf.len()):
            ciphertext.append(ciphertext_buf[i])
        var shared = List[UInt8](capacity=SYMBYTES)
        for i in range(SYMBYTES):
            shared.append(shared_buf[i])
        return (ciphertext^, shared^, True)
    finally:
        zero_list_u8(m)
        zero_stack_u8(shared_buf)
        zero_stack_u8(ciphertext_buf)


def mlkem512_encaps(ek_bytes: Span[UInt8, ...]) raises -> Tuple[List[UInt8], List[UInt8], Bool]:
    """Encapsulate for ML-KEM-512, returning (ciphertext, shared_secret, valid) (FIPS 203, sec.
    7.2).
    """
    return _mlkem_encaps_random_k[K_512](ek_bytes)


def mlkem768_encaps(ek_bytes: Span[UInt8, ...]) raises -> Tuple[List[UInt8], List[UInt8], Bool]:
    """Encapsulate for ML-KEM-768, returning (ciphertext, shared_secret, valid) (FIPS 203, sec.
    7.2).
    """
    return _mlkem_encaps_random_k[K_768](ek_bytes)


def mlkem1024_encaps(ek_bytes: Span[UInt8, ...]) raises -> Tuple[List[UInt8], List[UInt8], Bool]:
    """Encapsulate for ML-KEM-1024, returning (ciphertext, shared_secret, valid) (FIPS 203, sec.
    7.2).
    """
    return _mlkem_encaps_random_k[K_1024](ek_bytes)


def mlkem_encaps_seed_into(
    mut ciphertext_out: StackBuffer[UInt8, CIPHERTEXTBYTES_MAX],
    mut shared_out: StackBuffer[UInt8, SYMBYTES],
    ek_bytes: Span[UInt8, ...],
    m: Span[UInt8, ...],
    parameter_set: String
) raises -> Bool:
    ciphertext_out.clear()
    shared_out.clear()
    var k = _parameter_set_k(parameter_set)
    if len(m) != SYMBYTES:
        return False

    var ek = KPKEEncryptionKey()
    if not unpack_pk(ek, ek_bytes, k):
        return False

    var h = StackBuffer[UInt8, SYMBYTES]()
    var g_input = StackBuffer[UInt8, 2 * SYMBYTES]()
    var g = StackBuffer[UInt8, 2 * SYMBYTES]()
    var ok = False
    try:
        hash_h_into(h, ek_bytes)
        for i in range(SYMBYTES):
            g_input.push_unchecked(m[i])
        for i in range(SYMBYTES):
            g_input.push_unchecked(h[i])
        hash_g_into(g, g_input.as_span())
        for i in range(SYMBYTES):
            shared_out.push_unchecked(g[i])
        ok = k_pke_encrypt_into(ciphertext_out, ek, m, g.as_span()[SYMBYTES : 2 * SYMBYTES])
        return ok
    finally:
        zero_stack_u8(g_input)
        zero_stack_u8(g)
        if not ok:
            zero_stack_u8(shared_out)
            zero_stack_u8(ciphertext_out)


def mlkem_encaps_seed_into_k[k: Int](mut ciphertext_out: StackBuffer[UInt8, CIPHERTEXTBYTES_MAX], mut shared_out: StackBuffer[UInt8, SYMBYTES], ek_bytes: Span[UInt8, ...], m: Span[UInt8, ...]) raises -> Bool:
    comptime assert k == K_512 or k == K_768 or k == K_1024, "invalid ML-KEM k"
    ciphertext_out.clear()
    shared_out.clear()
    if len(m) != SYMBYTES:
        return False

    var ek = KPKEEncryptionKey()
    if not unpack_pk(ek, ek_bytes, k):
        return False

    var h = StackBuffer[UInt8, SYMBYTES]()
    var g_input = StackBuffer[UInt8, 2 * SYMBYTES]()
    var g = StackBuffer[UInt8, 2 * SYMBYTES]()
    var ok = False
    try:
        hash_h_into(h, ek_bytes)
        for i in range(SYMBYTES):
            g_input.push_unchecked(m[i])
        for i in range(SYMBYTES):
            g_input.push_unchecked(h[i])
        hash_g_into(g, g_input.as_span())
        for i in range(SYMBYTES):
            shared_out.push_unchecked(g[i])
        ok = k_pke_encrypt_into_k[k](ciphertext_out, ek, m, g.as_span()[SYMBYTES : 2 * SYMBYTES])
        return ok
    finally:
        zero_stack_u8(g_input)
        zero_stack_u8(g)
        if not ok:
            zero_stack_u8(shared_out)
            zero_stack_u8(ciphertext_out)


def _mlkem_encaps_seed_order(
    ek_bytes: Span[UInt8, ...], m: Span[UInt8, ...], parameter_set: String,
    vector_order: Bool
) raises -> Tuple[List[UInt8], List[UInt8], Bool]:
    var shared_buf = StackBuffer[UInt8, SYMBYTES]()
    var ciphertext_buf = StackBuffer[UInt8, CIPHERTEXTBYTES_MAX]()
    try:
        if not mlkem_encaps_seed_into(ciphertext_buf, shared_buf, ek_bytes, m, parameter_set):
            return (List[UInt8](), List[UInt8](), False)

        var shared = List[UInt8](capacity=SYMBYTES)
        for i in range(SYMBYTES):
            shared.append(shared_buf[i])
        var ciphertext = List[UInt8](capacity=ciphertext_buf.len())
        for i in range(ciphertext_buf.len()):
            ciphertext.append(ciphertext_buf[i])
        if vector_order:
            return (shared^, ciphertext^, True)
        return (ciphertext^, shared^, True)
    finally:
        zero_stack_u8(shared_buf)
        zero_stack_u8(ciphertext_buf)


def mlkem_encaps_seed_vector_order(ek_bytes: Span[UInt8, ...], m: Span[UInt8, ...], parameter_set: String) raises -> Tuple[List[UInt8], List[UInt8], Bool]:
    # ACVP vector helpers return (shared_secret, ciphertext, valid).
    return _mlkem_encaps_seed_order(ek_bytes, m, parameter_set, True)


def mlkem_encaps_seed_vector(ek_bytes: Span[UInt8, ...], m: Span[UInt8, ...], parameter_set: String) raises -> Tuple[List[UInt8], List[UInt8], Bool]:
    return mlkem_encaps_seed_vector_order(ek_bytes, m, parameter_set)


def mlkem_encaps_seed(ek_bytes: Span[UInt8, ...], m: Span[UInt8, ...], parameter_set: String) raises -> Tuple[List[UInt8], List[UInt8], Bool]:
    # The public API returns (ciphertext, shared_secret, valid).
    return _mlkem_encaps_seed_order(ek_bytes, m, parameter_set, False)


def mlkem_decaps_into(mut shared_out: StackBuffer[UInt8, SYMBYTES], dk_bytes: Span[UInt8, ...], ciphertext: Span[UInt8, ...], parameter_set: String
) raises -> Bool:
    shared_out.clear()
    var k = _parameter_set_k(parameter_set)
    if len(ciphertext) != _ciphertext_size(k):
        return False

    var dk = DecapsulationKey()
    if not decapsulation_key_decode(dk, dk_bytes, k):
        return False

    var m = StackBuffer[UInt8, SYMBYTES]()
    var g_input = StackBuffer[UInt8, 2 * SYMBYTES]()
    var g = StackBuffer[UInt8, 2 * SYMBYTES]()
    var ct_check = StackBuffer[UInt8, CIPHERTEXTBYTES_MAX]()
    var rejection = StackBuffer[UInt8, SYMBYTES]()
    try:
        if not k_pke_decrypt_msg(m, dk.pke_dk, ciphertext):
            return False

        for i in range(SYMBYTES):
            g_input.push_unchecked(m[i])
        for i in range(SYMBYTES):
            g_input.push_unchecked(dk.ek.h[i])
        hash_g_into(g, g_input.as_span())

        if not k_pke_encrypt_into(
            ct_check, dk.ek.pke_ek, m.as_span(), g.as_span()[SYMBYTES : 2 * SYMBYTES]
        ):
            return False

        rkprf_into(rejection, Span[UInt8, ...](dk.z), ciphertext)
        var equal = _ct_is_zero_u8(_bytes_diff(ct_check.as_span(), ciphertext))
        for i in range(SYMBYTES):
            shared_out.push_unchecked(_ct_select_u8(rejection[i], g[i], equal))
        return True
    finally:
        zero_stack_u8(m)
        zero_stack_u8(g_input)
        zero_stack_u8(g)
        zero_stack_u8(ct_check)
        zero_stack_u8(rejection)


def mlkem_decaps_into_k[k: Int](mut shared_out: StackBuffer[UInt8, SYMBYTES], dk_bytes: Span[UInt8, ...], ciphertext: Span[UInt8, ...]) raises -> Bool:
    comptime assert k == K_512 or k == K_768 or k == K_1024, "invalid ML-KEM k"
    shared_out.clear()
    if len(ciphertext) != _ciphertext_size(k):
        return False

    var dk = DecapsulationKey()
    if not decapsulation_key_decode(dk, dk_bytes, k):
        return False

    var m = StackBuffer[UInt8, SYMBYTES]()
    var g_input = StackBuffer[UInt8, 2 * SYMBYTES]()
    var g = StackBuffer[UInt8, 2 * SYMBYTES]()
    var ct_check = StackBuffer[UInt8, CIPHERTEXTBYTES_MAX]()
    var rejection = StackBuffer[UInt8, SYMBYTES]()
    try:
        if not k_pke_decrypt_msg_k[k](m, dk.pke_dk, ciphertext):
            return False

        for i in range(SYMBYTES):
            g_input.push_unchecked(m[i])
        for i in range(SYMBYTES):
            g_input.push_unchecked(dk.ek.h[i])
        hash_g_into(g, g_input.as_span())

        if not k_pke_encrypt_into_k[k](
            ct_check, dk.ek.pke_ek, m.as_span(), g.as_span()[SYMBYTES : 2 * SYMBYTES]
        ):
            return False

        rkprf_into(rejection, Span[UInt8, ...](dk.z), ciphertext)
        var equal = _ct_is_zero_u8(_bytes_diff(ct_check.as_span(), ciphertext))
        for i in range(SYMBYTES):
            shared_out.push_unchecked(_ct_select_u8(rejection[i], g[i], equal))
        return True
    finally:
        zero_stack_u8(m)
        zero_stack_u8(g_input)
        zero_stack_u8(g)
        zero_stack_u8(ct_check)
        zero_stack_u8(rejection)


def mlkem_decaps(dk_bytes: Span[UInt8, ...], ciphertext: Span[UInt8, ...], parameter_set: String
) raises -> Tuple[List[UInt8], Bool]:
    """Return the 32-byte rejection secret if re-encryption gives a different ciphertext."""
    var shared_buf = StackBuffer[UInt8, SYMBYTES]()
    if not mlkem_decaps_into(shared_buf, dk_bytes, ciphertext, parameter_set):
        zero_stack_u8(shared_buf)
        return (List[UInt8](), False)

    var shared = List[UInt8](capacity=SYMBYTES)
    for i in range(SYMBYTES):
        shared.append(shared_buf[i])
    zero_stack_u8(shared_buf)
    return (shared^, True)


def mlkem512_decaps(dk_bytes: Span[UInt8, ...], ciphertext: Span[UInt8, ...]) raises -> Tuple[List[UInt8], Bool]:
    """Decapsulate an ML-KEM-512 ciphertext with implicit rejection (FIPS 203, sec. 7.3)."""
    var shared_buf = StackBuffer[UInt8, SYMBYTES]()
    if not mlkem_decaps_into_k[K_512](shared_buf, dk_bytes, ciphertext):
        zero_stack_u8(shared_buf)
        return (List[UInt8](), False)
    var shared = List[UInt8](capacity=SYMBYTES)
    for i in range(SYMBYTES):
        shared.append(shared_buf[i])
    zero_stack_u8(shared_buf)
    return (shared^, True)


def mlkem768_decaps(dk_bytes: Span[UInt8, ...], ciphertext: Span[UInt8, ...]) raises -> Tuple[List[UInt8], Bool]:
    """Decapsulate an ML-KEM-768 ciphertext with implicit rejection (FIPS 203, sec. 7.3)."""
    var shared_buf = StackBuffer[UInt8, SYMBYTES]()
    if not mlkem_decaps_into_k[K_768](shared_buf, dk_bytes, ciphertext):
        zero_stack_u8(shared_buf)
        return (List[UInt8](), False)
    var shared = List[UInt8](capacity=SYMBYTES)
    for i in range(SYMBYTES):
        shared.append(shared_buf[i])
    zero_stack_u8(shared_buf)
    return (shared^, True)


def mlkem1024_decaps(dk_bytes: Span[UInt8, ...], ciphertext: Span[UInt8, ...]) raises -> Tuple[List[UInt8], Bool]:
    """Decapsulate an ML-KEM-1024 ciphertext with implicit rejection (FIPS 203, sec. 7.3)."""
    var shared_buf = StackBuffer[UInt8, SYMBYTES]()
    if not mlkem_decaps_into_k[K_1024](shared_buf, dk_bytes, ciphertext):
        zero_stack_u8(shared_buf)
        return (List[UInt8](), False)
    var shared = List[UInt8](capacity=SYMBYTES)
    for i in range(SYMBYTES):
        shared.append(shared_buf[i])
    zero_stack_u8(shared_buf)
    return (shared^, True)
