"""ML-DSA key generation, signing and verification (FIPS 204).

Signing time varies with the number of attempts. Each bounds check scans the
whole polynomial. Volatile stores wipe the temporary buffers on exit.
"""

from std.collections import List
from std.builtin.globals import global_constant
from std.memory import unsafe_memset_zero
from std.os import abort
from std.sys import CompilationTarget
from .sha3 import (
    keccak_f1600_x4,
    SHA3Context,
    sha3_update,
    shake_advance,
    shake_final,
    shake_finalize,
    shake_squeeze_prefix_into,
    shake256,
    shake256_into,
)
from .random import random_bytes
from .utils import (
    StackBuffer,
    ct_barrier_u64,
    volatile_wipe,
    zero_list_u8,
    zero_stack_u8,
)

comptime MLDSA44_PUBLICKEYBYTES = 1312
comptime MLDSA44_SECRETKEYBYTES = 2560
comptime MLDSA44_BYTES = 2420
comptime MLDSA65_PUBLICKEYBYTES = 1952
comptime MLDSA65_SECRETKEYBYTES = 4032
comptime MLDSA65_BYTES = 3309
comptime MLDSA87_PUBLICKEYBYTES = 2592
comptime MLDSA87_SECRETKEYBYTES = 4896
comptime MLDSA87_BYTES = 4627
comptime MLDSA_SEEDBYTES = 32
comptime MLDSA_RNDBYTES = 32
comptime MLDSA_CRHBYTES = 64
comptime MLDSA_Y_SAMPLE_BYTES_MAX = 640

comptime Q: UInt32 = 8380417
comptime RR: UInt32 = 2365951
comptime Q_NEG_INV: UInt32 = 4236238847
comptime ONE: UInt32 = 4193792
comptime MINUS_ONE: UInt32 = 4186625
comptime N = 256
comptime MAX_K = 8
comptime MAX_L = 7
comptime DSAPoly = Array[UInt32, N]
comptime DSAHintRow = Array[UInt8, N]
comptime DSAHintVec = Array[DSAHintRow, MAX_K]


comptime ZETAS_TABLE: Array[UInt32, 256] = [
    4193792, 25847, 5771523, 7861508, 237124, 7602457, 7504169, 466468,
    1826347, 2353451, 8021166, 6288512, 3119733, 5495562, 3111497, 2680103,
    2725464, 1024112, 7300517, 3585928, 7830929, 7260833, 2619752, 6271868,
    6262231, 4520680, 6980856, 5102745, 1757237, 8360995, 4010497, 280005,
    2706023, 95776, 3077325, 3530437, 6718724, 4788269, 5842901, 3915439,
    4519302, 5336701, 3574422, 5512770, 3539968, 8079950, 2348700, 7841118,
    6681150, 6736599, 3505694, 4558682, 3507263, 6239768, 6779997, 3699596,
    811944, 531354, 954230, 3881043, 3900724, 5823537, 2071892, 5582638,
    4450022, 6851714, 4702672, 5339162, 6927966, 3475950, 2176455, 6795196,
    7122806, 1939314, 4296819, 7380215, 5190273, 5223087, 4747489, 126922,
    3412210, 7396998, 2147896, 2715295, 5412772, 4686924, 7969390, 5903370,
    7709315, 7151892, 8357436, 7072248, 7998430, 1349076, 1852771, 6949987,
    5037034, 264944, 508951, 3097992, 44288, 7280319, 904516, 3958618,
    4656075, 8371839, 1653064, 5130689, 2389356, 8169440, 759969, 7063561,
    189548, 4827145, 3159746, 6529015, 5971092, 8202977, 1315589, 1341330,
    1285669, 6795489, 7567685, 6940675, 5361315, 4499357, 4751448, 3839961,
    2091667, 3407706, 2316500, 3817976, 5037939, 2244091, 5933984, 4817955,
    266997, 2434439, 7144689, 3513181, 4860065, 4621053, 7183191, 5187039,
    900702, 1859098, 909542, 819034, 495491, 6767243, 8337157, 7857917,
    7725090, 5257975, 2031748, 3207046, 4823422, 7855319, 7611795, 4784579,
    342297, 286988, 5942594, 4108315, 3437287, 5038140, 1735879, 203044,
    2842341, 2691481, 5790267, 1265009, 4055324, 1247620, 2486353, 1595974,
    4613401, 1250494, 2635921, 4832145, 5386378, 1869119, 1903435, 7329447,
    7047359, 1237275, 5062207, 6950192, 7929317, 1312455, 3306115, 6417775,
    7100756, 1917081, 5834105, 7005614, 1500165, 777191, 2235880, 3406031,
    7838005, 5548557, 6709241, 6533464, 5796124, 4656147, 594136, 4603424,
    6366809, 2432395, 2454455, 8215696, 1957272, 3369112, 185531, 7173032,
    5196991, 162844, 1616392, 3014001, 810149, 1652634, 4686184, 6581310,
    5341501, 3523897, 3866901, 269760, 2213111, 7404533, 1717735, 472078,
    7953734, 1723600, 6577327, 1910376, 6712985, 7276084, 8119771, 4546524,
    5441381, 6144432, 7959518, 6094090, 183443, 7403526, 1612842, 4834730,
    7826001, 3919660, 8332111, 7018208, 3937738, 1400424, 7534263, 1976782
]


@always_inline
def _zeta(i: Int) -> UInt32:
    debug_assert(i >= 0 and i < 256, "ML-DSA zeta index out of bounds")
    ref zetas = global_constant[ZETAS_TABLE]()
    return zetas.unsafe_ptr()[unsafe_offset=i]


@fieldwise_init
struct MLDSAParams(Copyable):
    var k: Int
    var l: Int
    var eta: Int
    var gamma1_log: Int
    var gamma2_denom: Int
    var lambda_bits: Int
    var tau: Int
    var omega: Int


struct DSAPolyVec[ROWS: Int]:
    var data: Array[DSAPoly, Self.ROWS]

    @always_inline
    def __init__(out self):
        self.data = Array[DSAPoly, Self.ROWS](fill=DSAPoly(fill=0))

    @always_inline
    def __getitem__(ref self, i: Int) -> ref[self.data] DSAPoly:
        return self.data[i]

    @always_inline
    def __setitem__(mut self, i: Int, var value: DSAPoly):
        self.data[i] = value^


@fieldwise_init
struct MLDSAPublicKey(Copyable):
    """Expanded public key containing the matrix and hashed public-key encoding."""
    var p: MLDSAParams
    var raw: List[UInt8]
    var a: List[List[UInt32]]
    var t1_hat: List[List[UInt32]]
    var tr: List[UInt8]


@fieldwise_init
struct MLDSAPrivateKey(Copyable):
    """The expanded private key holds the secret polynomials, seeds and public key."""
    var p: MLDSAParams
    var seed: List[UInt8]
    var pub: MLDSAPublicKey
    var s1: List[List[UInt32]]
    var s2: List[List[UInt32]]
    var t0: List[List[UInt32]]
    var k_seed: List[UInt8]

    def __deinit__(deinit self):
        zero_list_u8(self.seed)
        zero_list_u8(self.k_seed)
        for row in range(len(self.s1)):
            volatile_wipe(self.s1[row].unsafe_ptr(), len(self.s1[row]))
        for row in range(len(self.s2)):
            volatile_wipe(self.s2[row].unsafe_ptr(), len(self.s2[row]))
        for row in range(len(self.t0)):
            volatile_wipe(self.t0[row].unsafe_ptr(), len(self.t0[row]))


def params44() -> MLDSAParams:
    return MLDSAParams(4, 4, 2, 17, 88, 128, 39, 80)


def params65() -> MLDSAParams:
    return MLDSAParams(6, 5, 4, 19, 32, 192, 49, 55)


def params87() -> MLDSAParams:
    return MLDSAParams(8, 7, 2, 19, 32, 256, 60, 75)


@always_inline
def _valid_params(p: MLDSAParams) -> Bool:
    return (
        (
            p.k == 4
            and p.l == 4
            and p.eta == 2
            and p.gamma1_log == 17
            and p.gamma2_denom == 88
            and p.lambda_bits == 128
            and p.tau == 39
            and p.omega == 80
        )
        or (
            p.k == 6
            and p.l == 5
            and p.eta == 4
            and p.gamma1_log == 19
            and p.gamma2_denom == 32
            and p.lambda_bits == 192
            and p.tau == 49
            and p.omega == 55
        )
        or (
            p.k == 8
            and p.l == 7
            and p.eta == 2
            and p.gamma1_log == 19
            and p.gamma2_denom == 32
            and p.lambda_bits == 256
            and p.tau == 60
            and p.omega == 75
        )
    )


@always_inline
def _same_params(a: MLDSAParams, b: MLDSAParams) -> Bool:
    return (
        a.k == b.k
        and a.l == b.l
        and a.eta == b.eta
        and a.gamma1_log == b.gamma1_log
        and a.gamma2_denom == b.gamma2_denom
        and a.lambda_bits == b.lambda_bits
        and a.tau == b.tau
        and a.omega == b.omega
    )


def _require_valid_params(p: MLDSAParams) raises:
    if not _valid_params(p):
        raise Error("unsupported ML-DSA parameter set")


def public_key_size(p: MLDSAParams) -> Int:
    if not _valid_params(p):
        return 0
    return 32 + p.k * N * 10 // 8


def signature_size(p: MLDSAParams) -> Int:
    if not _valid_params(p):
        return 0
    return p.lambda_bits // 4 + p.l * N * (p.gamma1_log + 1) // 8 + p.omega + p.k


def private_key_size(p: MLDSAParams) -> Int:
    if not _valid_params(p):
        return 0
    var eta_bitlen = 3
    if p.eta == 4:
        eta_bitlen = 4
    return 32 + 32 + 64 + p.l * N * eta_bitlen // 8 + p.k * N * eta_bitlen // 8 + p.k * N * 13 // 8


def _u32_rows_valid(rows: List[List[UInt32]], expected: Int) -> Bool:
    if len(rows) != expected:
        return False
    for i in range(expected):
        if len(rows[i]) != N:
            return False
    return True


def _public_key_shape_valid(pub: MLDSAPublicKey) -> Bool:
    var p = pub.p.copy()
    return (
        _valid_params(p)
        and len(pub.raw) == public_key_size(p)
        and len(pub.tr) == MLDSA_CRHBYTES
        and _u32_rows_valid(pub.a, p.k * p.l)
        and _u32_rows_valid(pub.t1_hat, p.k)
    )


def _private_key_shape_valid(priv: MLDSAPrivateKey) -> Bool:
    var p = priv.p.copy()
    return (
        _valid_params(p)
        and _same_params(p, priv.pub.p)
        and _public_key_shape_valid(priv.pub)
        and (len(priv.seed) == 0 or len(priv.seed) == MLDSA_SEEDBYTES)
        and len(priv.k_seed) == MLDSA_SEEDBYTES
        and _u32_rows_valid(priv.s1, p.l)
        and _u32_rows_valid(priv.s2, p.k)
        and _u32_rows_valid(priv.t0, p.k)
    )


def _zero_poly() -> List[UInt32]:
    var r = List[UInt32](unsafe_uninit_length=N)
    unsafe_memset_zero(r.unsafe_ptr(), N)
    return r^


def _zero_dsa_poly() -> DSAPoly:
    return DSAPoly(fill=0)


def _zero_dsa_poly_vec[ROWS: Int]() -> DSAPolyVec[ROWS]:
    return DSAPolyVec[ROWS]()


def _zero_dsa_poly(mut p: DSAPoly):
    var ptr = p.unsafe_ptr()
    for i in range(N):
        ptr.unsafe_store[volatile=True](i, UInt32(0))


def _zero_dsa_poly_vec[ROWS: Int](mut v: DSAPolyVec[ROWS]):
    var ptr = v.data.unsafe_ptr().unsafe_bitcast[UInt32]()
    for i in range(ROWS * N):
        ptr.unsafe_store[volatile=True](i, UInt32(0))


def _zero_dsa_hint_vec(mut h: DSAHintVec):
    var ptr = h.unsafe_ptr().unsafe_bitcast[UInt8]()
    for i in range(MAX_K * N):
        ptr.unsafe_store[volatile=True](i, UInt8(0))


def _zero_poly_vec(count: Int) -> List[List[UInt32]]:
    var v = List[List[UInt32]](capacity=count)
    for _ in range(count):
        v.append(_zero_poly())
    return v^


def _copy_bytes(src: Span[UInt8, ...]) -> List[UInt8]:
    var out = List[UInt8](capacity=len(src))
    for i in range(len(src)):
        out.append(src[i])
    return out^


def _slice_bytes(src: Span[UInt8, ...], start: Int, count: Int) -> List[UInt8]:
    if start < 0 or count < 0 or start + count > len(src):
        abort("ML-DSA slice out of bounds")
    return _copy_bytes(src[start : start + count])


def _append_bytes(mut out: List[UInt8], src: Span[UInt8, ...]):
    for i in range(len(src)):
        out.append(src[i])


def _append_bytes_stack(mut out: StackBuffer[UInt8, ...], src: Span[UInt8, ...]):
    if len(src) > out.remaining():
        abort("ML-DSA stack buffer overflow")
    for i in range(len(src)):
        out.push_unchecked(src[i])


@always_inline
def _ct_bool_to_u32(b: Bool) -> UInt32:
    return UInt32(ct_barrier_u64(UInt64(Int(b))))

# Volatile stores preserve the wipe against dead-store elimination.


def _zero_list_u32(mut data: List[UInt32]):
    var ptr = data.unsafe_ptr()
    for i in range(len(data)):
        ptr.unsafe_store[volatile=True](i, UInt32(0))


def _zero_poly_vec_u32(mut data: List[List[UInt32]]):
    for i in range(len(data)):
        _zero_list_u32(data[i])


def _zero_poly_vec_u8(mut data: List[List[UInt8]]):
    for i in range(len(data)):
        zero_list_u8(data[i])


def _bytes_equal(a: Span[UInt8, ...], b: Span[UInt8, ...]) -> Bool:
    if len(a) != len(b):
        return False

    var diff = UInt8(0)
    for i in range(len(a)):
        diff |= a[i] ^ b[i]

    return diff == UInt8(0)


@always_inline
def _field_reduce_once(a: UInt32) -> UInt32:
    # Use arithmetic masking for the secret-dependent correction.
    var t = a - Q
    return t + ((UInt32(0) - (t >> 31)) & Q)


@always_inline
def _field_add(a: UInt32, b: UInt32) -> UInt32:
    return _field_reduce_once(a + b)


@always_inline
def _field_sub(a: UInt32, b: UInt32) -> UInt32:
    return _field_reduce_once(a - b + Q)


@always_inline
def _montgomery_reduce(x: UInt64) -> UInt32:
    """Reduce a wide product modulo q and remove one factor of the Montgomery radix."""
    var t = UInt32(x) * Q_NEG_INV
    var u = (x + UInt64(t) * UInt64(Q)) >> 32
    return _field_reduce_once(UInt32(u))


@always_inline
def _montgomery_mul(a: UInt32, b: UInt32) -> UInt32:
    return _montgomery_reduce(UInt64(a) * UInt64(b))


@always_inline
def _montgomery_mul_sub(a: UInt32, b: UInt32, c: UInt32) -> UInt32:
    return _montgomery_reduce(UInt64(a) * UInt64(b - c + Q))


@always_inline
def _field_to_montgomery_unchecked(a: UInt32) -> UInt32:
    return _montgomery_mul(a, RR)


@always_inline
def _field_sub_to_montgomery(a: UInt32, b: UInt32) -> UInt32:
    return _montgomery_mul(a - b + Q, RR)


@always_inline
def _field_from_montgomery(a: UInt32) -> UInt32:
    return _montgomery_reduce(UInt64(a))


comptime _VW = 4
comptime _U32v = SIMD[DType.uint32, _VW]
comptime _U64v = SIMD[DType.uint64, _VW]


@always_inline
def _field_reduce_once_v(a: _U32v) -> _U32v:
    var t = a - _U32v(Q)
    return t + ((_U32v(0) - (t >> 31)) & _U32v(Q))


@always_inline
def _montgomery_reduce_v(x: _U64v) -> _U32v:
    var mask = _U64v(0xFFFFFFFF)
    var t = ((x & mask) * _U64v(UInt64(Q_NEG_INV))) & mask
    var u = ((x + t * _U64v(UInt64(Q))) >> 32).cast[DType.uint32]()
    return _field_reduce_once_v(u)


@always_inline
def _montgomery_mul_v(a: _U32v, b: _U32v) -> _U32v:
    return _montgomery_reduce_v(a.cast[DType.uint64]() * b.cast[DType.uint64]())


def _centered_mod(r: UInt32) -> Int32:
    var x = Int32(_field_from_montgomery(r))
    var mask = (Int32(Q // 2) - x) >> 31
    return x + (mask & (Int32(0) - Int32(Q)))


def _infinity_norm(r: UInt32) -> UInt32:
    var x = Int32(_field_from_montgomery(r))
    var mask = (Int32(Q // 2) - x) >> 31
    return UInt32(x + (mask & (Int32(Q) - 2 * x)))


def _abs_i32(x: Int32) -> UInt32:
    var mask = x >> 31
    return UInt32((x ^ mask) - mask)


@always_inline
def _poly_add_ptrs(
    r: Pointer[mut=True, UInt32, _, address_space=_],
    b: Pointer[mut=False, UInt32, _, address_space=_],
):
    var i = 0
    while i < N:
        r.unsafe_store(
            i,
            _field_reduce_once_v(
                r.unsafe_load[width=_VW](i) + b.unsafe_load[width=_VW](i)
            ),
        )
        i += _VW


@always_inline
def _poly_sub_ptrs(
    r: Pointer[mut=True, UInt32, _, address_space=_],
    b: Pointer[mut=False, UInt32, _, address_space=_],
):
    var i = 0
    while i < N:
        r.unsafe_store(
            i,
            _field_reduce_once_v(
                r.unsafe_load[width=_VW](i) - b.unsafe_load[width=_VW](i) + _U32v(Q)
            ),
        )
        i += _VW


def _poly_add_into(mut r: List[UInt32], b: List[UInt32]):
    if len(r) < N or len(b) < N:
        abort("ML-DSA polynomial too short")
    _poly_add_ptrs(r.unsafe_ptr(), b.unsafe_ptr())


def _dsa_poly_add_into(mut r: DSAPoly, b: DSAPoly):
    _poly_add_ptrs(r.unsafe_ptr(), b.unsafe_ptr())


def _poly_sub_into(mut r: List[UInt32], b: List[UInt32]):
    if len(r) < N or len(b) < N:
        abort("ML-DSA polynomial too short")
    _poly_sub_ptrs(r.unsafe_ptr(), b.unsafe_ptr())


def _dsa_poly_sub_into(mut r: DSAPoly, b: DSAPoly):
    _poly_sub_ptrs(r.unsafe_ptr(), b.unsafe_ptr())


def _dsa_copy_poly_into(mut r: DSAPoly, a: DSAPoly):
    var rp = r.unsafe_ptr()
    var ap = a.unsafe_ptr()
    var i = 0
    while i < N:
        rp.unsafe_store(i, ap.unsafe_load[width=_VW](i))
        i += _VW


def _ntt_mul_into(mut r: List[UInt32], a: List[UInt32], b: List[UInt32]):
    if len(r) < N or len(a) < N or len(b) < N:
        abort("ML-DSA polynomial too short")
    _ntt_mul_ptrs(r.unsafe_ptr(), a.unsafe_ptr(), b.unsafe_ptr())


@always_inline
def _ntt_mul_ptrs(
    r: Pointer[mut=True, UInt32, _, address_space=_],
    a: Pointer[mut=False, UInt32, _, address_space=_],
    b: Pointer[mut=False, UInt32, _, address_space=_]
):
    var i = 0
    while i < N:
        r.unsafe_store(i, _montgomery_mul_v(a.unsafe_load[width=_VW](i), b.unsafe_load[width=_VW](i)))
        i += _VW


@always_inline
def _ntt_mul_add_ptrs(
    acc: Pointer[mut=True, UInt32, _, address_space=_],
    a: Pointer[mut=False, UInt32, _, address_space=_],
    b: Pointer[mut=False, UInt32, _, address_space=_],
):
    var i = 0
    while i < N:
        var prod = _montgomery_mul_v(
            a.unsafe_load[width=_VW](i), b.unsafe_load[width=_VW](i)
        )
        acc.unsafe_store(i, _field_reduce_once_v(acc.unsafe_load[width=_VW](i) + prod))
        i += _VW


@always_inline
def _ntt_mul_sub_ptrs(
    acc: Pointer[mut=True, UInt32, _, address_space=_],
    a: Pointer[mut=False, UInt32, _, address_space=_],
    b: Pointer[mut=False, UInt32, _, address_space=_],
):
    var i = 0
    while i < N:
        var prod = _montgomery_mul_v(
            a.unsafe_load[width=_VW](i), b.unsafe_load[width=_VW](i)
        )
        acc.unsafe_store(
            i, _field_reduce_once_v(acc.unsafe_load[width=_VW](i) - prod + _U32v(Q))
        )
        i += _VW


def _dsa_ntt_mul_into(mut r: DSAPoly, a: DSAPoly, b: DSAPoly):
    _ntt_mul_ptrs(r.unsafe_ptr(), a.unsafe_ptr(), b.unsafe_ptr())


def _dsa_ntt_mul_into(mut r: DSAPoly, a: List[UInt32], b: DSAPoly):
    if len(a) < N:
        abort("ML-DSA polynomial too short")
    _ntt_mul_ptrs(r.unsafe_ptr(), a.unsafe_ptr(), b.unsafe_ptr())


def _dsa_ntt_mul_into(mut r: DSAPoly, a: DSAPoly, b: List[UInt32]):
    if len(b) < N:
        abort("ML-DSA polynomial too short")
    _ntt_mul_ptrs(r.unsafe_ptr(), a.unsafe_ptr(), b.unsafe_ptr())


def _dsa_ntt_mul_into(mut r: DSAPoly, a: List[UInt32], b: List[UInt32]):
    if len(a) < N or len(b) < N:
        abort("ML-DSA polynomial too short")
    _ntt_mul_ptrs(r.unsafe_ptr(), a.unsafe_ptr(), b.unsafe_ptr())


def _dsa_ntt_mul_add_into(mut acc: DSAPoly, a: List[UInt32], b: DSAPoly):
    if len(a) < N:
        abort("ML-DSA polynomial too short")
    _ntt_mul_add_ptrs(acc.unsafe_ptr(), a.unsafe_ptr(), b.unsafe_ptr())


def _dsa_ntt_mul_add_into(mut acc: DSAPoly, a: List[UInt32], b: List[UInt32]):
    if len(a) < N or len(b) < N:
        abort("ML-DSA polynomial too short")
    _ntt_mul_add_ptrs(acc.unsafe_ptr(), a.unsafe_ptr(), b.unsafe_ptr())


def _dsa_ntt_mul_sub_into(mut acc: DSAPoly, a: DSAPoly, b: List[UInt32]):
    if len(b) < N:
        abort("ML-DSA polynomial too short")
    _ntt_mul_sub_ptrs(acc.unsafe_ptr(), a.unsafe_ptr(), b.unsafe_ptr())


def _ntt_mul_add_into(mut acc: List[UInt32], a: List[UInt32], b: List[UInt32]):
    if len(acc) < N or len(a) < N or len(b) < N:
        abort("ML-DSA polynomial too short")
    _ntt_mul_add_ptrs(acc.unsafe_ptr(), a.unsafe_ptr(), b.unsafe_ptr())


def _ntt_inplace(mut f: List[UInt32]):
    if len(f) < N:
        abort("ML-DSA NTT polynomial too short")
    _ntt_ptr(f.unsafe_ptr())


@always_inline
def _ntt_ptr(p: Pointer[mut=True, UInt32, _, address_space=_]):
    """Apply the eight-layer NTT with scalar and SIMD butterflies (FIPS 204, Algorithm 41)."""
    var m = 0
    comptime for stage in range(8):
        comptime length = 128 >> stage
        var start = 0
        while start < 256:
            m += 1
            var zeta = _zeta(m)
            comptime if length >= _VW:
                var zv = _U32v(zeta).cast[DType.uint64]()
                var j = start
                while j < start + length:
                    var a = p.unsafe_load[width=_VW](j)
                    var b = p.unsafe_load[width=_VW](j + length)
                    var t = _montgomery_reduce_v(zv * b.cast[DType.uint64]())
                    p.unsafe_store(j + length, _field_reduce_once_v(a - t + _U32v(Q)))
                    p.unsafe_store(j, _field_reduce_once_v(a + t))
                    j += _VW
            else:
                var j = start
                while j < start + length:
                    var a = p.unsafe_load(j)
                    var b = p.unsafe_load(j + length)
                    var t = _montgomery_mul(zeta, b)
                    p.unsafe_store(j + length, _field_sub(a, t))
                    p.unsafe_store(j, _field_add(a, t))
                    j += 1
            start += 2 * length


def _dsa_ntt_inplace(mut f: DSAPoly):
    _ntt_ptr(f.unsafe_ptr())


def _ntt(var f: List[UInt32]) -> List[UInt32]:
    _ntt_inplace(f)
    return f^


def _inverse_ntt_inplace(mut f: List[UInt32]):
    if len(f) < N:
        abort("ML-DSA inverse NTT polynomial too short")
    _inverse_ntt_ptr(f.unsafe_ptr())


@always_inline
def _inverse_ntt_ptr(p: Pointer[mut=True, UInt32, _, address_space=_]):
    """Apply the inverse NTT (FIPS 204, Algorithm 42), using Montgomery-scaled factor 16382."""
    var m = 255
    comptime for stage in range(8):
        comptime length = 1 << stage
        var start = 0
        while start < 256:
            var zeta = _zeta(m)
            m -= 1
            comptime if length >= _VW:
                var zv = _U32v(zeta).cast[DType.uint64]()
                var j = start
                while j < start + length:
                    var a = p.unsafe_load[width=_VW](j)
                    var b = p.unsafe_load[width=_VW](j + length)
                    p.unsafe_store(j, _field_reduce_once_v(a + b))
                    p.unsafe_store(
                        j + length,
                        _montgomery_reduce_v(
                            zv * (b - a + _U32v(Q)).cast[DType.uint64]()
                        )
                    )
                    j += _VW
            else:
                var j = start
                while j < start + length:
                    var a = p.unsafe_load(j)
                    var b = p.unsafe_load(j + length)
                    p.unsafe_store(j, _field_add(a, b))
                    p.unsafe_store(j + length, _montgomery_mul_sub(zeta, b, a))
                    j += 1
            start += 2 * length
    var i = 0
    while i < N:
        p.unsafe_store(i, _montgomery_mul_v(p.unsafe_load[width=_VW](i), _U32v(16382)))
        i += _VW


def _dsa_inverse_ntt_inplace(mut f: DSAPoly):
    _inverse_ntt_ptr(f.unsafe_ptr())


def _inverse_ntt(var f: List[UInt32]) -> List[UInt32]:
    _inverse_ntt_inplace(f)
    return f^


def _sample_ntt(rho: Span[UInt8, ...], s: UInt8, r: UInt8) raises -> List[UInt32]:
    var input = StackBuffer[UInt8, 34]()
    _append_bytes_stack(input, rho)
    input.push_unchecked(s)
    input.push_unchecked(r)

    var ctx = SHA3Context(1344)
    sha3_update(ctx, input.as_span())
    shake_finalize(ctx)

    var buf = StackBuffer[UInt8, 168]()
    var a = List[UInt32](unsafe_uninit_length=N)
    var ap = a.unsafe_ptr()
    var n = 0
    while n < N:
        shake_squeeze_prefix_into(ctx, buf, 168)
        var bp = buf.ptr()
        var off = 0
        while off < 168 and n < N:
            var v = (
                UInt32(bp[unsafe_offset=off])
                | (UInt32(bp[unsafe_offset=off + 1]) << 8)
                | (UInt32(bp[unsafe_offset=off + 2]) << 16)
            ) & 0x7FFFFF
            off += 3
            if v < Q:
                ap[unsafe_offset=n] = _field_to_montgomery_unchecked(v)
                n += 1
        if n < N:
            shake_advance(ctx)
    return a^


comptime _has_expand_a_x4 = CompilationTarget.is_x86() and CompilationTarget._has_feature["avx2"]()


def _sample_ntt_x4(mut out: List[List[UInt32]], rho: Span[UInt8, ...], first: Int, columns: Int):
    """Expand four public matrix entries. Each SHAKE128 stream stops at 256 accepted values."""
    comptime V4 = SIMD[DType.uint64, 4]
    var state = Array[V4, 25](fill=V4(0))
    comptime for word in range(4):
        var v = UInt64(0)
        comptime for j in range(8):
            v |= UInt64(rho[word*8+j]) << UInt64(8*j)
        state[word] = V4(v)
    for lane in range(4):
        var idx = first + lane
        state[4][lane] = UInt64(idx % columns) | (UInt64(idx // columns) << 8) | 0x1f0000
    state[20] = V4(0x8000000000000000)
    var base = len(out)
    for _ in range(4):
        out.append(List[UInt32](unsafe_uninit_length=N))
    var counts = Array[Int, 4](fill=0)
    # The last four-byte load reads one extra byte, which the mask discards.
    var buf = Array[UInt64, 22](fill=0)
    var bp = buf.unsafe_ptr().unsafe_bitcast[UInt8]()
    var done = 0
    while done < 4:
        keccak_f1600_x4(state)
        for lane in range(4):
            var count = counts[lane]
            if count == N:
                continue
            for word in range(21):
                buf[word] = state[word][lane]
            var ap = out[base+lane].unsafe_ptr()
            var off = 0
            while off < 168 and count < N:
                var v = bp.unsafe_offset(off).unsafe_bitcast[UInt32]().unsafe_load[alignment=1]() & 0x7fffff
                off += 3
                if v < Q:
                    ap[unsafe_offset=count] = _field_to_montgomery_unchecked(v)
                    count += 1
            counts[lane] = count
            if count == N:
                done += 1


def _coeff_from_half_byte(b: UInt8, p: MLDSAParams) -> Tuple[UInt32, Bool]:
    if p.eta == 2:
        if b > 14:
            return (0, False)
        var quotient = (UInt32(b) * 0x3334) >> 16
        var remainder = UInt32(b) - quotient * 5
        return (_field_sub_to_montgomery(2, remainder), True)
    if p.eta == 4:
        if b > 8:
            return (0, False)
        return (_field_sub_to_montgomery(4, UInt32(b)), True)
    return (0, False)


def _sample_bounded_poly(rho: Span[UInt8, ...], r: UInt8, p: MLDSAParams) -> List[UInt32]:
    var input = StackBuffer[UInt8, 66]()
    _append_bytes_stack(input, rho)
    input.push_unchecked(r)
    input.push_unchecked(0)

    var ctx = SHA3Context(1088)
    sha3_update(ctx, input.as_span())
    zero_stack_u8(input)
    shake_finalize(ctx)

    var buf = StackBuffer[UInt8, 136]()
    var a = List[UInt32](unsafe_uninit_length=N)
    var ap = a.unsafe_ptr()
    var n = 0
    while n < N:
        shake_squeeze_prefix_into(ctx, buf, 136)
        var bp = buf.ptr()
        var i = 0
        while i < 136 and n < N:
            var byte = bp[unsafe_offset=i]
            var c0 = _coeff_from_half_byte(byte & 0x0F, p)
            if c0[1]:
                ap[unsafe_offset=n] = c0[0]
                n += 1
                if n == N:
                    break
            var c1 = _coeff_from_half_byte(byte >> 4, p)
            if c1[1]:
                ap[unsafe_offset=n] = c1[0]
                n += 1
            i += 1
        if n < N:
            shake_advance(ctx)
    zero_stack_u8(buf)
    return a^


def _sample_in_ball_ptr(
    c: Pointer[mut=True, UInt32, _, address_space=_],
    rho: Span[UInt8, ...],
    p: MLDSAParams,
):
    var ctx = SHA3Context(1088)
    sha3_update(ctx, rho)
    shake_finalize(ctx)

    var buf = StackBuffer[UInt8, 136]()
    shake_squeeze_prefix_into(ctx, buf, 136)
    var signs: UInt64 = 0
    for k in range(8):
        signs |= UInt64(buf[k]) << UInt64(8 * k)

    var off = 8
    for i in range(256 - p.tau, 256):
        while True:
            if off >= 136:
                shake_advance(ctx)
                shake_squeeze_prefix_into(ctx, buf, 136)
                off = 0
            var j = buf[off]
            off += 1
            if j <= UInt8(i):
                c[unsafe_offset=i] = c[unsafe_offset=Int(j)]
                if (signs & 1) == 0:
                    c[unsafe_offset=Int(j)] = ONE
                else:
                    c[unsafe_offset=Int(j)] = MINUS_ONE
                signs >>= 1
                break
    zero_stack_u8(buf)


def _sample_in_ball_dsa(rho: Span[UInt8, ...], p: MLDSAParams) -> DSAPoly:
    var c = DSAPoly(fill=0)
    _sample_in_ball_ptr(c.unsafe_ptr(), rho, p)
    return c^


def _power2_round(r: UInt32) -> Tuple[UInt16, UInt32]:
    var rr = _field_from_montgomery(r)
    var r1 = (rr + (1 << 12) - 1) >> 13
    var r0 = _field_sub_to_montgomery(rr, r1 << 13)
    return (UInt16(r1), r0)


def _high_bits32(x: UInt32) -> UInt8:
    var r1 = (x + 127) >> 7
    r1 = (r1 * 1025 + (1 << 21)) >> 22
    r1 &= 0x0F
    return UInt8(r1)


def _decompose32(r: UInt32) -> Tuple[UInt8, Int32]:
    var x = _field_from_montgomery(r)
    var r1 = _high_bits32(x)
    var r0 = Int32(x) - Int32(r1) * 2 * Int32((Q - 1) // 32)
    var mask = (r0 - Int32(Q // 2 + 1)) >> 31
    r0 -= ~mask & Int32(Q)
    return (r1, r0)


def _high_bits88(x: UInt32) -> UInt8:
    var r1 = (x + 127) >> 7
    r1 = (r1 * 11275 + (1 << 23)) >> 24
    var d = r1 ^ 44
    var nonzero_mask = UInt32(0) - ((d | (UInt32(0) - d)) >> 31)
    return UInt8(r1 & nonzero_mask)


def _decompose88(r: UInt32) -> Tuple[UInt8, Int32]:
    var x = _field_from_montgomery(r)
    var r1 = _high_bits88(x)
    var r0 = Int32(x) - Int32(r1) * 2 * Int32((Q - 1) // 88)
    var mask = (r0 - Int32(Q // 2 + 1)) >> 31
    r0 -= ~mask & Int32(Q)
    return (r1, r0)


def _use_hint_elem(r: UInt32, hint: UInt8, p: MLDSAParams) -> UInt8:
    if p.gamma2_denom == 32:
        var d = _decompose32(r)
        var r1 = d[0]
        var r0 = d[1]
        if hint == 1:
            if r0 > 0:
                r1 = (r1 + 1) % 16
            else:
                r1 = (r1 - 1) % 16
        return r1
    var d = _decompose88(r)
    var r1 = d[0]
    var r0 = d[1]
    if hint == 1:
        if r0 > 0:
            if r1 == 43:
                r1 = 0
            else:
                r1 += 1
        else:
            if r1 == 0:
                r1 = 43
            else:
                r1 -= 1
    return r1


def _make_hint_elem(ct0: UInt32, w: UInt32, cs2: UInt32, p: MLDSAParams) -> UInt8:
    var r_plus_z = _field_sub(w, cs2)
    if p.gamma2_denom == 32:
        var v1 = _high_bits32(_field_from_montgomery(r_plus_z))
        var r1 = _high_bits32(_field_from_montgomery(_field_add(r_plus_z, ct0)))
        return UInt8(_ct_bool_to_u32(v1 != r1))
    var v1 = _high_bits88(_field_from_montgomery(r_plus_z))
    var r1 = _high_bits88(_field_from_montgomery(_field_add(r_plus_z, ct0)))
    return UInt8(_ct_bool_to_u32(v1 != r1))


def _dsa_make_hint_into(mut h: DSAHintRow, ct0: DSAPoly, w: DSAPoly, cs2: DSAPoly, p: MLDSAParams) -> Int:
    var count = 0
    for i in range(N):
        var bit = _make_hint_elem(ct0[i], w[i], cs2[i], p)
        h[i] = bit
        count += Int(bit)
    return count


def _coefficients_exceed_bound(w: List[UInt32], bound: UInt32) -> Bool:
    var fail = UInt32(0)
    for i in range(N):
        fail |= _ct_bool_to_u32(_infinity_norm(w[i]) >= bound)
    return fail != UInt32(0)


def _dsa_coefficients_exceed_bound(w: DSAPoly, bound: UInt32) -> Bool:
    var fail = UInt32(0)
    for i in range(N):
        fail |= _ct_bool_to_u32(_infinity_norm(w[i]) >= bound)
    return fail != UInt32(0)


def _dsa_low_bits_exceed_bound(w: DSAPoly, bound: UInt32, p: MLDSAParams) -> Bool:
    var fail = UInt32(0)
    if p.gamma2_denom == 32:
        for i in range(N):
            var d = _decompose32(w[i])
            fail |= _ct_bool_to_u32(_abs_i32(d[1]) >= bound)
    else:
        for i in range(N):
            var d = _decompose88(w[i])
            fail |= _ct_bool_to_u32(_abs_i32(d[1]) >= bound)
    return fail != UInt32(0)


def _pk_encode(rho: Span[UInt8, ...], t1: List[List[UInt16]], p: MLDSAParams) -> List[UInt8]:
    var pk = List[UInt8](capacity=public_key_size(p))
    _append_bytes(pk, rho)
    for r in range(p.k):
        for i in range(0, N, 4):
            var c0 = t1[r][i]
            var c1 = t1[r][i + 1]
            var c2 = t1[r][i + 2]
            var c3 = t1[r][i + 3]
            pk.append(UInt8(c0))
            pk.append(UInt8((c0 >> 8) | (c1 << 2)))
            pk.append(UInt8((c1 >> 6) | (c2 << 4)))
            pk.append(UInt8((c2 >> 4) | (c3 << 6)))
            pk.append(UInt8(c3 >> 2))
    return pk^


def _pk_decode(pk: Span[UInt8, ...], p: MLDSAParams) raises -> Tuple[List[UInt8], List[List[UInt16]]]:
    _require_valid_params(p)
    if len(pk) != public_key_size(p):
        raise Error("ML-DSA invalid public key length")
    var rho = _slice_bytes(pk, 0, 32)
    var t1 = List[List[UInt16]](capacity=p.k)
    var off = 32
    for _ in range(p.k):
        var row = List[UInt16](capacity=N)
        for _i in range(0, N, 4):
            var b0 = pk[off]
            var b1 = pk[off + 1]
            var b2 = pk[off + 2]
            var b3 = pk[off + 3]
            var b4 = pk[off + 4]
            off += 5
            row.append(UInt16(b0) | (UInt16(b1 & 0x03) << 8))
            row.append((UInt16(b1) >> 2) | (UInt16(b2 & 0x0F) << 6))
            row.append((UInt16(b2) >> 4) | (UInt16(b3 & 0x3F) << 4))
            row.append((UInt16(b3) >> 6) | (UInt16(b4) << 2))
        t1.append(row^)
    return (rho^, t1^)


def _compute_matrix_a(rho: Span[UInt8, ...], p: MLDSAParams) raises -> List[List[UInt32]]:
    if len(rho) != 32:
        raise Error("ML-DSA matrix seed must be 32 bytes")
    var a = List[List[UInt32]](capacity=p.k * p.l)
    var i = 0
    comptime if _has_expand_a_x4:
        while i + 4 <= p.k * p.l:
            _sample_ntt_x4(a, rho, i, p.l)
            i += 4
    while i < p.k * p.l:
        a.append(_sample_ntt(rho, UInt8(i % p.l), UInt8(i // p.l)))
        i += 1
    return a^


def _compute_public_key_hash(pk: Span[UInt8, ...]) -> List[UInt8]:
    return shake256(pk, 64)


def _compute_t1_hat(t1: List[List[UInt16]], p: MLDSAParams) raises -> List[List[UInt32]]:
    var t1_hat = List[List[UInt32]](capacity=p.k)
    for i in range(p.k):
        var w = List[UInt32](capacity=N)
        for j in range(N):
            w.append(_field_to_montgomery_unchecked(UInt32(t1[i][j]) << 13))
        t1_hat.append(_ntt(w^))
    return t1_hat^


def new_public_key(pk: Span[UInt8, ...], p: MLDSAParams) raises -> MLDSAPublicKey:
    _require_valid_params(p)
    var decoded = _pk_decode(pk, p)
    var rho = decoded[0].copy()
    var t1 = decoded[1].copy()
    var raw = _copy_bytes(pk)
    var a = _compute_matrix_a(Span[UInt8, ...](rho), p)
    var tr = _compute_public_key_hash(pk)
    var t1_hat = _compute_t1_hat(t1, p)
    return MLDSAPublicKey(p.copy(), raw^, a^, t1_hat^, tr^)


def _bit_unpack18_into(mut r: List[UInt32], v: Span[UInt8, ...]):
    var off = 0
    var j = 0
    for _ in range(0, N, 4):
        var w0 = UInt32(v[off]) | (UInt32(v[off + 1]) << 8) | (UInt32(v[off + 2]) << 16)
        var w1 = (UInt32(v[off + 2]) >> 2) | (UInt32(v[off + 3]) << 6) | (UInt32(v[off + 4]) << 14)
        var w2 = (UInt32(v[off + 4]) >> 4) | (UInt32(v[off + 5]) << 4) | (UInt32(v[off + 6]) << 12)
        var w3 = (UInt32(v[off + 6]) >> 6) | (UInt32(v[off + 7]) << 2) | (UInt32(v[off + 8]) << 10)
        r[j] = _field_sub_to_montgomery(1 << 17, w0 & 0x3FFFF)
        r[j + 1] = _field_sub_to_montgomery(1 << 17, w1 & 0x3FFFF)
        r[j + 2] = _field_sub_to_montgomery(1 << 17, w2 & 0x3FFFF)
        r[j + 3] = _field_sub_to_montgomery(1 << 17, w3 & 0x3FFFF)
        off += 9
        j += 4


def _dsa_bit_unpack18_into(mut r: DSAPoly, v: Span[UInt8, ...]):
    var off = 0
    var j = 0
    for _ in range(0, N, 4):
        var w0 = UInt32(v[off]) | (UInt32(v[off + 1]) << 8) | (UInt32(v[off + 2]) << 16)
        var w1 = (UInt32(v[off + 2]) >> 2) | (UInt32(v[off + 3]) << 6) | (UInt32(v[off + 4]) << 14)
        var w2 = (UInt32(v[off + 4]) >> 4) | (UInt32(v[off + 5]) << 4) | (UInt32(v[off + 6]) << 12)
        var w3 = (UInt32(v[off + 6]) >> 6) | (UInt32(v[off + 7]) << 2) | (UInt32(v[off + 8]) << 10)
        r[j] = _field_sub_to_montgomery(1 << 17, w0 & 0x3FFFF)
        r[j + 1] = _field_sub_to_montgomery(1 << 17, w1 & 0x3FFFF)
        r[j + 2] = _field_sub_to_montgomery(1 << 17, w2 & 0x3FFFF)
        r[j + 3] = _field_sub_to_montgomery(1 << 17, w3 & 0x3FFFF)
        off += 9
        j += 4


def _bit_unpack20_into(mut r: List[UInt32], v: Span[UInt8, ...]):
    var off = 0
    var j = 0
    for _ in range(0, N, 2):
        var w0 = UInt32(v[off]) | (UInt32(v[off + 1]) << 8) | (UInt32(v[off + 2]) << 16)
        var w1 = (UInt32(v[off + 2]) >> 4) | (UInt32(v[off + 3]) << 4) | (UInt32(v[off + 4]) << 12)
        r[j] = _field_sub_to_montgomery(1 << 19, w0 & 0xFFFFF)
        r[j + 1] = _field_sub_to_montgomery(1 << 19, w1 & 0xFFFFF)
        off += 5
        j += 2


def _dsa_bit_unpack20_into(mut r: DSAPoly, v: Span[UInt8, ...]):
    var off = 0
    var j = 0
    for _ in range(0, N, 2):
        var w0 = UInt32(v[off]) | (UInt32(v[off + 1]) << 8) | (UInt32(v[off + 2]) << 16)
        var w1 = (UInt32(v[off + 2]) >> 4) | (UInt32(v[off + 3]) << 4) | (UInt32(v[off + 4]) << 12)
        r[j] = _field_sub_to_montgomery(1 << 19, w0 & 0xFFFFF)
        r[j + 1] = _field_sub_to_montgomery(1 << 19, w1 & 0xFFFFF)
        off += 5
        j += 2


def _bit_unpack_into(mut r: List[UInt32], v: Span[UInt8, ...], p: MLDSAParams):
    if p.gamma1_log == 17:
        _bit_unpack18_into(r, v)
    else:
        _bit_unpack20_into(r, v)


def _dsa_bit_unpack_into(mut r: DSAPoly, v: Span[UInt8, ...], p: MLDSAParams):
    if p.gamma1_log == 17:
        _dsa_bit_unpack18_into(r, v)
    else:
        _dsa_bit_unpack20_into(r, v)


def _bit_unpack(v: Span[UInt8, ...], p: MLDSAParams) -> List[UInt32]:
    var r = List[UInt32](unsafe_uninit_length=N)
    _bit_unpack_into(r, v, p)
    return r^


def _dsa_bit_pack18(mut out: List[UInt8], r: DSAPoly):
    for i in range(0, N, 4):
        var w0 = Int32(1 << 17) - _centered_mod(r[i])
        var w1 = Int32(1 << 17) - _centered_mod(r[i + 1])
        var w2 = Int32(1 << 17) - _centered_mod(r[i + 2])
        var w3 = Int32(1 << 17) - _centered_mod(r[i + 3])
        out.append(UInt8(w0))
        out.append(UInt8(w0 >> 8))
        out.append(UInt8((w0 >> 16) | (w1 << 2)))
        out.append(UInt8(w1 >> 6))
        out.append(UInt8((w1 >> 14) | (w2 << 4)))
        out.append(UInt8(w2 >> 4))
        out.append(UInt8((w2 >> 12) | (w3 << 6)))
        out.append(UInt8(w3 >> 2))
        out.append(UInt8(w3 >> 10))


def _dsa_bit_pack20(mut out: List[UInt8], r: DSAPoly):
    for i in range(0, N, 2):
        var w0 = Int32(1 << 19) - _centered_mod(r[i])
        var w1 = Int32(1 << 19) - _centered_mod(r[i + 1])
        out.append(UInt8(w0))
        out.append(UInt8(w0 >> 8))
        out.append(UInt8((w0 >> 16) | (w1 << 4)))
        out.append(UInt8(w1 >> 4))
        out.append(UInt8(w1 >> 12))


def _dsa_bit_pack(mut out: List[UInt8], r: DSAPoly, p: MLDSAParams):
    if p.gamma1_log == 17:
        _dsa_bit_pack18(out, r)
    else:
        _dsa_bit_pack20(out, r)


def _bit_unpack_slow(v: Span[UInt8, ...], a: Int, b: Int) raises -> List[UInt32]:
    var bitlen = 0
    var total = a + b
    while total > 0:
        bitlen += 1
        total >>= 1
    if len(v) != N * bitlen // 8:
        raise Error("ML-DSA invalid slow unpack length")
    var mask = UInt32((1 << bitlen) - 1)
    var max_value = UInt32(a + b)
    var r = List[UInt32](capacity=N)
    var acc: UInt32 = 0
    var acc_bits = 0
    var v_idx = 0
    for _ in range(N):
        while acc_bits < bitlen:
            if v_idx < len(v):
                acc |= UInt32(v[v_idx]) << UInt32(acc_bits)
                v_idx += 1
                acc_bits += 8
        var w = acc & mask
        if w > max_value:
            raise Error("ML-DSA coefficient out of range")
        r.append(_field_sub_to_montgomery(UInt32(b), w))
        acc >>= UInt32(bitlen)
        acc_bits -= bitlen
    return r^


def _dsa_append_w1_encoded_stack(mut out: StackBuffer[UInt8, ...], w: DSAPoly, p: MLDSAParams):
    if p.gamma2_denom == 32:
        for i in range(0, N, 2):
            var b0 = _high_bits32(_field_from_montgomery(w[i]))
            var b1 = _high_bits32(_field_from_montgomery(w[i + 1]))
            out.push_unchecked(b0 | (b1 << 4))
    else:
        for i in range(0, N, 4):
            var b0 = _high_bits88(_field_from_montgomery(w[i]))
            var b1 = _high_bits88(_field_from_montgomery(w[i + 1]))
            var b2 = _high_bits88(_field_from_montgomery(w[i + 2]))
            var b3 = _high_bits88(_field_from_montgomery(w[i + 3]))
            out.push_unchecked((b0 >> 0) | (b1 << 6))
            out.push_unchecked((b1 >> 2) | (b2 << 4))
            out.push_unchecked((b2 >> 4) | (b3 << 2))


def _dsa_append_use_hint_encoded_stack(
    mut out: StackBuffer[UInt8, ...], w: DSAPoly, h: List[UInt8], p: MLDSAParams
):
    if p.gamma2_denom == 32:
        for i in range(0, N, 2):
            var b0 = _use_hint_elem(w[i], h[i], p)
            var b1 = _use_hint_elem(w[i + 1], h[i + 1], p)
            out.push_unchecked(b0 | (b1 << 4))
    else:
        for i in range(0, N, 4):
            var b0 = _use_hint_elem(w[i], h[i], p)
            var b1 = _use_hint_elem(w[i + 1], h[i + 1], p)
            var b2 = _use_hint_elem(w[i + 2], h[i + 2], p)
            var b3 = _use_hint_elem(w[i + 3], h[i + 3], p)
            out.push_unchecked((b0 >> 0) | (b1 << 6))
            out.push_unchecked((b1 >> 2) | (b2 << 4))
            out.push_unchecked((b2 >> 4) | (b3 << 2))


def _dsa_hint_encode(mut out: List[UInt8], h: DSAHintVec, p: MLDSAParams):
    var y = List[UInt8](unsafe_uninit_length=p.omega + p.k)
    zero_list_u8(y)
    var idx: UInt8 = 0
    for i in range(p.k):
        for j in range(N):
            if h[i][j] != 0:
                y[Int(idx)] = UInt8(j)
                idx += 1
        y[p.omega + i] = idx
    _append_bytes(out, Span[UInt8, ...](y))
    zero_list_u8(y)


def _hint_decode(y: Span[UInt8, ...], p: MLDSAParams) raises -> List[List[UInt8]]:
    if len(y) != p.omega + p.k:
        raise Error("ML-DSA invalid hint length")
    var h = List[List[UInt8]](capacity=p.k)
    var idx: UInt8 = 0
    for i in range(p.k):
        var row = List[UInt8](unsafe_uninit_length=N)
        zero_list_u8(row)
        var limit = y[p.omega + i]
        if limit < idx or limit > UInt8(p.omega):
            raise Error("ML-DSA invalid hint limits")
        var first = idx
        while idx < limit:
            if idx > first and y[Int(idx) - 1] >= y[Int(idx)]:
                raise Error("ML-DSA invalid hint order")
            row[Int(y[Int(idx)])] = 1
            idx += 1
        h.append(row^)
    var i = Int(idx)
    while i < p.omega:
        if y[i] != 0:
            raise Error("ML-DSA invalid hint extra indices")
        i += 1
    return h^


def _dsa_sig_encode(
    ch: Span[UInt8, ...], z: DSAPolyVec[MAX_L], h: DSAHintVec, p: MLDSAParams
) -> List[UInt8]:
    var sig = List[UInt8](capacity=signature_size(p))
    _append_bytes(sig, ch)
    for i in range(p.l):
        _dsa_bit_pack(sig, z[i], p)
    _dsa_hint_encode(sig, h, p)
    return sig^


def _sig_decode(sig: Span[UInt8, ...], p: MLDSAParams) raises -> Tuple[List[UInt8], List[List[UInt32]], List[List[UInt8]]]:
    _require_valid_params(p)
    if len(sig) != signature_size(p):
        raise Error("ML-DSA invalid signature length")
    var ch_len = p.lambda_bits // 4
    var ch = _copy_bytes(sig[0:ch_len])
    var z = List[List[UInt32]](capacity=p.l)
    var off = ch_len
    var part_len = (p.gamma1_log + 1) * N // 8
    for _ in range(p.l):
        z.append(_bit_unpack(sig[off : off + part_len], p))
        off += part_len
    var h = _hint_decode(sig[off : off + p.omega + p.k], p)
    return (ch^, z^, h^)


def _compute_message_hash(tr: Span[UInt8, ...], msg: Span[UInt8, ...], context: Span[UInt8, ...]) raises -> List[UInt8]:
    if len(context) > 255:
        raise Error("ML-DSA context too long")

    var ctx = SHA3Context(1088)
    sha3_update(ctx, tr)

    var prefix = StackBuffer[UInt8, 2]()
    prefix.push_unchecked(UInt8(0))
    prefix.push_unchecked(UInt8(len(context)))
    sha3_update(ctx, Span[UInt8, ...](unsafe_ptr=prefix.ptr(), length=prefix.len()))
    zero_stack_u8(prefix)

    sha3_update(ctx, context)
    sha3_update(ctx, msg)
    return shake_final(ctx, MLDSA_CRHBYTES)


def mldsa_public_key_from_seed(seed: Span[UInt8, ...], p: MLDSAParams) raises -> MLDSAPublicKey:
    return mldsa_private_key_from_seed(seed, p).pub.copy()


def mldsa_private_key_from_seed(seed: Span[UInt8, ...], p: MLDSAParams) raises -> MLDSAPrivateKey:
    _require_valid_params(p)
    if len(seed) != 32:
        raise Error("ML-DSA invalid seed length")
    var xi = StackBuffer[UInt8, 34]()
    var expanded = StackBuffer[UInt8, 128]()
    var t_hat = List[List[UInt32]](capacity=p.k)
    var s1 = List[List[UInt32]](capacity=p.l)
    var s2 = List[List[UInt32]](capacity=p.k)
    var t0 = List[List[UInt32]](capacity=p.k)
    var k_seed = List[UInt8](capacity=32)
    try:
        _append_bytes_stack(xi, seed)
        xi.push_unchecked(UInt8(p.k))
        xi.push_unchecked(UInt8(p.l))
        shake256_into(expanded, xi.as_span(), 128)
        zero_stack_u8(xi)
        var exp_span = expanded.as_span()
        var rho = _slice_bytes(exp_span, 0, 32)
        var rho_s = exp_span[32:96]
        _append_bytes(k_seed, exp_span[96:128])
        var a = _compute_matrix_a(Span[UInt8, ...](rho), p)

        for r in range(p.l):
            s1.append(_ntt(_sample_bounded_poly(rho_s, UInt8(r), p)))
        for r in range(p.k):
            s2.append(_ntt(_sample_bounded_poly(rho_s, UInt8(p.l + r), p)))

        for i in range(p.k):
            var row = s2[i].copy()
            for j in range(p.l):
                _ntt_mul_add_into(row, a[i * p.l + j], s1[j])
            t_hat.append(row^)

        var t1 = List[List[UInt16]](capacity=p.k)
        for i in range(p.k):
            var t = _inverse_ntt(t_hat[i].copy())
            var row_t1 = List[UInt16](capacity=N)
            var row_t0 = List[UInt32](capacity=N)
            for j in range(N):
                var pr = _power2_round(t[j])
                row_t1.append(pr[0])
                row_t0.append(pr[1])
            t1.append(row_t1^)
            t0.append(_ntt(row_t0^))
            _zero_list_u32(t)

        var pk = _pk_encode(Span[UInt8, ...](rho), t1, p)
        var tr = _compute_public_key_hash(Span[UInt8, ...](pk))
        var t1_hat = _compute_t1_hat(t1, p)
        var pub = MLDSAPublicKey(p.copy(), pk^, a^, t1_hat^, tr^)
        return MLDSAPrivateKey(p.copy(), _copy_bytes(seed), pub^, s1^, s2^, t0^, k_seed^)
    except e:
        zero_list_u8(k_seed)
        _zero_poly_vec_u32(s1)
        _zero_poly_vec_u32(s2)
        _zero_poly_vec_u32(t0)
        raise e^
    finally:
        zero_stack_u8(xi)
        zero_stack_u8(expanded)
        _zero_poly_vec_u32(t_hat)


def mldsa_private_key_from_semiexpanded(sk: Span[UInt8, ...], p: MLDSAParams) raises -> MLDSAPrivateKey:
    _require_valid_params(p)
    if len(sk) != private_key_size(p):
        raise Error("ML-DSA invalid semi-expanded private key length")
    var rho = _slice_bytes(sk, 0, 32)
    var k_seed = _slice_bytes(sk, 32, 32)
    var tr = _slice_bytes(sk, 64, 64)
    var off = 128
    var eta_bitlen = 3
    if p.eta == 4:
        eta_bitlen = 4
    var s1_plain = List[List[UInt32]](capacity=p.l)
    var s2_plain = List[List[UInt32]](capacity=p.k)
    var t0_plain = List[List[UInt32]](capacity=p.k)
    var s1 = List[List[UInt32]](capacity=p.l)
    var s2 = List[List[UInt32]](capacity=p.k)
    var t0 = List[List[UInt32]](capacity=p.k)
    var computed_tr = List[UInt8]()
    try:
        for _ in range(p.l):
            var length = N * eta_bitlen // 8
            s1_plain.append(_bit_unpack_slow(sk[off : off + length], p.eta, p.eta))
            off += length
        for _ in range(p.k):
            var length = N * eta_bitlen // 8
            s2_plain.append(_bit_unpack_slow(sk[off : off + length], p.eta, p.eta))
            off += length
        for _ in range(p.k):
            var length = N * 13 // 8
            t0_plain.append(_bit_unpack_slow(sk[off : off + length], (1 << 12) - 1, 1 << 12))
            off += length

        var a = _compute_matrix_a(Span[UInt8, ...](rho), p)
        for i in range(p.l):
            s1.append(_ntt(s1_plain[i].copy()))
        for i in range(p.k):
            s2.append(_ntt(s2_plain[i].copy()))
        for i in range(p.k):
            t0.append(_ntt(t0_plain[i].copy()))

        var t1 = List[List[UInt16]](capacity=p.k)
        for i in range(p.k):
            var t_hat = s2[i].copy()
            for j in range(p.l):
                _ntt_mul_add_into(t_hat, a[i * p.l + j], s1[j])
            var t = _inverse_ntt(t_hat^)
            var row_t1 = List[UInt16](capacity=N)
            var t0_mismatch = UInt32(0)
            for j in range(N):
                var pr = _power2_round(t[j])
                row_t1.append(pr[0])
                t0_mismatch |= _ct_bool_to_u32(pr[1] != t0_plain[i][j])
            _zero_list_u32(t)
            if t0_mismatch != UInt32(0):
                raise Error("ML-DSA inconsistent t0")
            t1.append(row_t1^)
        var pk = _pk_encode(Span[UInt8, ...](rho), t1, p)
        computed_tr = _compute_public_key_hash(Span[UInt8, ...](pk))
        if not _bytes_equal(Span[UInt8, ...](computed_tr), Span[UInt8, ...](tr)):
            raise Error("ML-DSA inconsistent public key hash")
        var t1_hat = _compute_t1_hat(t1, p)
        var pub = MLDSAPublicKey(p.copy(), pk^, a^, t1_hat^, tr^)
        return MLDSAPrivateKey(p.copy(), List[UInt8](), pub^, s1^, s2^, t0^, k_seed^)
    except e:
        zero_list_u8(k_seed)
        _zero_poly_vec_u32(s1)
        _zero_poly_vec_u32(s2)
        _zero_poly_vec_u32(t0)
        raise e^
    finally:
        zero_list_u8(computed_tr)
        _zero_poly_vec_u32(s1_plain)
        _zero_poly_vec_u32(s2_plain)
        _zero_poly_vec_u32(t0_plain)


def mldsa_sign_external_mu(priv: MLDSAPrivateKey, mu: Span[UInt8, ...], random: Span[UInt8, ...]) raises -> List[UInt8]:
    """Sign a precomputed 64-byte mu with a 32-byte randomizer (FIPS 204, Algorithm 7)."""
    if not _private_key_shape_valid(priv):
        raise Error("invalid ML-DSA private key structure")
    if len(mu) != 64 or len(random) != 32:
        raise Error("ML-DSA invalid sign input")
    var p = priv.p.copy()
    var beta = p.tau * p.eta
    var gamma1 = UInt32(1 << p.gamma1_log)
    var gamma1_beta = gamma1 - UInt32(beta)
    var gamma2 = (Q - 1) // UInt32(p.gamma2_denom)
    var gamma2_beta = gamma2 - UInt32(beta)
    var ch_len = p.lambda_bits // 4
    var y_sample_len = (p.gamma1_log + 1) * N // 8

    var h_input = StackBuffer[UInt8, 128]()
    var nonce = StackBuffer[UInt8, MLDSA_CRHBYTES]()
    var seed = StackBuffer[UInt8, MLDSA_CRHBYTES + 2]()
    var y_sample = StackBuffer[UInt8, MLDSA_Y_SAMPLE_BYTES_MAX]()
    var ch_input = StackBuffer[UInt8, MLDSA_CRHBYTES + MAX_K * 192]()
    var ch_buf = StackBuffer[UInt8, MLDSA_CRHBYTES]()

    # Reuse these buffers across attempts and wipe them on exit.
    var y = DSAPolyVec[MAX_L]()
    var y_hat = DSAPolyVec[MAX_L]()
    var w = DSAPolyVec[MAX_K]()
    var cs1 = DSAPolyVec[MAX_L]()
    var cs2 = DSAPolyVec[MAX_K]()
    var z = DSAPolyVec[MAX_L]()
    var ct0 = DSAPolyVec[MAX_K]()
    var h = DSAHintVec(fill=DSAHintRow(fill=0))
    var product = DSAPoly(fill=0)
    var c = DSAPoly(fill=0)

    try:
        _append_bytes_stack(h_input, Span[UInt8, ...](priv.k_seed))
        _append_bytes_stack(h_input, random)
        _append_bytes_stack(h_input, mu)
        shake256_into(nonce, h_input.as_span(), MLDSA_CRHBYTES)
        zero_stack_u8(h_input)

        _append_bytes_stack(seed, nonce.as_span())
        seed.push_unchecked(0)
        seed.push_unchecked(0)

        var kappa = 0
        while True:
            if kappa > 65535 - p.l:
                raise Error("ML-DSA signing rejection limit exceeded")
            for _r in range(p.l):
                seed[MLDSA_CRHBYTES] = UInt8(kappa & 0xFF)
                seed[MLDSA_CRHBYTES + 1] = UInt8((kappa >> 8) & 0xFF)
                kappa += 1
                shake256_into(y_sample, seed.as_span(), y_sample_len)
                _dsa_bit_unpack_into(y[_r], y_sample.as_span(), p)

            for i in range(p.l):
                _dsa_copy_poly_into(y_hat[i], y[i])
                _dsa_ntt_inplace(y_hat[i])

            for i in range(p.k):
                _dsa_ntt_mul_into(w[i], priv.pub.a[i * p.l], y_hat[0])
                for j in range(1, p.l):
                    _dsa_ntt_mul_add_into(w[i], priv.pub.a[i * p.l + j], y_hat[j])
                _dsa_inverse_ntt_inplace(w[i])

            ch_input.clear()
            _append_bytes_stack(ch_input, mu)
            for i in range(p.k):
                _dsa_append_w1_encoded_stack(ch_input, w[i], p)
            shake256_into(ch_buf, ch_input.as_span(), ch_len)
            c = _sample_in_ball_dsa(ch_buf.as_span(), p)
            _dsa_ntt_inplace(c)

            var rejected_flag = UInt32(0)
            for i in range(p.l):
                _dsa_ntt_mul_into(cs1[i], c, priv.s1[i])
                _dsa_inverse_ntt_inplace(cs1[i])
                _dsa_copy_poly_into(z[i], y[i])
                _dsa_poly_add_into(z[i], cs1[i])
                rejected_flag |= _ct_bool_to_u32(_dsa_coefficients_exceed_bound(z[i], gamma1_beta))
            if rejected_flag != UInt32(0):
                continue

            rejected_flag = UInt32(0)
            for i in range(p.k):
                _dsa_ntt_mul_into(cs2[i], c, priv.s2[i])
                _dsa_inverse_ntt_inplace(cs2[i])
                _dsa_copy_poly_into(product, w[i])
                _dsa_poly_sub_into(product, cs2[i])
                rejected_flag |= _ct_bool_to_u32(_dsa_low_bits_exceed_bound(product, gamma2_beta, p))
            if rejected_flag != UInt32(0):
                continue

            rejected_flag = UInt32(0)
            for i in range(p.k):
                _dsa_ntt_mul_into(ct0[i], c, priv.t0[i])
                _dsa_inverse_ntt_inplace(ct0[i])
                rejected_flag |= _ct_bool_to_u32(_dsa_coefficients_exceed_bound(ct0[i], gamma2))
            if rejected_flag != UInt32(0):
                continue

            var hint_count = 0
            for i in range(p.k):
                hint_count += _dsa_make_hint_into(h[i], ct0[i], w[i], cs2[i], p)
            if hint_count > p.omega:
                continue

            return _dsa_sig_encode(ch_buf.as_span(), z, h, p)
    finally:
        zero_stack_u8(h_input)
        zero_stack_u8(nonce)
        zero_stack_u8(seed)
        zero_stack_u8(y_sample)
        zero_stack_u8(ch_input)
        zero_stack_u8(ch_buf)
        _zero_dsa_poly_vec(y)
        _zero_dsa_poly_vec(y_hat)
        _zero_dsa_poly_vec(w)
        _zero_dsa_poly_vec(cs1)
        _zero_dsa_poly_vec(cs2)
        _zero_dsa_poly_vec(z)
        _zero_dsa_poly_vec(ct0)
        _zero_dsa_hint_vec(h)
        _zero_dsa_poly(product)
        _zero_dsa_poly(c)


def mldsa_sign(priv: MLDSAPrivateKey, msg: Span[UInt8, ...], context: Span[UInt8, ...], random: Span[UInt8, ...]
) raises -> List[UInt8]:
    """Bind the public-key hash, context, and message into mu, then sign with the supplied
    randomizer (FIPS 204, Algorithms 2 and 7).
    """
    if not _private_key_shape_valid(priv):
        raise Error("invalid ML-DSA private key structure")
    var mu = _compute_message_hash(Span[UInt8, ...](priv.pub.tr), msg, context)
    try:
        return mldsa_sign_external_mu(priv, Span[UInt8, ...](mu), random)
    finally:
        zero_list_u8(mu)


def mldsa_verify_external_mu(pub: MLDSAPublicKey, mu: Span[UInt8, ...], sig: Span[UInt8, ...]) raises -> Bool:
    """Verify a signature using a precomputed 64-byte mu (FIPS 204, Algorithm 8)."""
    if not _public_key_shape_valid(pub) or len(mu) != 64:
        return False
    var p = pub.p.copy()
    var beta = p.tau * p.eta
    var gamma1 = UInt32(1 << p.gamma1_log)
    var gamma1_beta = gamma1 - UInt32(beta)
    var ch: List[UInt8]
    var z: List[List[UInt32]]
    var h: List[List[UInt8]]
    try:
        var decoded = _sig_decode(sig, p)
        ch = decoded[0].copy()
        z = decoded[1].copy()
        h = decoded[2].copy()
    except:
        return False

    var z_bound_fail = UInt32(0)
    for i in range(p.l):
        z_bound_fail |= _ct_bool_to_u32(_coefficients_exceed_bound(z[i], gamma1_beta))
    if z_bound_fail != UInt32(0):
        return False

    var c = _sample_in_ball_dsa(Span[UInt8, ...](ch), p)
    _dsa_ntt_inplace(c)

    for i in range(p.l):
        _ntt_inplace(z[i])

    var ch_input = StackBuffer[UInt8, MLDSA_CRHBYTES + MAX_K * 192]()
    _append_bytes_stack(ch_input, mu)
    var w_i = DSAPoly(fill=0)
    for i in range(p.k):
        _dsa_ntt_mul_into(w_i, pub.a[i * p.l], z[0])
        for j in range(1, p.l):
            _dsa_ntt_mul_add_into(w_i, pub.a[i * p.l + j], z[j])
        _dsa_ntt_mul_sub_into(w_i, c, pub.t1_hat[i])
        _dsa_inverse_ntt_inplace(w_i)
        _dsa_append_use_hint_encoded_stack(ch_input, w_i, h[i], p)

    var computed = StackBuffer[UInt8, MLDSA_CRHBYTES]()
    shake256_into(computed, ch_input.as_span(), p.lambda_bits // 4)
    return _bytes_equal(Span[UInt8, ...](ch), computed.as_span())


def mldsa_verify(pub: MLDSAPublicKey, msg: Span[UInt8, ...], sig: Span[UInt8, ...], context: Span[UInt8, ...]
) raises -> Bool:
    """Verify a message signature with the supplied context and expanded public key (FIPS 204,
    Algorithms 3 and 8).
    """
    if not _public_key_shape_valid(pub):
        return False
    var mu = _compute_message_hash(Span[UInt8, ...](pub.tr), msg, context)
    try:
        return mldsa_verify_external_mu(pub, Span[UInt8, ...](mu), sig)
    finally:
        zero_list_u8(mu)


def mldsa44_public_key(pk: Span[UInt8, ...]) raises -> MLDSAPublicKey:
    """Decode and expand an ML-DSA-44 public key (FIPS 204, Algorithms 23 and 32)."""
    return new_public_key(pk, params44())


def mldsa65_public_key(pk: Span[UInt8, ...]) raises -> MLDSAPublicKey:
    """Decode and expand an ML-DSA-65 public key (FIPS 204, Algorithms 23 and 32)."""
    return new_public_key(pk, params65())


def mldsa87_public_key(pk: Span[UInt8, ...]) raises -> MLDSAPublicKey:
    """Decode and expand an ML-DSA-87 public key (FIPS 204, Algorithms 23 and 32)."""
    return new_public_key(pk, params87())


def mldsa44_private_key_from_seed(seed: Span[UInt8, ...]) raises -> MLDSAPrivateKey:
    """Derive an expanded ML-DSA-44 private key from a 32-byte seed (FIPS 204, Algorithm 6)."""
    return mldsa_private_key_from_seed(seed, params44())


def mldsa65_private_key_from_seed(seed: Span[UInt8, ...]) raises -> MLDSAPrivateKey:
    """Derive an expanded ML-DSA-65 private key from a 32-byte seed (FIPS 204, Algorithm 6)."""
    return mldsa_private_key_from_seed(seed, params65())


def mldsa87_private_key_from_seed(seed: Span[UInt8, ...]) raises -> MLDSAPrivateKey:
    """Derive an expanded ML-DSA-87 private key from a 32-byte seed (FIPS 204, Algorithm 6)."""
    return mldsa_private_key_from_seed(seed, params87())


def mldsa44_private_key_from_semiexpanded(sk: Span[UInt8, ...]) raises -> MLDSAPrivateKey:
    """Rebuild an ML-DSA-44 private key from its semiexpanded encoding (FIPS 204, Algorithm 25)."""
    return mldsa_private_key_from_semiexpanded(sk, params44())


def mldsa65_private_key_from_semiexpanded(sk: Span[UInt8, ...]) raises -> MLDSAPrivateKey:
    """Rebuild an ML-DSA-65 private key from its semiexpanded encoding (FIPS 204, Algorithm 25)."""
    return mldsa_private_key_from_semiexpanded(sk, params65())


def mldsa87_private_key_from_semiexpanded(sk: Span[UInt8, ...]) raises -> MLDSAPrivateKey:
    """Rebuild an ML-DSA-87 private key from its semiexpanded encoding (FIPS 204, Algorithm 25)."""
    return mldsa_private_key_from_semiexpanded(sk, params87())


def _zero_random32() -> List[UInt8]:
    # Deterministic signing uses rnd = {0}^32 (FIPS 204, sec. 3.4).
    var r = List[UInt8](unsafe_uninit_length=MLDSA_RNDBYTES)
    zero_list_u8(r)
    return r^


def mldsa_keygen(p: MLDSAParams) raises -> MLDSAPrivateKey:
    """Generate a fresh expanded private key, including its public key, from OS randomness (FIPS
    204, Algorithm 1).
    """
    _require_valid_params(p)
    var xi = random_bytes(MLDSA_SEEDBYTES)
    try:
        return mldsa_private_key_from_seed(Span[UInt8, ...](xi), p)
    finally:
        zero_list_u8(xi)


def mldsa44_keygen() raises -> MLDSAPrivateKey:
    """Generate a fresh expanded ML-DSA-44 private key and its embedded public key (FIPS 204,
    Table 1).
    """
    return mldsa_keygen(params44())


def mldsa65_keygen() raises -> MLDSAPrivateKey:
    """Generate a fresh expanded ML-DSA-65 private key and its embedded public key (FIPS 204,
    Table 1).
    """
    return mldsa_keygen(params65())


def mldsa87_keygen() raises -> MLDSAPrivateKey:
    """Generate a fresh expanded ML-DSA-87 private key and its embedded public key (FIPS 204,
    Table 1).
    """
    return mldsa_keygen(params87())


def mldsa_sign_hedged(priv: MLDSAPrivateKey, msg: Span[UInt8, ...], context: Span[UInt8, ...]) raises -> List[UInt8]:
    """Sign with a fresh 32-byte randomizer from OS entropy (FIPS 204, sec. 3.4)."""
    var rnd = random_bytes(MLDSA_RNDBYTES)
    try:
        return mldsa_sign(priv, msg, context, Span[UInt8, ...](rnd))
    finally:
        zero_list_u8(rnd)


def mldsa_sign_deterministic(priv: MLDSAPrivateKey, msg: Span[UInt8, ...], context: Span[UInt8, ...]) raises -> List[UInt8]:
    """Sign deterministically with rnd = 0^32 (FIPS 204, sec. 3.4); the nonce seed still depends
    on the key and message.
    """
    var rnd = _zero_random32()
    try:
        return mldsa_sign(priv, msg, context, Span[UInt8, ...](rnd))
    finally:
        zero_list_u8(rnd)


def mldsa_sign_external_mu_hedged(priv: MLDSAPrivateKey, mu: Span[UInt8, ...]) raises -> List[UInt8]:
    """Sign an externally computed 64-byte mu with a fresh 32-byte randomizer (FIPS 204, sec.
    3.4).
    """
    var rnd = random_bytes(MLDSA_RNDBYTES)
    try:
        return mldsa_sign_external_mu(priv, mu, Span[UInt8, ...](rnd))
    finally:
        zero_list_u8(rnd)


def mldsa_sign_external_mu_deterministic(priv: MLDSAPrivateKey, mu: Span[UInt8, ...]) raises -> List[UInt8]:
    """Sign an externally computed 64-byte mu deterministically with rnd = 0^32 (FIPS 204, sec.
    3.4).
    """
    var rnd = _zero_random32()
    try:
        return mldsa_sign_external_mu(priv, mu, Span[UInt8, ...](rnd))
    finally:
        zero_list_u8(rnd)
