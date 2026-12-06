"""P-384 arithmetic (SEC 2 v2.0, sec. 2.5.1) and deterministic nonces
(RFC 6979, sec. 3.2).
"""

from std.collections import Array
from std.utils import StaticTuple
from std.memory import Pointer
from std.os import abort
from .utils import ct_mask_u64, u64_nonzero_choice, u64_zero_choice, volatile_wipe
from .pbkdf2 import RFC6979HMAC, HMACSHA256State, HMACSHA384State


comptime _MASK64 = UInt128(0xFFFFFFFFFFFFFFFF)


struct Limbs[N: Int](ImplicitlyCopyable):
    """Unsigned integer stored as N little-endian 64-bit limbs."""
    var limbs: StaticTuple[UInt64, Self.N]

    def __init__(out self):
        self.limbs = StaticTuple[UInt64, Self.N]()
        comptime for i in range(Self.N):
            self.limbs[i] = 0

    def __init__(out self, limbs: StaticTuple[UInt64, Self.N]):
        self.limbs = limbs

    def __init__(out self, l0: UInt64, l1: UInt64, l2: UInt64, l3: UInt64) where Self.N == 4:
        self.limbs = StaticTuple[UInt64, Self.N]()
        comptime for i in range(Self.N):
            self.limbs[i] = 0
        self.limbs[0] = l0
        self.limbs[1] = l1
        self.limbs[2] = l2
        self.limbs[3] = l3

    def __init__(out self, l0: UInt64, l1: UInt64, l2: UInt64, l3: UInt64, l4: UInt64, l5: UInt64
    ) where Self.N == 6:
        self.limbs = StaticTuple[UInt64, Self.N]()
        comptime for i in range(Self.N):
            self.limbs[i] = 0
        self.limbs[0] = l0
        self.limbs[1] = l1
        self.limbs[2] = l2
        self.limbs[3] = l3
        self.limbs[4] = l4
        self.limbs[5] = l5

    @staticmethod
    def zero() -> Self:
        return Self()

    @staticmethod
    def one() -> Self where Self.N > 0:
        var r = Self.zero()
        r.limbs[0] = 1
        return r

    def is_zero(self) -> Bool:
        for i in range(Self.N):
            if self.limbs[i] != 0:
                return False
        return True

    def bit(self, i: Int) -> UInt64:
        return (self.limbs[i // 64] >> UInt64(i % 64)) & 1


comptime U256 = Limbs[4]
comptime U384 = Limbs[6]


@always_inline
def cmp[N: Int](a: Limbs[N], b: Limbs[N]) -> Int:
    comptime for j in range(N):
        var i = N - 1 - j
        if a.limbs[i] > b.limbs[i]:
            return 1
        if a.limbs[i] < b.limbs[i]:
            return -1
    return 0


@always_inline
def eq[N: Int](a: Limbs[N], b: Limbs[N]) -> Bool:
    return cmp(a, b) == 0


@always_inline
def sub_raw[N: Int](a: Limbs[N], b: Limbs[N]) -> Tuple[Limbs[N], UInt64]:
    var out = Limbs[N].zero()
    var borrow: UInt64 = 0
    comptime for i in range(N):
        var d = UInt128(a.limbs[i]) - UInt128(b.limbs[i]) - UInt128(borrow)
        out.limbs[i] = UInt64(d & _MASK64)
        borrow = UInt64((d >> UInt128(64)) & UInt128(1))
    return out, borrow


@always_inline
def add_raw[N: Int](a: Limbs[N], b: Limbs[N]) -> Tuple[Limbs[N], UInt64]:
    var out = Limbs[N].zero()
    var carry: UInt64 = 0
    comptime for i in range(N):
        var s = UInt128(a.limbs[i]) + UInt128(b.limbs[i]) + UInt128(carry)
        out.limbs[i] = UInt64(s & _MASK64)
        carry = UInt64(s >> UInt128(64))
    return out, carry


@always_inline
def select[N: Int](a: Limbs[N], b: Limbs[N], choice: UInt64) -> Limbs[N]:
    var mask = ct_mask_u64(choice)
    var out = Limbs[N].zero()
    comptime for i in range(N):
        out.limbs[i] = a.limbs[i] ^ (mask & (a.limbs[i] ^ b.limbs[i]))
    return out


@always_inline
def zero_choice[N: Int](x: Limbs[N]) -> UInt64:
    var acc: UInt64 = 0
    comptime for i in range(N):
        acc |= x.limbs[i]
    return u64_zero_choice(acc)


@always_inline
def is_valid_scalar_ct[N: Int](d: Limbs[N], n: Limbs[N]) -> Bool:
    """Return True iff 1 <= d < n without secret-dependent early exits."""
    var nonzero = zero_choice(d) ^ UInt64(1)
    var _, lt = sub_raw(d, n)
    return (nonzero & lt) == UInt64(1)


@always_inline
def add_mod[N: Int](a: Limbs[N], b: Limbs[N], m: Limbs[N]) -> Limbs[N]:
    var sum, carry = add_raw(a, b)
    var d, borrow = sub_raw(sum, m)
    var take = (carry | (borrow ^ UInt64(1))) & UInt64(1)
    return select(sum, d, take)


@always_inline
def sub_mod[N: Int](a: Limbs[N], b: Limbs[N], m: Limbs[N]) -> Limbs[N]:
    var diff, borrow = sub_raw(a, b)
    var diff2, _ = add_raw(diff, m)
    return select(diff, diff2, borrow)


@always_inline
def from_be[N: Int](bytes: Span[UInt8, ...]) -> Limbs[N]:
    var out = Limbs[N].zero()
    comptime for i in range(N):
        var off = N * 8 - 8 - i * 8
        var v: UInt64 = 0
        for k in range(8):
            v = (v << 8) | UInt64(bytes[off + k])
        out.limbs[i] = v
    return out


@always_inline
def to_be[N: Int](x: Limbs[N], output: Pointer[mut=True, UInt8, _, address_space=_]):
    comptime for i in range(N):
        var limb = x.limbs[N - 1 - i]
        for k in range(8):
            output[unsafe_offset=i * 8 + k] = UInt8((limb >> UInt64(56 - 8 * k)) & 0xFF)


struct Point[N: Int](ImplicitlyCopyable):
    """Affine short-Weierstrass coordinates; callers choose ordinary or Montgomery field form.
    """
    var x: Limbs[Self.N]
    var y: Limbs[Self.N]
    var infinity: Bool

    def __init__(out self):
        self.x = Limbs[Self.N].zero()
        self.y = Limbs[Self.N].zero()
        self.infinity = True

    def __init__(out self, x: Limbs[Self.N], y: Limbs[Self.N], infinity: Bool):
        self.x = x
        self.y = y
        self.infinity = infinity


struct JacobianPoint[N: Int](ImplicitlyCopyable):
    """Jacobian coordinates: x = X/Z^2 and y = Y/Z^3, with an explicit infinity flag."""
    var x: Limbs[Self.N]
    var y: Limbs[Self.N]
    var z: Limbs[Self.N]
    var infinity: Bool

    def __init__(out self):
        self.x = Limbs[Self.N].zero()
        self.y = Limbs[Self.N].zero()
        self.z = Limbs[Self.N].zero()
        self.infinity = True

    def __init__(out self, x: Limbs[Self.N], y: Limbs[Self.N], z: Limbs[Self.N], infinity: Bool
    ):
        self.x = x
        self.y = y
        self.z = z
        self.infinity = infinity


@always_inline
def mont_mul[N: Int, N0: UInt64](a: Limbs[N], b: Limbs[N], p: Limbs[N]) -> Limbs[N]:
    """Montgomery multiplication with R = 2^(64*N), using generic CIOS.
    """
    var acc = Array[UInt64, 16](fill=0)
    comptime for i in range(N):
        var bi = b.limbs[i]
        var carry: UInt64 = 0
        comptime for j in range(N):
            var t = UInt128(a.limbs[j]) * UInt128(bi) + UInt128(acc[j]) + UInt128(carry)
            acc[j] = UInt64(t & _MASK64)
            carry = UInt64(t >> UInt128(64))
        var s = UInt128(acc[N]) + UInt128(carry)
        acc[N] = UInt64(s & _MASK64)
        acc[N+1] += UInt64(s >> UInt128(64))
        var m = acc[0] * N0
        var t0 = UInt128(acc[0]) + UInt128(m) * UInt128(p.limbs[0])
        var c = UInt64(t0 >> UInt128(64))
        comptime for j in range(1, N):
            var t = UInt128(m) * UInt128(p.limbs[j]) + UInt128(acc[j]) + UInt128(c)
            acc[j-1] = UInt64(t & _MASK64)
            c = UInt64(t >> UInt128(64))
        s = UInt128(acc[N]) + UInt128(c)
        acc[N-1] = UInt64(s & _MASK64)
        acc[N] = acc[N+1] + UInt64(s >> UInt128(64))
        acc[N+1] = 0
    var out = Limbs[N].zero()
    comptime for i in range(N):
        out.limbs[i] = acc[i]
    var d, borrow = sub_raw(out, p)
    var take = (acc[N] | (borrow ^ UInt64(1))) & UInt64(1)
    return select(out, d, take)


@always_inline
def to_mont[N: Int, N0: UInt64](x: Limbs[N], rr: Limbs[N], p: Limbs[N]) -> Limbs[N]:
    return mont_mul[N, N0](x, rr, p)


@always_inline
def from_mont[N: Int, N0: UInt64](x: Limbs[N], p: Limbs[N]) -> Limbs[N]:
    var one = Limbs[N].zero()
    one.limbs[0] = 1
    return mont_mul[N, N0](x, one, p)


@always_inline
def mul_mod[N: Int, N0: UInt64](a: Limbs[N], b: Limbs[N], p: Limbs[N], rr: Limbs[N]) -> Limbs[N]:
    return mont_mul[N, N0](to_mont[N, N0](a, rr, p), b, p)


@always_inline
def square_mod[N: Int, N0: UInt64](a: Limbs[N], p: Limbs[N], rr: Limbs[N]) -> Limbs[N]:
    return mul_mod[N, N0](a, a, p, rr)


@always_inline
def mont_sqr[N: Int, N0: UInt64](a: Limbs[N], p: Limbs[N]) -> Limbs[N]:
    """Square in Montgomery form using symmetric product scanning + Montgomery reduction."""
    var t = Array[UInt64, 16](fill=0)
    comptime for i in range(N - 1):
        var ai = a.limbs[i]
        var carry: UInt64 = 0
        comptime for j in range(i + 1, N):
            var prod = UInt128(ai) * UInt128(a.limbs[j]) + UInt128(t[i + j]) + UInt128(carry)
            t[i + j] = UInt64(prod & _MASK64)
            carry = UInt64(prod >> UInt128(64))
        t[i + N] = carry
    var top_bit: UInt64 = 0
    comptime for i in range(1, 2 * N):
        var w = t[i]
        t[i] = (w << 1) | top_bit
        top_bit = w >> 63
    var dcarry: UInt64 = 0
    comptime for i in range(N):
        var sq = UInt128(a.limbs[i]) * UInt128(a.limbs[i])
        var s0 = UInt128(t[2 * i]) + (sq & _MASK64) + UInt128(dcarry)
        t[2 * i] = UInt64(s0 & _MASK64)
        var s1 = UInt128(t[2 * i + 1]) + (sq >> UInt128(64)) + (s0 >> UInt128(64))
        t[2 * i + 1] = UInt64(s1 & _MASK64)
        dcarry = UInt64(s1 >> UInt128(64))
    var extra: UInt64 = 0
    comptime for i in range(N):
        var m = t[i] * N0
        var t0 = UInt128(t[i]) + UInt128(m) * UInt128(p.limbs[0])
        var c = UInt64(t0 >> UInt128(64))
        comptime for j in range(1, N):
            var s = UInt128(m) * UInt128(p.limbs[j]) + UInt128(t[i + j]) + UInt128(c)
            t[i + j] = UInt64(s & _MASK64)
            c = UInt64(s >> UInt128(64))
        var s_hi = UInt128(t[i + N]) + UInt128(c) + UInt128(extra)
        t[i + N] = UInt64(s_hi & _MASK64)
        extra = UInt64(s_hi >> UInt128(64))
    var out = Limbs[N].zero()
    comptime for i in range(N):
        out.limbs[i] = t[i + N]
    var d, borrow = sub_raw(out, p)
    var take = (extra | (borrow ^ UInt64(1))) & UInt64(1)
    return select(out, d, take)


@always_inline
def is_on_curve[N: Int, N0: UInt64](point: Point[N], p: Limbs[N], a_coeff: Limbs[N], b_coeff: Limbs[N], rr: Limbs[N]) -> Bool:
    if point.infinity:
        return False
    if cmp(point.x, p) >= 0 or cmp(point.y, p) >= 0:
        return False
    var yy = square_mod[N, N0](point.y, p, rr)
    var xx = square_mod[N, N0](point.x, p, rr)
    var xxx = mul_mod[N, N0](xx, point.x, p, rr)
    var ax = mul_mod[N, N0](a_coeff, point.x, p, rr)
    var rhs = add_mod(add_mod(xxx, ax, p), b_coeff, p)
    return eq(yy, rhs)


@always_inline
def mul_small_mod[N: Int](x: Limbs[N], c: UInt64, p: Limbs[N]) -> Limbs[N]:
    if c == 2:
        return add_mod(x, x, p)
    if c == 3:
        return add_mod(add_mod(x, x, p), x, p)
    if c == 4:
        var x2 = add_mod(x, x, p)
        return add_mod(x2, x2, p)
    if c == 8:
        var x2 = add_mod(x, x, p)
        var x4 = add_mod(x2, x2, p)
        return add_mod(x4, x4, p)
    var out = Limbs[N].zero()
    for _ in range(Int(c)):
        out = add_mod(out, x, p)
    return out


@no_inline
def jacobian_double_ct[N: Int, N0: UInt64](p: JacobianPoint[N], mod: Limbs[N], rr: Limbs[N]) -> JacobianPoint[N]:
    """Double a Jacobian point on a curve with a = -3."""
    var delta = mont_sqr[N, N0](p.z, mod)
    var gamma = mont_sqr[N, N0](p.y, mod)
    var beta = mont_mul[N, N0](p.x, gamma, mod)
    var alpha = mul_small_mod(mont_mul[N, N0](sub_mod(p.x, delta, mod), add_mod(p.x, delta, mod), mod), 3, mod)
    var x3 = sub_mod(mont_sqr[N, N0](alpha, mod), mul_small_mod(beta, 8, mod), mod)
    var z3 = sub_mod(sub_mod(mont_sqr[N, N0](add_mod(p.y, p.z, mod), mod), gamma, mod), delta, mod)
    var y3 = sub_mod(mont_mul[N, N0](alpha, sub_mod(mul_small_mod(beta, 4, mod), x3, mod), mod), mul_small_mod(mont_sqr[N, N0](gamma, mod), 8, mod), mod)
    return JacobianPoint[N](x3, y3, z3, False)


@no_inline
def jacobian_add[N: Int, N0: UInt64](
    p: JacobianPoint[N], q: JacobianPoint[N], mod: Limbs[N], rr: Limbs[N], one_mont: Limbs[N]
) -> JacobianPoint[N]:
    var z1z1 = mont_sqr[N, N0](p.z, mod)
    var z2z2 = mont_sqr[N, N0](q.z, mod)
    var u1 = mont_mul[N, N0](p.x, z2z2, mod)
    var u2 = mont_mul[N, N0](q.x, z1z1, mod)
    var s1 = mont_mul[N, N0](p.y, mont_mul[N, N0](q.z, z2z2, mod), mod)
    var s2 = mont_mul[N, N0](q.y, mont_mul[N, N0](p.z, z1z1, mod), mod)
    var h = sub_mod(u2, u1, mod)
    var r = sub_mod(s2, s1, mod)

    var h2 = mont_sqr[N, N0](h, mod)
    var h3 = mont_mul[N, N0](h2, h, mod)
    var u1h2 = mont_mul[N, N0](u1, h2, mod)
    var x3 = sub_mod(sub_mod(mont_sqr[N, N0](r, mod), h3, mod), mul_small_mod(u1h2, 2, mod), mod)
    var y3 = sub_mod(mont_mul[N, N0](r, sub_mod(u1h2, x3, mod), mod), mont_mul[N, N0](s1, h3, mod), mod)
    var z3 = mont_mul[N, N0](h, mont_mul[N, N0](p.z, q.z, mod), mod)
    var generic = JacobianPoint[N](x3, y3, z3, False)

    var doubled = jacobian_double_ct[N, N0](p, mod, rr)
    var infinity = jacobian_infinity(one_mont)
    var same = zero_choice(h) & zero_choice(r)
    var opposite = zero_choice(h) & (zero_choice(r) ^ UInt64(1))
    var p_is_inf = zero_choice(p.z)
    var q_is_inf = zero_choice(q.z)
    var result = select_jacobian_ct(generic, doubled, same)
    result = select_jacobian_ct(result, infinity, opposite)
    result = select_jacobian_ct(result, q, p_is_inf)
    result = select_jacobian_ct(result, p, q_is_inf)
    return result


@always_inline
def select_jacobian_ct[N: Int](a: JacobianPoint[N], b: JacobianPoint[N], choice: UInt64) -> JacobianPoint[N]:
    return JacobianPoint[N](select(a.x, b.x, choice), select(a.y, b.y, choice), select(a.z, b.z, choice), False)


@always_inline
def pow_mod[N: Int, N0: UInt64](base_in: Limbs[N], exponent: Limbs[N], rr: Limbs[N], p: Limbs[N]) -> Limbs[N]:
    """Exponentiate by square-and-multiply; the exponent must be public because its bits
    control branches.
    """
    var one = Limbs[N].zero()
    one.limbs[0] = 1
    var res = to_mont[N, N0](one, rr, p)
    var base = to_mont[N, N0](base_in, rr, p)
    for i in range(N * 64):
        if exponent.bit(i) != 0:
            res = mont_mul[N, N0](res, base, p)
        base = mont_sqr[N, N0](base, p)
    return from_mont[N, N0](res, p)


@no_inline
def sqn[N: Int, N0: UInt64](x: Limbs[N], n: Int, p: Limbs[N]) -> Limbs[N]:
    # A single loop handles each run of repeated squarings in the addition chain.
    var r = x
    for _ in range(n):
        r = mont_sqr[N, N0](r, p)
    return r


@no_inline
def inv_p[N: Int, N0: UInt64](x: Limbs[N], p: Limbs[N], rr: Limbs[N]) -> Limbs[N]:
    comptime assert N == 6, "inv_p supports the P-384 field only"
    # Invert with the fixed Fermat addition chain for the P-384 field prime.
    var x2 = mont_mul[N, N0](mont_sqr[N, N0](x, p), x, p)
    var x3 = mont_mul[N, N0](mont_sqr[N, N0](x2, p), x, p)
    var x6 = mont_mul[N, N0](sqn[N, N0](x3, 3, p), x3, p)
    var x12 = mont_mul[N, N0](sqn[N, N0](x6, 6, p), x6, p)
    var x15 = mont_mul[N, N0](sqn[N, N0](x12, 3, p), x3, p)
    var x30 = mont_mul[N, N0](sqn[N, N0](x15, 15, p), x15, p)
    var x32 = mont_mul[N, N0](sqn[N, N0](x30, 2, p), x2, p)
    var x60 = mont_mul[N, N0](sqn[N, N0](x30, 30, p), x30, p)
    var x120 = mont_mul[N, N0](sqn[N, N0](x60, 60, p), x60, p)
    var x240 = mont_mul[N, N0](sqn[N, N0](x120, 120, p), x120, p)
    var x255 = mont_mul[N, N0](sqn[N, N0](x240, 15, p), x15, p)
    var t2 = sqn[N, N0](x255, 1, p)
    t2 = mont_mul[N, N0](sqn[N, N0](t2, 32, p), x32, p)
    t2 = sqn[N, N0](t2, 64, p)
    t2 = mont_mul[N, N0](sqn[N, N0](t2, 30, p), x30, p)
    t2 = mont_mul[N, N0](sqn[N, N0](t2, 2, p), x, p)
    return t2


@always_inline
def jacobian_to_affine[N: Int, N0: UInt64](p: JacobianPoint[N], mod: Limbs[N], rr: Limbs[N]) -> Point[N]:
    if p.infinity or zero_choice(p.z) == UInt64(1):
        return Point[N]()
    var zinv = inv_p[N, N0](p.z, mod, rr)
    var zinv2 = mont_sqr[N, N0](zinv, mod)
    var zinv3 = mont_mul[N, N0](zinv2, zinv, mod)
    return Point[N](from_mont[N, N0](mont_mul[N, N0](p.x, zinv2, mod), mod), from_mont[N, N0](mont_mul[N, N0](p.y, zinv3, mod), mod), False)


@always_inline
def jacobian_infinity[N: Int](one_mont: Limbs[N]) -> JacobianPoint[N]:
    return JacobianPoint[N](Limbs[N].zero(), one_mont, Limbs[N].zero(), False)


@always_inline
def scalar_mult[N: Int, N0: UInt64](k: Limbs[N], p: Point[N], mod: Limbs[N], rr: Limbs[N], one_mont: Limbs[N]) -> Point[N]:
    """Multiply a variable base with a 4-bit window; batch-normalize the table with one
    inversion.
    """
    return jacobian_to_affine[N, N0](
        scalar_mult_jacobian[N, N0](k, p, mod, rr, one_mont), mod, rr
    )


@no_inline
def scalar_mult_jacobian[N: Int, N0: UInt64](
    k: Limbs[N], p: Point[N], mod: Limbs[N], rr: Limbs[N], one_mont: Limbs[N]
) -> JacobianPoint[N]:
    var pm = Point[N](to_mont[N, N0](p.x, rr, mod), to_mont[N, N0](p.y, rr, mod), False)
    var jac = Array[JacobianPoint[N], 15](fill=JacobianPoint[N]())
    jac[0] = JacobianPoint[N](pm.x, pm.y, one_mont, False)
    jac[1] = jacobian_double_ct[N, N0](jac[0], mod, rr)
    for i in range(2, 15):
        jac[i] = jacobian_add_affine_non_equal_ct[N, N0](jac[i - 1], pm, mod, rr, one_mont)
    var prefix = Array[Limbs[N], 15](fill=Limbs[N].zero())
    prefix[0] = jac[0].z
    for i in range(1, 15):
        prefix[i] = mont_mul[N, N0](prefix[i - 1], jac[i].z, mod)
    var inv_acc = inv_p[N, N0](prefix[14], mod, rr)
    var tx = Array[Limbs[N], 15](fill=Limbs[N].zero())
    var ty = Array[Limbs[N], 15](fill=Limbs[N].zero())
    for jj in range(15):
        var j = 14 - jj
        var zinv = inv_acc
        if j > 0:
            zinv = mont_mul[N, N0](inv_acc, prefix[j - 1], mod)
            inv_acc = mont_mul[N, N0](inv_acc, jac[j].z, mod)
        var zinv2 = mont_sqr[N, N0](zinv, mod)
        tx[j] = mont_mul[N, N0](jac[j].x, zinv2, mod)
        ty[j] = mont_mul[N, N0](jac[j].y, mont_mul[N, N0](zinv2, zinv, mod), mod)
    var acc = jacobian_infinity(one_mont)
    for w in range(N * 16 - 1, -1, -1):
        if w != N * 16 - 1:
            acc = jacobian_double_ct[N, N0](acc, mod, rr)
            acc = jacobian_double_ct[N, N0](acc, mod, rr)
            acc = jacobian_double_ct[N, N0](acc, mod, rr)
            acc = jacobian_double_ct[N, N0](acc, mod, rr)
        var d = (k.limbs[w >> 4] >> UInt64(4 * (w & 15))) & UInt64(0xF)
        var qx = tx[0]
        var qy = ty[0]
        for i in range(1, 15):
            var hit = u64_zero_choice(UInt64(i + 1) ^ d)
            qx = select(qx, tx[i], hit)
            qy = select(qy, ty[i], hit)
        var added = jacobian_add_affine_non_equal_ct[N, N0](acc, Point[N](qx, qy, False), mod, rr, one_mont)
        acc = select_jacobian_ct(acc, added, u64_nonzero_choice(d))
    return acc


@always_inline
def _window_bits[N: Int](k: Limbs[N], start: Int) -> UInt64:
    var value: UInt64 = 0
    for j in range(6):
        var bit_index = start + j
        if bit_index >= 0 and bit_index < N * 64:
            value |= k.bit(bit_index) << UInt64(j)
    return value


@always_inline
def _booth_recode_w5(value: UInt64) -> UInt64:
    var sign = ~((value >> 5) - UInt64(1))
    var digit = (UInt64(64) - value - UInt64(1))
    digit = (digit & sign) | (value & ~sign)
    digit = (digit >> 1) + (digit & UInt64(1))
    return (digit << 1) + (sign & UInt64(1))


@always_inline
def _window_bits_w7[N: Int](k: Limbs[N], start: Int) -> UInt64:
    var value: UInt64 = 0
    for j in range(8):
        var bit_index = start + j
        if bit_index >= 0 and bit_index < N * 64:
            value |= k.bit(bit_index) << UInt64(j)
    return value


@always_inline
def _booth_recode_w7(value: UInt64) -> UInt64:
    var sign = ~((value >> 7) - UInt64(1))
    var digit = UInt64(256) - value - UInt64(1)
    digit = (digit & sign) | (value & ~sign)
    digit = (digit >> 1) + (digit & UInt64(1))
    return (digit << 1) + (sign & UInt64(1))


@no_inline
def scalar_mult_jacobian_w5[N: Int, N0: UInt64](
    k: Limbs[N], p: Point[N], mod: Limbs[N], rr: Limbs[N], one_mont: Limbs[N]
) -> JacobianPoint[N]:
    """Multiply with signed 5-bit Booth windows and masked selection among 16 magnitudes.
    Batch-normalize the table with one inversion.
    """
    var pm = Point[N](to_mont[N, N0](p.x, rr, mod), to_mont[N, N0](p.y, rr, mod), False)
    var jac = Array[JacobianPoint[N], 16](fill=JacobianPoint[N]())
    jac[0] = JacobianPoint[N](pm.x, pm.y, one_mont, False)
    jac[1] = jacobian_double_ct[N, N0](jac[0], mod, rr)
    for i in range(2, 16):
        jac[i] = jacobian_add_affine_non_equal_ct[N, N0](jac[i - 1], pm, mod, rr, one_mont)

    var prefix = Array[Limbs[N], 16](fill=Limbs[N].zero())
    prefix[0] = jac[0].z
    for i in range(1, 16):
        prefix[i] = mont_mul[N, N0](prefix[i - 1], jac[i].z, mod)
    var inv_acc = inv_p[N, N0](prefix[15], mod, rr)
    var tx = Array[Limbs[N], 16](fill=Limbs[N].zero())
    var ty = Array[Limbs[N], 16](fill=Limbs[N].zero())
    for jj in range(16):
        var j = 15 - jj
        var zinv = inv_acc
        if j > 0:
            zinv = mont_mul[N, N0](inv_acc, prefix[j - 1], mod)
            inv_acc = mont_mul[N, N0](inv_acc, jac[j].z, mod)
        var zinv2 = mont_sqr[N, N0](zinv, mod)
        tx[j] = mont_mul[N, N0](jac[j].x, zinv2, mod)
        ty[j] = mont_mul[N, N0](jac[j].y, mont_mul[N, N0](zinv2, zinv, mod), mod)

    var acc = jacobian_infinity(one_mont)
    for window in range((N * 64) // 5 + 1):
        if window != 0:
            acc = jacobian_double_ct[N, N0](acc, mod, rr)
            acc = jacobian_double_ct[N, N0](acc, mod, rr)
            acc = jacobian_double_ct[N, N0](acc, mod, rr)
            acc = jacobian_double_ct[N, N0](acc, mod, rr)
            acc = jacobian_double_ct[N, N0](acc, mod, rr)
        var recoded = _booth_recode_w5(
            _window_bits[N](k, 5 * ((N * 64) // 5 - window) - 1)
        )
        var magnitude = recoded >> 1
        var qx = Limbs[N].zero()
        var qy = Limbs[N].zero()
        for i in range(16):
            var hit = u64_zero_choice(UInt64(i + 1) ^ magnitude)
            qx = select(qx, tx[i], hit)
            qy = select(qy, ty[i], hit)
        var neg_qy = sub_mod(Limbs[N].zero(), qy, mod)
        qy = select(qy, neg_qy, recoded & UInt64(1))
        var added = jacobian_add_affine_non_equal_ct[N, N0](
            acc, Point[N](qx, qy, False), mod, rr, one_mont
        )
        acc = select_jacobian_ct(acc, added, u64_nonzero_choice(magnitude))
    return acc


@always_inline
def mod_inv_ct[N: Int, N0: UInt64](x: Limbs[N], m: Limbs[N], rr: Limbs[N], m_minus2: Limbs[N], one_mont: Limbs[N]) -> Limbs[N]:
    # Fixed-window exponentiation by m - 2; the exponent and table indices are public.
    var base = to_mont[N, N0](x, rr, m)
    var powers = Array[Limbs[N], 16](fill=Limbs[N].zero())
    powers[0] = one_mont
    powers[1] = base
    for i in range(2, 16):
        powers[i] = mont_mul[N, N0](powers[i - 1], base, m)

    var res = one_mont
    for nibble_idx in range(N * 16 - 1, -1, -1):
        comptime for _ in range(4):
            res = mont_sqr[N, N0](res, m)
        var limb_idx = nibble_idx >> 4
        var shift = UInt64((nibble_idx & 15) * 4)
        var digit = Int((m_minus2.limbs[limb_idx] >> shift) & UInt64(0xF))
        res = mont_mul[N, N0](res, powers[digit], m)
    var result = from_mont[N, N0](res, m)
    volatile_wipe(powers.unsafe_ptr().unsafe_bitcast[UInt64](), 16 * N)
    volatile_wipe(Pointer(to=base).unsafe_bitcast[UInt64](), N)
    volatile_wipe(Pointer(to=res).unsafe_bitcast[UInt64](), N)
    return result


@always_inline
def _shr1[N: Int](x: Limbs[N], top_carry: UInt64 = 0) -> Limbs[N]:
    var out = Limbs[N].zero()
    comptime for i in range(N - 1):
        out.limbs[i] = (x.limbs[i] >> 1) | (x.limbs[i + 1] << 63)
    out.limbs[N - 1] = (x.limbs[N - 1] >> 1) | (top_carry << 63)
    return out


@always_inline
def _is_one[N: Int](x: Limbs[N]) -> Bool:
    if x.limbs[0] != 1:
        return False
    comptime for i in range(1, N):
        if x.limbs[i] != 0:
            return False
    return True


@no_inline
def mod_inv_public[N: Int](x: Limbs[N], m: Limbs[N]) -> Limbs[N]:
    """Compute x^-1 mod m via binary extended GCD for PUBLIC inputs only (m odd prime, 0 < x < m)."""
    if x.is_zero():
        return Limbs[N].zero()
    var u = x
    var v = m
    var x1 = Limbs[N].zero()
    x1.limbs[0] = 1
    var x2 = Limbs[N].zero()
    while not _is_one(u) and not _is_one(v):
        if u.is_zero() or v.is_zero():
            return Limbs[N].zero()
        while (u.limbs[0] & 1) == 0:
            u = _shr1(u)
            if (x1.limbs[0] & 1) == 0:
                x1 = _shr1(x1)
            else:
                var sum, c = add_raw(x1, m)
                x1 = _shr1(sum, c)
        while (v.limbs[0] & 1) == 0:
            v = _shr1(v)
            if (x2.limbs[0] & 1) == 0:
                x2 = _shr1(x2)
            else:
                var sum, c = add_raw(x2, m)
                x2 = _shr1(sum, c)
        if cmp(u, v) >= 0:
            u, _ = sub_raw(u, v)
            x1 = sub_mod(x1, x2, m)
        else:
            v, _ = sub_raw(v, u)
            x2 = sub_mod(x2, x1, m)
    if _is_one(u):
        return x1
    return x2


@no_inline
def jacobian_add_affine_public[N: Int, N0: UInt64](
    p: JacobianPoint[N], q: Point[N], mod: Limbs[N], rr: Limbs[N], one_mont: Limbs[N]
) -> JacobianPoint[N]:
    """Mixed Jacobian+affine addition for PUBLIC verification points."""
    if p.z.is_zero():
        return JacobianPoint[N](q.x, q.y, one_mont, False)
    var z1z1 = mont_sqr[N, N0](p.z, mod)
    var u2 = mont_mul[N, N0](q.x, z1z1, mod)
    var s2 = mont_mul[N, N0](q.y, mont_mul[N, N0](p.z, z1z1, mod), mod)
    var h = sub_mod(u2, p.x, mod)
    var r = sub_mod(s2, p.y, mod)
    if h.is_zero():
        if r.is_zero():
            return jacobian_double_ct[N, N0](p, mod, rr)
        return jacobian_infinity(one_mont)
    var z3 = mont_mul[N, N0](p.z, h, mod)
    var i = mont_sqr[N, N0](h, mod)
    var j = mont_mul[N, N0](h, i, mod)
    var v = mont_mul[N, N0](p.x, i, mod)
    var x3 = sub_mod(sub_mod(mont_sqr[N, N0](r, mod), j, mod), mul_small_mod(v, 2, mod), mod)
    var y3 = sub_mod(mont_mul[N, N0](r, sub_mod(v, x3, mod), mod), mont_mul[N, N0](p.y, j, mod), mod)
    return JacobianPoint[N](x3, y3, z3, False)


@no_inline
def scalar_mult_base_public[N: Int, N0: UInt64](
    tptr: Pointer[UInt64, _], k: Limbs[N], mod: Limbs[N], rr: Limbs[N], one_mont: Limbs[N]
) -> JacobianPoint[N]:
    """Multiply fixed base by a PUBLIC scalar using direct comb table lookups."""
    var acc = jacobian_infinity(one_mont)
    for i in range(1, N * 16, 2):
        var d = Int((k.limbs[i >> 4] >> UInt64(4 * (i & 15))) & UInt64(0xF))
        if d != 0:
            var base = ((i >> 1) * 15 + (d - 1)) * N * 2
            var qx = Limbs[N].zero()
            var qy = Limbs[N].zero()
            comptime for limb in range(N):
                qx.limbs[limb] = tptr[unsafe_offset=base + limb]
                qy.limbs[limb] = tptr[unsafe_offset=base + N + limb]
            acc = jacobian_add_affine_public[N, N0](acc, Point[N](qx, qy, False), mod, rr, one_mont)
    comptime for _ in range(4):
        acc = jacobian_double_ct[N, N0](acc, mod, rr)
    for i in range(0, N * 16, 2):
        var d = Int((k.limbs[i >> 4] >> UInt64(4 * (i & 15))) & UInt64(0xF))
        if d != 0:
            var base = ((i >> 1) * 15 + (d - 1)) * N * 2
            var qx = Limbs[N].zero()
            var qy = Limbs[N].zero()
            comptime for limb in range(N):
                qx.limbs[limb] = tptr[unsafe_offset=base + limb]
                qy.limbs[limb] = tptr[unsafe_offset=base + N + limb]
            acc = jacobian_add_affine_public[N, N0](acc, Point[N](qx, qy, False), mod, rr, one_mont)
    return acc


@no_inline
def scalar_mult_public_wnaf[N: Int, N0: UInt64](
    k: Limbs[N], p: Point[N], mod: Limbs[N], rr: Limbs[N], one_mont: Limbs[N]
) -> JacobianPoint[N]:
    """Multiply a variable base by a PUBLIC scalar using width-5 wNAF (8 odd multiples)."""
    var pm = Point[N](to_mont[N, N0](p.x, rr, mod), to_mont[N, N0](p.y, rr, mod), False)
    var p1 = JacobianPoint[N](pm.x, pm.y, one_mont, False)
    var p2 = jacobian_double_ct[N, N0](p1, mod, rr)

    # Precompute odd multiples 1P, 3P, 5P, ..., 15P and batch-normalize with one inversion.
    var jac = Array[JacobianPoint[N], 8](fill=JacobianPoint[N]())
    jac[0] = p1
    for i in range(1, 8):
        jac[i] = jacobian_add[N, N0](jac[i - 1], p2, mod, rr, one_mont)
    var prefix = Array[Limbs[N], 8](fill=Limbs[N].zero())
    prefix[0] = jac[0].z
    for i in range(1, 8):
        prefix[i] = mont_mul[N, N0](prefix[i - 1], jac[i].z, mod)
    var inv_acc = inv_p[N, N0](prefix[7], mod, rr)
    var tx = Array[Limbs[N], 8](fill=Limbs[N].zero())
    var ty = Array[Limbs[N], 8](fill=Limbs[N].zero())
    for jj in range(8):
        var j = 7 - jj
        var zinv = inv_acc
        if j > 0:
            zinv = mont_mul[N, N0](inv_acc, prefix[j - 1], mod)
            inv_acc = mont_mul[N, N0](inv_acc, jac[j].z, mod)
        var zinv2 = mont_sqr[N, N0](zinv, mod)
        tx[j] = mont_mul[N, N0](jac[j].x, zinv2, mod)
        ty[j] = mont_mul[N, N0](jac[j].y, mont_mul[N, N0](zinv2, zinv, mod), mod)

    # Compute width-5 wNAF digits in [-15, 15] odd.
    var naf = Array[Int8, N * 64 + 1](fill=0)
    var rem = k
    var top = 0
    for bit_i in range(N * 64 + 1):
        if rem.is_zero():
            break
        if (rem.limbs[0] & 1) != 0:
            var d = Int(rem.limbs[0] & 31)
            if d >= 16:
                d -= 32
            naf[bit_i] = Int8(d)
            if d > 0:
                rem.limbs[0] -= UInt64(d)
            else:
                var add_val = Limbs[N].zero()
                add_val.limbs[0] = UInt64(-d)
                rem, _ = add_raw(rem, add_val)
            top = bit_i
        rem = _shr1(rem)

    var acc = jacobian_infinity(one_mont)
    for bit_i in range(top, -1, -1):
        if not acc.z.is_zero():
            acc = jacobian_double_ct[N, N0](acc, mod, rr)
        var d = Int(naf[bit_i])
        if d > 0:
            var idx = (d - 1) >> 1
            acc = jacobian_add_affine_public[N, N0](acc, Point[N](tx[idx], ty[idx], False), mod, rr, one_mont)
        elif d < 0:
            var idx = (-d - 1) >> 1
            var ny = sub_mod(Limbs[N].zero(), ty[idx], mod)
            acc = jacobian_add_affine_public[N, N0](acc, Point[N](tx[idx], ny, False), mod, rr, one_mont)
    return acc


@always_inline
def reduce_mod[N: Int](x: Limbs[N], m: Limbs[N]) -> Limbs[N]:
    var reduced, borrow = sub_raw(x, m)
    return select(reduced, x, borrow)


@always_inline
def point_add[N: Int, N0: UInt64](a: Point[N], b: Point[N], mod: Limbs[N], rr: Limbs[N], one_mont: Limbs[N]) -> Point[N]:
    if a.infinity:
        return b
    if b.infinity:
        return a
    if eq(a.x, b.x):
        if not eq(a.y, b.y) or zero_choice(a.y) == UInt64(1):
            return Point[N]()
        var am = JacobianPoint[N](to_mont[N, N0](a.x, rr, mod), to_mont[N, N0](a.y, rr, mod), one_mont, False)
        return jacobian_to_affine[N, N0](jacobian_double_ct[N, N0](am, mod, rr), mod, rr)
    var dx = sub_mod(b.x, a.x, mod)
    var dy = sub_mod(b.y, a.y, mod)
    var dx_inv = from_mont[N, N0](inv_p[N, N0](to_mont[N, N0](dx, rr, mod), mod, rr), mod)
    var slope = mul_mod[N, N0](dy, dx_inv, mod, rr)
    var x3 = sub_mod(sub_mod(square_mod[N, N0](slope, mod, rr), a.x, mod), b.x, mod)
    var y3 = sub_mod(mul_mod[N, N0](slope, sub_mod(a.x, x3, mod), mod, rr), a.y, mod)
    return Point[N](x3, y3, False)


@always_inline
def base_table_entry[N: Int](tptr: Pointer[UInt64, _], j: Int, d: UInt64) -> Point[N]:
    var qx = Limbs[N].zero()
    var qy = Limbs[N].zero()
    for t in range(1, 16):
        var mask = ct_mask_u64(u64_zero_choice(UInt64(t) ^ d))
        var base = (j * 15 + (t - 1)) * N * 2
        comptime for i in range(N):
            var ex = tptr[unsafe_offset=base + i]
            var ey = tptr[unsafe_offset=base + N + i]
            qx.limbs[i] ^= mask & (qx.limbs[i] ^ ex)
            qy.limbs[i] ^= mask & (qy.limbs[i] ^ ey)
    return Point[N](qx, qy, False)


@always_inline
def scalar_mult_base[N: Int, N0: UInt64](tptr: Pointer[UInt64, _], k: Limbs[N], mod: Limbs[N], rr: Limbs[N], one_mont: Limbs[N]
) -> Point[N]:
    """Multiply the fixed base using masked selection from the precomputed comb table."""
    return jacobian_to_affine[N, N0](
        scalar_mult_base_jacobian[N, N0](tptr, k, mod, rr, one_mont), mod, rr
    )


@no_inline
def scalar_mult_base_jacobian[N: Int, N0: UInt64](
    tptr: Pointer[UInt64, _], k: Limbs[N], mod: Limbs[N], rr: Limbs[N], one_mont: Limbs[N]
) -> JacobianPoint[N]:
    var acc = jacobian_infinity(one_mont)
    for i in range(1, N * 16, 2):
        var d = (k.limbs[i >> 4] >> UInt64(4 * (i & 15))) & UInt64(0xF)
        var q = base_table_entry[N](tptr, i >> 1, d)
        var added = jacobian_add_affine_non_equal_ct[N, N0](acc, q, mod, rr, one_mont)
        acc = select_jacobian_ct(acc, added, u64_nonzero_choice(d))
    acc = jacobian_double_ct[N, N0](acc, mod, rr)
    acc = jacobian_double_ct[N, N0](acc, mod, rr)
    acc = jacobian_double_ct[N, N0](acc, mod, rr)
    acc = jacobian_double_ct[N, N0](acc, mod, rr)
    for i in range(0, N * 16, 2):
        var d = (k.limbs[i >> 4] >> UInt64(4 * (i & 15))) & UInt64(0xF)
        var q = base_table_entry[N](tptr, i >> 1, d)
        var added = jacobian_add_affine_non_equal_ct[N, N0](acc, q, mod, rr, one_mont)
        acc = select_jacobian_ct(acc, added, u64_nonzero_choice(d))
    return acc


def _rfc6979_impl[N: Int, H: RFC6979HMAC & Deinitable](
    private_key: Span[UInt8, ...], digest: Span[UInt8, ...], skip: Int, n: Limbs[N]
) -> Limbs[N]:
    if len(private_key) != N * 8 or len(digest) != N * 8:
        abort("RFC 6979 inputs must match the curve scalar size")
    if skip < 0:
        abort("RFC 6979 skip count cannot be negative")
    var h1 = reduce_mod(from_be[N](digest), n)
    var h1_bytes = Array[UInt8, N * 8](fill=0)
    to_be(h1, h1_bytes.unsafe_ptr())
    var k = Array[UInt8, N * 8](fill=0)
    var v = Array[UInt8, N * 8](fill=1)
    var next_k = Array[UInt8, N * 8](fill=0)
    var next_v = Array[UInt8, N * 8](fill=0)
    var seed = Array[UInt8, N * 8 * 3 + 1](fill=0)
    var seed_len = N * 8 * 3 + 1

    for i in range(N * 8):
        seed[i] = v[i]
        seed[N * 8 + 1 + i] = private_key[i]
        seed[N * 8 + 1 + N * 8 + i] = h1_bytes[i]
    seed[N * 8] = 0
    var hmac = H(Span[UInt8, ...](k))
    hmac.hmac_into(
        Span[UInt8, ...](unsafe_ptr=seed.unsafe_ptr(), length=seed_len),
        next_k.unsafe_ptr()
    )
    for i in range(N * 8):
        k[i] = next_k[i]
        next_k.unsafe_ptr().unsafe_store[volatile=True](i, UInt8(0))
    var hmac1 = H(Span[UInt8, ...](k))
    hmac1.hmac_into(Span[UInt8, ...](v), next_v.unsafe_ptr())
    for i in range(N * 8):
        v[i] = next_v[i]
        next_v.unsafe_ptr().unsafe_store[volatile=True](i, UInt8(0))

    for i in range(N * 8):
        seed[i] = v[i]
        seed[N * 8 + 1 + i] = private_key[i]
        seed[N * 8 + 1 + N * 8 + i] = h1_bytes[i]
    seed[N * 8] = 1
    hmac1.hmac_into(
        Span[UInt8, ...](unsafe_ptr=seed.unsafe_ptr(), length=seed_len),
        next_k.unsafe_ptr()
    )
    for i in range(N * 8):
        k[i] = next_k[i]
        next_k.unsafe_ptr().unsafe_store[volatile=True](i, UInt8(0))
    var hmac2 = H(Span[UInt8, ...](k))
    hmac2.hmac_into(Span[UInt8, ...](v), next_v.unsafe_ptr())
    for i in range(N * 8):
        v[i] = next_v[i]
        next_v.unsafe_ptr().unsafe_store[volatile=True](i, UInt8(0))

    var accepted = 0
    while True:
        hmac2.hmac_into(Span[UInt8, ...](v), next_v.unsafe_ptr())
        for i in range(N * 8):
            v[i] = next_v[i]
            next_v.unsafe_ptr().unsafe_store[volatile=True](i, UInt8(0))
        var candidate = from_be[N](Span[UInt8, ...](v))
        if is_valid_scalar_ct(candidate, n):
            if accepted == skip:
                volatile_wipe(k.unsafe_ptr(), N * 8)
                volatile_wipe(v.unsafe_ptr(), N * 8)
                volatile_wipe(seed.unsafe_ptr(), seed_len)
                volatile_wipe(next_k.unsafe_ptr(), N * 8)
                volatile_wipe(next_v.unsafe_ptr(), N * 8)
                volatile_wipe(h1_bytes.unsafe_ptr(), N * 8)
                volatile_wipe(Pointer(to=h1).unsafe_bitcast[UInt64](), N)
                return candidate^
            accepted += 1
        volatile_wipe(Pointer(to=candidate).unsafe_bitcast[UInt64](), N)
        # Rekey with V || 0x00, then update V (RFC 6979, sec. 3.2.h.3).
        for i in range(N * 8):
            seed[i] = v[i]
        seed[N * 8] = 0
        hmac2.hmac_into(
            Span[UInt8, ...](unsafe_ptr=seed.unsafe_ptr(), length=N * 8 + 1),
            next_k.unsafe_ptr()
        )
        for i in range(N * 8):
            k[i] = next_k[i]
            next_k.unsafe_ptr().unsafe_store[volatile=True](i, UInt8(0))
        hmac2 = H(Span[UInt8, ...](k))
        hmac2.hmac_into(Span[UInt8, ...](v), next_v.unsafe_ptr())
        for i in range(N * 8):
            v[i] = next_v[i]
            next_v.unsafe_ptr().unsafe_store[volatile=True](i, UInt8(0))


def rfc6979[N: Int](private_key: Span[UInt8, ...], digest: Span[UInt8, ...], skip: Int, n: Limbs[N]) -> Limbs[N]:
    """Derive a nonce with HMAC-DRBG (RFC 6979, sec. 3.2). skip counts accepted candidates so
    signing retries follow the prescribed rekeying sequence.
    """
    comptime if N == 4:
        return _rfc6979_impl[N, HMACSHA256State](private_key, digest, skip, n)
    else:
        return _rfc6979_impl[N, HMACSHA384State](private_key, digest, skip, n)


@no_inline
def jacobian_add_affine_non_equal_ct[N: Int, N0: UInt64](p: JacobianPoint[N], q: Point[N], mod: Limbs[N], rr: Limbs[N], one_mont: Limbs[N]
) -> JacobianPoint[N]:
    var z1z1 = mont_sqr[N, N0](p.z, mod)
    var u2 = mont_mul[N, N0](q.x, z1z1, mod)
    var s2 = mont_mul[N, N0](q.y, mont_mul[N, N0](p.z, z1z1, mod), mod)
    var h = sub_mod(u2, p.x, mod)
    # (X3, Y3, Z3) and (4*X3, 8*Y3, 2*Z3) encode the same affine point.
    # Using undoubled H and R with a direct Z3 formula reduces field operations.
    var r = sub_mod(s2, p.y, mod)
    var z3 = mont_mul[N, N0](p.z, h, mod)
    var i = mont_sqr[N, N0](h, mod)
    var j = mont_mul[N, N0](h, i, mod)
    var v = mont_mul[N, N0](p.x, i, mod)
    var x3 = sub_mod(sub_mod(mont_sqr[N, N0](r, mod), j, mod), mul_small_mod(v, 2, mod), mod)
    var y3 = sub_mod(mont_mul[N, N0](r, sub_mod(v, x3, mod), mod), mont_mul[N, N0](p.y, j, mod), mod)
    var generic = JacobianPoint[N](x3, y3, z3, False)
    var q_as_jac = JacobianPoint[N](q.x, q.y, one_mont, False)
    var p_is_inf = zero_choice(p.z)
    return select_jacobian_ct(generic, q_as_jac, p_is_inf)
