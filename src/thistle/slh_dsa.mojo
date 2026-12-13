"""SLH-DSA and HashSLH-DSA (FIPS 205). Wipe private key bytes after use."""

from std.bit import byte_swap
from std.collections import List
from std.memory import Pointer
from std.os import abort
from .slh_dsa_batch import (
    _has_shake_x4, _shake_fors_tile, _shake_wots_full_x4, _shake_wots_verify_x4,
)
from .sha3 import (SHA3Context, sha3_update, shake_final, shake_final_into, sha3_224, sha3_256,
                   sha3_384, sha3_512, shake128, shake256)
from .random import random_bytes
from .utils import StackBuffer, ct_barrier_u64, zero_list_u8, zero_stack_u8, store_64be, volatile_wipe
from .sha2 import (sha256_transform_blocks, SHA256Context, SHA512Context, sha256_update, sha512_update, sha256_final_to_buffer, sha512_final_to_buffer,
                   sha256_final, sha512_final, sha256_final_with_len, sha512_final_with_len,
                   sha224_hash, sha256_hash, sha384_hash, sha512_hash)

# These sizes apply to the default SHAKE-128f parameter set.
comptime SLH_DSA_PUBLIC_KEY_SIZE = 32
comptime SLH_DSA_PRIVATE_KEY_SIZE = 64
comptime SLH_DSA_SIGNATURE_SIZE = 17088
comptime SLHDSAParams = Int
comptime SLH_DSA_SHAKE_128S = 0
comptime SLH_DSA_SHAKE_128F = 1
comptime SLH_DSA_SHAKE_192S = 2
comptime SLH_DSA_SHAKE_192F = 3
comptime SLH_DSA_SHAKE_256S = 4
comptime SLH_DSA_SHAKE_256F = 5
comptime SLH_DSA_SHA2_128S = 6
comptime SLH_DSA_SHA2_128F = 7
comptime SLH_DSA_SHA2_192S = 8
comptime SLH_DSA_SHA2_192F = 9
comptime SLH_DSA_SHA2_256S = 10
comptime SLH_DSA_SHA2_256F = 11

struct _Params(Copyable):
    var shake: Bool
    var n: Int
    var d: Int
    var hp: Int
    var a: Int
    var k: Int
    var m: Int
    # Every node in the tree starts with the same padded public seed.
    var seed256: SIMD[DType.uint32, 8]
    var seed512: SIMD[DType.uint64, 8]

    def __init__(out self, shake: Bool, n: Int, d: Int, hp: Int, a: Int, k: Int, m: Int):
        self.shake = shake
        self.n = n
        self.d = d
        self.hp = hp
        self.a = a
        self.k = k
        self.m = m
        self.seed256 = SIMD[DType.uint32, 8](0)
        self.seed512 = SIMD[DType.uint64, 8](0)

    def init_tree_seed(mut self, pk_seed: Span[mut=False, UInt8, ...]):
        if self.shake:
            return
        var block = StackBuffer[UInt8, 128]()
        for i in range(self.n):
            block.push_unchecked(pk_seed[i])
        # The rest of the block is already zero.
        block.set_len(64)
        var ctx256 = SHA256Context()
        sha256_update(ctx256, block.as_span())
        self.seed256 = ctx256.state
        if self.n > 16:
            block.set_len(128)
            var ctx512 = SHA512Context()
            sha512_update(ctx512, block.as_span())
            self.seed512 = ctx512.state

    def wots_len(self) -> Int:
        return 2 * self.n + 3

    def fors_bytes(self) -> Int:
        return self.k * (self.a + 1) * self.n

    def xmss_bytes(self) -> Int:
        return (self.wots_len() + self.hp) * self.n

    def signature_size(self) -> Int:
        return self.n + self.fors_bytes() + self.d * self.xmss_bytes()

    def md_bytes(self) -> Int:
        return (self.k * self.a + 7) // 8

    def tree_bits(self) -> Int:
        return (self.d - 1) * self.hp


def _valid_params(params: SLHDSAParams) -> Bool:
    return params >= 0 and params < 12


def _get_params(params: SLHDSAParams) raises -> _Params:
    if not _valid_params(params):
        raise Error("Invalid SLH-DSA parameter set")
    var shake = params < 6
    var shape = params % 6
    if shape == 0:
        return _Params(shake, 16, 7, 9, 12, 14, 30)
    if shape == 1:
        return _Params(shake, 16, 22, 3, 6, 33, 34)
    if shape == 2:
        return _Params(shake, 24, 7, 9, 14, 17, 39)
    if shape == 3:
        return _Params(shake, 24, 22, 3, 8, 33, 42)
    if shape == 4:
        return _Params(shake, 32, 8, 8, 14, 22, 47)
    return _Params(shake, 32, 17, 4, 9, 35, 49)


def slhdsa_params(name: String) raises -> SLHDSAParams:
    """Select one of the twelve FIPS 205 parameter sets by its standard name."""
    if name == "SLH-DSA-SHAKE-128s":
        return SLH_DSA_SHAKE_128S
    if name == "SLH-DSA-SHAKE-128f":
        return SLH_DSA_SHAKE_128F
    if name == "SLH-DSA-SHAKE-192s":
        return SLH_DSA_SHAKE_192S
    if name == "SLH-DSA-SHAKE-192f":
        return SLH_DSA_SHAKE_192F
    if name == "SLH-DSA-SHAKE-256s":
        return SLH_DSA_SHAKE_256S
    if name == "SLH-DSA-SHAKE-256f":
        return SLH_DSA_SHAKE_256F
    if name == "SLH-DSA-SHA2-128s":
        return SLH_DSA_SHA2_128S
    if name == "SLH-DSA-SHA2-128f":
        return SLH_DSA_SHA2_128F
    if name == "SLH-DSA-SHA2-192s":
        return SLH_DSA_SHA2_192S
    if name == "SLH-DSA-SHA2-192f":
        return SLH_DSA_SHA2_192F
    if name == "SLH-DSA-SHA2-256s":
        return SLH_DSA_SHA2_256S
    if name == "SLH-DSA-SHA2-256f":
        return SLH_DSA_SHA2_256F

    raise Error("Invalid SLH-DSA parameter set name")


def slhdsa_public_key_size(params: SLHDSAParams = SLH_DSA_SHAKE_128F) raises -> Int:
    return 2 * _get_params(params).n


def slhdsa_private_key_size(params: SLHDSAParams = SLH_DSA_SHAKE_128F) raises -> Int:
    return 4 * _get_params(params).n


def slhdsa_signature_size(params: SLHDSAParams = SLH_DSA_SHAKE_128F) raises -> Int:
    return _get_params(params).signature_size()


def _word(mut b: StackBuffer[UInt8, ...], x: UInt32):
    for i in range(4):
        b.push_unchecked(UInt8(x >> UInt32((3 - i) * 8)))


def _root_equal(a: Span[mut=False, UInt8, ...], b: Span[mut=False, UInt8, ...]) -> Bool:
    if len(a) != len(b):
        return False
    var diff = UInt64(0)
    for i in range(len(a)):
        diff |= UInt64(a[i] ^ b[i])
    return ct_barrier_u64(diff) == 0


def _append(mut out: List[UInt8], data: Span[mut=False, UInt8, ...]):
    for i in range(len(data)):
        out.append(data[i])


def _copy(data: Span[mut=False, UInt8, ...]) -> List[UInt8]:
    var out = List[UInt8](capacity=len(data))
    _append(out, data)
    return out^


# FIPS 205, sections 11.1 and 11.2
@always_inline
def _hash_prefix(mut prefix: StackBuffer[UInt8, 150], p: _Params,
                 pk_seed: Span[mut=False, UInt8, ...], layer: Int,
                 tree: UInt64, typ: Int, keypair: Int, word6: Int, word7: Int):
    if p.shake:
        for i in range(p.n):
            prefix.push_unchecked(pk_seed[i])
        # SHAKE uses the full address. The top 32 bits of the tree index are zero.
        _word(prefix, UInt32(layer))
        _word(prefix, 0)
        _word(prefix, UInt32(tree >> 32))
        _word(prefix, UInt32(tree))
        _word(prefix, UInt32(typ))
    else:
        # SHA2 uses the compressed address after the padded seed.
        prefix.push_unchecked(UInt8(layer))
        _word(prefix, UInt32(tree >> 32))
        _word(prefix, UInt32(tree))
        prefix.push_unchecked(UInt8(typ))
    _word(prefix, UInt32(keypair))
    _word(prefix, UInt32(word6))
    _word(prefix, UInt32(word7))


struct _SLHSHA2Block:
    """Reuse the last SHA-256 block for the 22-byte address and the chain input."""
    var _block: StackBuffer[UInt8, 64]
    var _n: Int

    @always_inline
    def __init__(out self, prefix: Span[UInt8, ...], n: Int):
        if len(prefix) != 22 or (n != 16 and n != 24 and n != 32):
            abort("invalid SLH-DSA SHA2 F/PRF block")
        self._block = StackBuffer[UInt8, 64](fill=0)
        self._n = n
        var src = prefix.unsafe_ptr()
        var dst = self._block.ptr()
        dst.unsafe_store[width=16, alignment=1](0, src.unsafe_load[width=16, alignment=1]())
        dst.unsafe_store[width=4, alignment=1](16, src.unsafe_load[width=4, alignment=1](16))
        dst.unsafe_store[width=2, alignment=1](20, src.unsafe_load[width=2, alignment=1](20))
        dst.unsafe_store(22 + n, UInt8(0x80))
        # The length includes the 64-byte seed block we hashed earlier.
        store_64be(dst, 56, UInt64(64 + 22 + n) * 8)

    def __deinit__(deinit self):
        # The block can still contain secret key material.
        volatile_wipe(self._block.ptr(), 64)

    @always_inline
    def set_step(mut self, step: UInt8):
        self._block[21] = step

    @always_inline
    def absorb(mut self, data: Span[UInt8, ...]):
        if len(data) != self._n:
            abort("invalid SLH-DSA SHA2 F/PRF input size")
        var src = data.unsafe_ptr()
        var dst = self._block.ptr().unsafe_offset(22)
        dst.unsafe_store[width=16, alignment=1](0, src.unsafe_load[width=16, alignment=1]())
        if self._n == 32:
            dst.unsafe_store[width=16, alignment=1](16, src.unsafe_load[width=16, alignment=1](16))
        elif self._n == 24:
            dst.unsafe_store[width=8, alignment=1](16, src.unsafe_load[width=8, alignment=1](16))

    @always_inline
    def digest_into(self, seed: SIMD[DType.uint32, 8],
                    output: Pointer[mut=True, UInt8, _, address_space=_]):
        var state = seed
        sha256_transform_blocks(state, self._block.ptr(), 1)
        for i in range(8):
            output.unsafe_offset(i * 4).unsafe_bitcast[UInt32]().unsafe_store[alignment=1](byte_swap(state[i]))
        volatile_wipe(Pointer(to=state).unsafe_bitcast[UInt32](), 8)


# SHA-512 writes 64 bytes before we truncate the digest to the node size.
def _hash_node(p: _Params, pk_seed: Span[mut=False, UInt8, ...], layer: Int,
               tree: UInt64, typ: Int, keypair: Int, word6: Int, word7: Int,
               data: Span[mut=False, UInt8, ...]) -> StackBuffer[UInt8, 64]:
    # At categories 3 and 5, only H and T_l switch to SHA-512.
    var wide = p.n > 16 and (typ == 1 or typ == 2 or typ == 4 or (typ == 3 and word6 > 0))
    var prefix = StackBuffer[UInt8, 150]()
    _hash_prefix(prefix, p, pk_seed, layer, tree, typ, keypair, word6, word7)
    var out = StackBuffer[UInt8, 64]()
    if p.shake:
        var ctx = SHA3Context(1088)
        sha3_update(ctx, prefix.as_span())
        sha3_update(ctx, data)
        shake_final_into(ctx, out, p.n)
    elif wide:
        var ctx = SHA512Context(p.seed512)
        ctx.count_low = 1024
        sha512_update(ctx, prefix.as_span())
        sha512_update(ctx, data)
        sha512_final_to_buffer(ctx, out.ptr())
    elif len(data) == p.n:
        var block = _SLHSHA2Block(prefix.as_span(), p.n)
        block.absorb(data)
        block.digest_into(p.seed256, out.ptr())
    else:
        var ctx = SHA256Context(p.seed256)
        ctx.count = 512
        sha256_update(ctx, prefix.as_span())
        sha256_update(ctx, data)
        sha256_final_to_buffer(ctx, out.ptr())
    out.set_len(p.n)
    return out^


def _hash(p: _Params, pk_seed: Span[mut=False, UInt8, ...], layer: Int,
          tree: UInt64, typ: Int, keypair: Int, word6: Int, word7: Int,
          data: Span[mut=False, UInt8, ...]) -> List[UInt8]:
    var node = _hash_node(p, pk_seed, layer, tree, typ, keypair, word6, word7, data)
    var out = _copy(node.as_span())
    # Wipe the unused part of the digest too.
    zero_stack_u8(node)
    return out^


# WOTS+ uses address type 0 for each step in the chain (Algorithm 5).
def _chain(p: _Params, mut value: List[UInt8], start: Int, end: Int,
           pk_seed: Span[mut=False, UInt8, ...], layer: Int, tree: UInt64, leaf: Int, chain: Int):
    if start >= end:
        return
    # Only the step number changes between hashes.
    var prefix = StackBuffer[UInt8, 150]()
    _hash_prefix(prefix, p, pk_seed, layer, tree, 0, leaf, chain, 0)
    var digest = StackBuffer[UInt8, 32]()
    for i in range(p.n):
        digest.push_unchecked(value[i])
    zero_list_u8(value)
    if p.shake:
        for step in range(start, end):
            prefix[prefix.len() - 1] = UInt8(step)
            var ctx = SHA3Context(1088)
            sha3_update(ctx, prefix.as_span())
            sha3_update(ctx, digest.as_span())
            shake_final_into(ctx, digest, p.n)
    else:
        digest.set_len(32)
        var block = _SLHSHA2Block(prefix.as_span(), p.n)
        for step in range(start, end):
            block.set_step(UInt8(step))
            block.absorb(digest.as_span()[:p.n])
            block.digest_into(p.seed256, digest.ptr())
    for i in range(p.n):
        value[i] = digest[i]
    zero_stack_u8(digest)


# Build the WOTS+ public key from the ends of the chains (Algorithms 6 and 7).
def _wots_leaf(p: _Params, sk_seed: Span[mut=False, UInt8, ...], pk_seed: Span[mut=False, UInt8, ...],
               layer: Int, tree: UInt64, leaf: Int) -> StackBuffer[UInt8, 64]:
    var nodes = List[UInt8](capacity=p.wots_len() * p.n)
    var i = 0
    # AVX2 runs 15-step SHAKE chains.
    comptime if _has_shake_x4:
        if p.shake:
            while i + 4 <= p.wots_len():
                if p.n == 16:
                    _shake_wots_full_x4[16](nodes, sk_seed, pk_seed, layer, tree, leaf, i)
                elif p.n == 24:
                    _shake_wots_full_x4[24](nodes, sk_seed, pk_seed, layer, tree, leaf, i)
                else:
                    _shake_wots_full_x4[32](nodes, sk_seed, pk_seed, layer, tree, leaf, i)
                i += 4
    while i < p.wots_len():
        var v = _hash(p, pk_seed, layer, tree, 5, leaf, i, 0, sk_seed)
        _chain(p, v, 0, 15, pk_seed, layer, tree, leaf, i)
        _append(nodes, Span[UInt8, ...](v))
        i += 1
    return _hash_node(p, pk_seed, layer, tree, 1, leaf, 0, 0, Span[UInt8, ...](nodes))


# Read the most significant digit first and append the WOTS+ checksum (Algorithm 4).
def _wots_digits(p: _Params, message: Span[mut=False, UInt8, ...]) -> List[Int]:
    var digits = List[Int](capacity=p.wots_len())
    var checksum = 0
    for i in range(p.n):
        var hi = Int(message[i] >> 4)
        var lo = Int(message[i] & 15)
        digits.append(hi)
        digits.append(lo)
        checksum += 30 - hi - lo
    digits.append((checksum >> 8) & 15)
    digits.append((checksum >> 4) & 15)
    digits.append(checksum & 15)
    return digits^


def _wots_sign(p: _Params, mut sig: List[UInt8], message: Span[mut=False, UInt8, ...],
               sk_seed: Span[mut=False, UInt8, ...], pk_seed: Span[mut=False, UInt8, ...],
               layer: Int, tree: UInt64, leaf: Int):
    var digits = _wots_digits(p, message)
    for i in range(p.wots_len()):
        var v = _hash(p, pk_seed, layer, tree, 5, leaf, i, 0, sk_seed)
        _chain(p, v, 0, digits[i], pk_seed, layer, tree, leaf, i)
        _append(sig, Span[UInt8, ...](v))
        zero_list_u8(v)


def _wots_pk_from_sig(p: _Params, sig: Span[mut=False, UInt8, ...], message: Span[mut=False, UInt8, ...],
                      pk_seed: Span[mut=False, UInt8, ...], layer: Int, tree: UInt64, leaf: Int) -> List[UInt8]:
    var digits = _wots_digits(p, message)
    comptime if _has_shake_x4:
        if p.shake:
            var endpoints: List[UInt8]
            if p.n == 16:
                endpoints = _shake_wots_verify_x4[16](sig, digits, pk_seed, layer, tree, leaf)
            elif p.n == 24:
                endpoints = _shake_wots_verify_x4[24](sig, digits, pk_seed, layer, tree, leaf)
            else:
                endpoints = _shake_wots_verify_x4[32](sig, digits, pk_seed, layer, tree, leaf)
            return _hash(p, pk_seed, layer, tree, 1, leaf, 0, 0, Span[UInt8, ...](endpoints))
    var nodes = List[UInt8](capacity=p.wots_len() * p.n)
    for i in range(p.wots_len()):
        var v = _copy(sig[i * p.n : (i + 1) * p.n])
        _chain(p, v, digits[i], 15, pk_seed, layer, tree, leaf, i)
        _append(nodes, Span[UInt8, ...](v))
    return _hash(p, pk_seed, layer, tree, 1, leaf, 0, 0, Span[UInt8, ...](nodes))


# H(PK.seed, ADRS, left || right).
def _parent_node(p: _Params, pk_seed: Span[mut=False, UInt8, ...], layer: Int, tree: UInt64, typ: Int,
            keypair: Int, height: Int, index: Int,
            left: Span[mut=False, UInt8, ...], right: Span[mut=False, UInt8, ...]) -> StackBuffer[UInt8, 64]:
    var children = StackBuffer[UInt8, 64]()
    for i in range(p.n):
        children.push_unchecked(left[i])
    for i in range(p.n):
        children.push_unchecked(right[i])
    return _hash_node(p, pk_seed, layer, tree, typ, keypair, height, index, children.as_span())


def _parent(p: _Params, pk_seed: Span[mut=False, UInt8, ...], layer: Int, tree: UInt64, typ: Int,
            keypair: Int, height: Int, index: Int,
            left: Span[mut=False, UInt8, ...], right: Span[mut=False, UInt8, ...]) -> List[UInt8]:
    var node = _parent_node(p, pk_seed, layer, tree, typ, keypair, height, index, left, right)
    return _copy(node.as_span())


# The index counts XMSS nodes at this height (Algorithm 9).
def _xmss_node(p: _Params, sk_seed: Span[mut=False, UInt8, ...], pk_seed: Span[mut=False, UInt8, ...],
               layer: Int, tree: UInt64, height: Int, index: Int) -> StackBuffer[UInt8, 64]:
    if height == 0:
        return _wots_leaf(p, sk_seed, pk_seed, layer, tree, index)
    var left = _xmss_node(p, sk_seed, pk_seed, layer, tree, height - 1, index * 2)
    var right = _xmss_node(p, sk_seed, pk_seed, layer, tree, height - 1, index * 2 + 1)
    return _parent_node(p, pk_seed, layer, tree, 2, 0, height, index,
                   left.as_span(), right.as_span())


# The XMSS path starts at the leaf and climbs toward the root (Algorithms 10 and 11).
def _xmss_sign(p: _Params, mut sig: List[UInt8], message: Span[mut=False, UInt8, ...],
               sk_seed: Span[mut=False, UInt8, ...], pk_seed: Span[mut=False, UInt8, ...],
               layer: Int, tree: UInt64, leaf: Int):
    _wots_sign(p, sig, message, sk_seed, pk_seed, layer, tree, leaf)
    for j in range(p.hp):
        var sibling = _xmss_node(p, sk_seed, pk_seed, layer, tree, j, (leaf >> j) ^ 1)
        _append(sig, sibling.as_span())


def _path_root(p: _Params, var node: List[UInt8], auth: Span[mut=False, UInt8, ...], var index: Int, height: Int,
               pk_seed: Span[mut=False, UInt8, ...], layer: Int, tree: UInt64,
               typ: Int, keypair: Int) -> List[UInt8]:
    for j in range(height):
        var sibling = auth[j * p.n : (j + 1) * p.n]
        if (index & 1) == 0:
            node = _parent(p, pk_seed, layer, tree, typ, keypair, j + 1, index >> 1,
                           Span[UInt8, ...](node), sibling)
        else:
            node = _parent(p, pk_seed, layer, tree, typ, keypair, j + 1, index >> 1,
                           sibling, Span[UInt8, ...](node))
        index >>= 1
    return node^


def _xmss_pk_from_sig(p: _Params, sig: Span[mut=False, UInt8, ...], message: Span[mut=False, UInt8, ...],
                      pk_seed: Span[mut=False, UInt8, ...], layer: Int, tree: UInt64, leaf: Int) -> List[UInt8]:
    var node = _wots_pk_from_sig(p, sig[:p.wots_len() * p.n], message, pk_seed, layer, tree, leaf)
    return _path_root(p, node^, sig[p.wots_len() * p.n:], leaf, p.hp, pk_seed, layer, tree, 2, 0)


# FORS numbers nodes across all trees at each height (Algorithms 14 and 15).
def _fors_sk(p: _Params, sk_seed: Span[mut=False, UInt8, ...], pk_seed: Span[mut=False, UInt8, ...],
             tree: UInt64, leaf: Int, index: Int) -> StackBuffer[UInt8, 64]:
    return _hash_node(p, pk_seed, 0, tree, 6, leaf, 0, index, sk_seed)


def _fors_node(p: _Params, sk_seed: Span[mut=False, UInt8, ...], pk_seed: Span[mut=False, UInt8, ...],
               tree: UInt64, leaf: Int, height: Int, index: Int) -> StackBuffer[UInt8, 64]:
    comptime if _has_shake_x4:
        if p.shake and height >= 2 and height <= 4:
            if p.n == 16:
                return _shake_fors_tile[16](sk_seed, pk_seed, tree, leaf, height, index)
            elif p.n == 24:
                return _shake_fors_tile[24](sk_seed, pk_seed, tree, leaf, height, index)
            else:
                return _shake_fors_tile[32](sk_seed, pk_seed, tree, leaf, height, index)
    if height == 0:
        var sk = _fors_sk(p, sk_seed, pk_seed, tree, leaf, index)
        var node = _hash_node(p, pk_seed, 0, tree, 3, leaf, 0, index, sk.as_span())
        zero_stack_u8(sk)
        return node^
    var left = _fors_node(p, sk_seed, pk_seed, tree, leaf, height - 1, index * 2)
    var right = _fors_node(p, sk_seed, pk_seed, tree, leaf, height - 1, index * 2 + 1)
    return _parent_node(p, pk_seed, 0, tree, 3, leaf, height, index,
                   left.as_span(), right.as_span())


# FIPS 205 base_2b is MSB-first (unlike the older SPHINCS+ FORS bit order).
def _fors_index(p: _Params, md: Span[mut=False, UInt8, ...], i: Int) -> Int:
    var idx = 0
    for j in range(p.a):
        var bit = i * p.a + j
        idx = (idx << 1) | Int((md[bit >> 3] >> UInt8(7 - (bit & 7))) & 1)
    return idx


def _fors_sign(p: _Params, mut sig: List[UInt8], md: Span[mut=False, UInt8, ...],
               sk_seed: Span[mut=False, UInt8, ...], pk_seed: Span[mut=False, UInt8, ...],
               tree: UInt64, leaf: Int):
    for i in range(p.k):
        var index = (i << p.a) + _fors_index(p, md, i)
        var sk = _fors_sk(p, sk_seed, pk_seed, tree, leaf, index)
        _append(sig, sk.as_span())
        zero_stack_u8(sk)
        for j in range(p.a):
            var sibling = _fors_node(p, sk_seed, pk_seed, tree, leaf, j, (index >> j) ^ 1)
            _append(sig, sibling.as_span())


def _fors_pk_from_sig(p: _Params, sig: Span[mut=False, UInt8, ...], md: Span[mut=False, UInt8, ...],
                      pk_seed: Span[mut=False, UInt8, ...], tree: UInt64, leaf: Int) -> List[UInt8]:
    var roots = List[UInt8](capacity=p.k * p.n)
    for i in range(p.k):
        var index = (i << p.a) + _fors_index(p, md, i)
        var off = i * (p.a + 1) * p.n
        var node = _hash(p, pk_seed, 0, tree, 3, leaf, 0, index, sig[off : off + p.n])
        var root = _path_root(p, node^, sig[off + p.n : off + (p.a + 1) * p.n],
                              index, p.a, pk_seed, 0, tree, 3, leaf)
        _append(roots, Span[UInt8, ...](root))
    return _hash(p, pk_seed, 0, tree, 4, leaf, 0, 0, Span[UInt8, ...](roots))


# Each selector is the last number in the NIST object identifier for that hash.
comptime SLHDSAPrehash = Int
comptime SLH_DSA_PREHASH_SHA256 = 1
comptime SLH_DSA_PREHASH_SHA384 = 2
comptime SLH_DSA_PREHASH_SHA512 = 3
comptime SLH_DSA_PREHASH_SHA224 = 4
comptime SLH_DSA_PREHASH_SHA512_224 = 5
comptime SLH_DSA_PREHASH_SHA512_256 = 6
comptime SLH_DSA_PREHASH_SHA3_224 = 7
comptime SLH_DSA_PREHASH_SHA3_256 = 8
comptime SLH_DSA_PREHASH_SHA3_384 = 9
comptime SLH_DSA_PREHASH_SHA3_512 = 10
comptime SLH_DSA_PREHASH_SHAKE128 = 11
comptime SLH_DSA_PREHASH_SHAKE256 = 12

def _valid_prehash(prehash: SLHDSAPrehash) -> Bool:
    return prehash >= 1 and prehash <= 12


def slhdsa_prehash(name: String) raises -> SLHDSAPrehash:
    """Accept both the standard hash name and the spelling used in ACVP tests."""
    if name == "SHA2-256" or name == "SHA-256":
        return SLH_DSA_PREHASH_SHA256
    if name == "SHA2-384" or name == "SHA-384":
        return SLH_DSA_PREHASH_SHA384
    if name == "SHA2-512" or name == "SHA-512":
        return SLH_DSA_PREHASH_SHA512
    if name == "SHA2-224" or name == "SHA-224":
        return SLH_DSA_PREHASH_SHA224
    if name == "SHA2-512/224" or name == "SHA-512/224":
        return SLH_DSA_PREHASH_SHA512_224
    if name == "SHA2-512/256" or name == "SHA-512/256":
        return SLH_DSA_PREHASH_SHA512_256
    if name == "SHA3-224":
        return SLH_DSA_PREHASH_SHA3_224
    if name == "SHA3-256":
        return SLH_DSA_PREHASH_SHA3_256
    if name == "SHA3-384":
        return SLH_DSA_PREHASH_SHA3_384
    if name == "SHA3-512":
        return SLH_DSA_PREHASH_SHA3_512
    if name == "SHAKE-128" or name == "SHAKE128":
        return SLH_DSA_PREHASH_SHAKE128
    if name == "SHAKE-256" or name == "SHAKE256":
        return SLH_DSA_PREHASH_SHAKE256

    raise Error("Invalid HashSLH-DSA prehash algorithm")


def slhdsa_prehash_preserves_strength(prehash: SLHDSAPrehash,
                                      params: SLHDSAParams = SLH_DSA_SHAKE_128F) -> Bool:
    """Check whether the prehash keeps the security strength of this parameter set (FIPS 205, sec. 10.2)."""
    if not _valid_prehash(prehash) or not _valid_params(params):
        return False
    # Each security level has a small and a fast variant.
    var n = 16 + 8 * ((params % 6) // 2)
    var digest_len = 32
    if prehash == SLH_DSA_PREHASH_SHA224 or prehash == SLH_DSA_PREHASH_SHA512_224 or prehash == SLH_DSA_PREHASH_SHA3_224:
        digest_len = 28
    elif prehash == SLH_DSA_PREHASH_SHA384 or prehash == SLH_DSA_PREHASH_SHA3_384:
        digest_len = 48
    elif prehash == SLH_DSA_PREHASH_SHA512 or prehash == SLH_DSA_PREHASH_SHA3_512 or prehash == SLH_DSA_PREHASH_SHAKE256:
        digest_len = 64
    return digest_len >= 2 * n


# SHA-512/t uses its own initial values (FIPS 180-4, sec. 5.3.6).
def _sha512_t(message: Span[mut=False, UInt8, ...], full256: Bool) -> List[UInt8]:
    var iv = SIMD[DType.uint64, 8](
        0x8C3D37C819544DA2, 0x73E1996689DCD4D6,
        0x1DFAB7AE32FF9C82, 0x679DD514582F9FCF,
        0x0F6D2B697BD44DA8, 0x77E36F7304C48942,
        0x3F9D85A86A1D36C8, 0x1112E6AD91D692A1)
    if full256:
        iv = SIMD[DType.uint64, 8](
            0x22312194FC2BF72C, 0x9F555FA3C84C64C2,
            0x2393B86B6F53B151, 0x963877195940EABD,
            0x96283EE2A88EFFE3, 0xBE5E1E2553863992,
            0x2B0199FC2C85B8AA, 0x0EB72DDC81C52CA2)
    var ctx = SHA512Context(iv)
    sha512_update(ctx, message)
    return sha512_final_with_len(ctx, 32 if full256 else 28)


def _prehash_message(prehash: SLHDSAPrehash, message: Span[mut=False, UInt8, ...]) raises -> List[UInt8]:
    if prehash == SLH_DSA_PREHASH_SHA256:
        return sha256_hash(message)
    if prehash == SLH_DSA_PREHASH_SHA384:
        return sha384_hash(message)
    if prehash == SLH_DSA_PREHASH_SHA512:
        return sha512_hash(message)
    if prehash == SLH_DSA_PREHASH_SHA224:
        return sha224_hash(message)
    if prehash == SLH_DSA_PREHASH_SHA512_224:
        return _sha512_t(message, False)
    if prehash == SLH_DSA_PREHASH_SHA512_256:
        return _sha512_t(message, True)
    if prehash == SLH_DSA_PREHASH_SHA3_224:
        return sha3_224(message)
    if prehash == SLH_DSA_PREHASH_SHA3_256:
        return sha3_256(message)
    if prehash == SLH_DSA_PREHASH_SHA3_384:
        return sha3_384(message)
    if prehash == SLH_DSA_PREHASH_SHA3_512:
        return sha3_512(message)
    if prehash == SLH_DSA_PREHASH_SHAKE128:
        return shake128(message, 32)
    if prehash == SLH_DSA_PREHASH_SHAKE256:
        return shake256(message, 64)

    raise Error("Invalid HashSLH-DSA prehash algorithm")


# Keep the message separate so signing a large message needs no extra copy.
# Prehashed messages also include the hash identifier (FIPS 205, algorithms 22–25).
def _message_prefix(context: Span[mut=False, UInt8, ...], prehash: SLHDSAPrehash) -> StackBuffer[UInt8, 268]:
    var prefix = StackBuffer[UInt8, 268]()
    prefix.push_unchecked(UInt8(0 if prehash == 0 else 1))
    prefix.push_unchecked(UInt8(len(context)))
    for i in range(len(context)):
        prefix.push_unchecked(context[i])
    if prehash != 0:
        # 2.16.840.1.101.3.4.2.<prehash>, including DER tag and length.
        prefix.push_unchecked(0x06)
        prefix.push_unchecked(0x09)
        prefix.push_unchecked(0x60)
        prefix.push_unchecked(0x86)
        prefix.push_unchecked(0x48)
        prefix.push_unchecked(0x01)
        prefix.push_unchecked(0x65)
        prefix.push_unchecked(0x03)
        prefix.push_unchecked(0x04)
        prefix.push_unchecked(0x02)
        prefix.push_unchecked(UInt8(prehash))
    return prefix^


# FIPS 205 PRF_msg: SHAKE256 or HMAC-SHA-256/512, truncated to n.
# The HMAC key is n bytes, always shorter than the corresponding block size.
def _message_random(p: _Params, sk_prf: Span[mut=False, UInt8, ...],
                    randomizer: Span[mut=False, UInt8, ...],
                    message: Span[mut=False, UInt8, ...], prefix: Span[mut=False, UInt8, ...]) -> List[UInt8]:
    if p.shake:
        var ctx = SHA3Context(1088)
        sha3_update(ctx, sk_prf)
        sha3_update(ctx, randomizer)
        sha3_update(ctx, prefix)
        sha3_update(ctx, message)
        return shake_final(ctx, p.n)
    var blocksize = 64 if p.n == 16 else 128
    var pad = StackBuffer[UInt8, 128]()
    for i in range(blocksize):
        pad.push_unchecked((sk_prf[i] if i < p.n else UInt8(0)) ^ UInt8(0x36))
    if p.n == 16:
        var ctx = SHA256Context()
        sha256_update(ctx, pad.as_span())
        sha256_update(ctx, randomizer)
        sha256_update(ctx, prefix)
        sha256_update(ctx, message)
        var inner = sha256_final(ctx)
        for i in range(blocksize):
            pad[i] ^= UInt8(0x36 ^ 0x5c)
        var outer = SHA256Context()
        sha256_update(outer, pad.as_span())
        sha256_update(outer, Span[UInt8, ...](inner))
        zero_stack_u8(pad)
        zero_list_u8(inner)
        return sha256_final_with_len(outer, p.n)
    var ctx = SHA512Context()
    sha512_update(ctx, pad.as_span())
    sha512_update(ctx, randomizer)
    sha512_update(ctx, prefix)
    sha512_update(ctx, message)
    var inner = sha512_final(ctx)
    for i in range(blocksize):
        pad[i] ^= UInt8(0x36 ^ 0x5c)
    var outer = SHA512Context()
    sha512_update(outer, pad.as_span())
    sha512_update(outer, Span[UInt8, ...](inner))
    zero_stack_u8(pad)
    zero_list_u8(inner)
    return sha512_final_with_len(outer, p.n)


# MGF1 per RFC 8017 B.2.1, using the big-endian four-byte counter.
def _mgf1(p: _Params, r: Span[mut=False, UInt8, ...],
          pk_seed: Span[mut=False, UInt8, ...], digest: Span[mut=False, UInt8, ...]) -> List[UInt8]:
    var seed = StackBuffer[UInt8, 132]()
    for i in range(p.n):
        seed.push_unchecked(r[i])
    for i in range(p.n):
        seed.push_unchecked(pk_seed[i])
    for i in range(len(digest)):
        seed.push_unchecked(digest[i])
    var base_len = seed.len()
    var out = List[UInt8](capacity=p.m)
    var counter = UInt32(0)
    while len(out) < p.m:
        seed.set_len(base_len)
        _word(seed, counter)
        if p.n == 16:
            var ctx = SHA256Context()
            sha256_update(ctx, seed.as_span())
            var block = sha256_final_with_len(ctx, min(32, p.m - len(out)))
            _append(out, Span[UInt8, ...](block))
        else:
            var ctx = SHA512Context()
            sha512_update(ctx, seed.as_span())
            var block = sha512_final_with_len(ctx, min(64, p.m - len(out)))
            _append(out, Span[UInt8, ...](block))
        counter += 1
    return out^


def _message_digest(p: _Params, r: Span[mut=False, UInt8, ...], pk: Span[mut=False, UInt8, ...],
                    message: Span[mut=False, UInt8, ...], prefix: Span[mut=False, UInt8, ...]) -> List[UInt8]:
    if p.shake:
        var ctx = SHA3Context(1088)
        sha3_update(ctx, r)
        sha3_update(ctx, pk)
        sha3_update(ctx, prefix)
        sha3_update(ctx, message)
        return shake_final(ctx, p.m)
    if p.n == 16:
        var ctx = SHA256Context()
        sha256_update(ctx, r)
        sha256_update(ctx, pk)
        sha256_update(ctx, prefix)
        sha256_update(ctx, message)
        var digest = sha256_final(ctx)
        return _mgf1(p, r, pk[:p.n], Span[UInt8, ...](digest))
    var ctx = SHA512Context()
    sha512_update(ctx, r)
    sha512_update(ctx, pk)
    sha512_update(ctx, prefix)
    sha512_update(ctx, message)
    var digest = sha512_final(ctx)
    return _mgf1(p, r, pk[:p.n], Span[UInt8, ...](digest))


def _tree_index(p: _Params, md: Span[mut=False, UInt8, ...]) -> UInt64:
    var tree: UInt64 = 0
    var start = p.md_bytes()
    var bits = p.tree_bits()
    for i in range(start, start + (bits + 7) // 8):
        tree = (tree << 8) | UInt64(md[i])
    # The 256f tree index fills all 64 bits, so it needs no mask.
    if bits == 64:
        return tree
    return tree & ((UInt64(1) << UInt64(bits)) - 1)


def _leaf_index(p: _Params, md: Span[mut=False, UInt8, ...]) -> Int:
    var leaf = 0
    for i in range(p.m - (p.hp + 7) // 8, p.m):
        leaf = (leaf << 8) | Int(md[i])
    return leaf & ((1 << p.hp) - 1)


def slhdsa_keygen_from_seeds(sk_seed: Span[mut=False, UInt8, ...], sk_prf: Span[mut=False, UInt8, ...],
                             pk_seed: Span[mut=False, UInt8, ...], params: SLHDSAParams = SLH_DSA_SHAKE_128F) raises -> Tuple[List[UInt8], List[UInt8]]:
    """Use three independent seeds. For new keys, call slhdsa_keygen()."""
    var p = _get_params(params)
    if len(sk_seed) != p.n or len(sk_prf) != p.n or len(pk_seed) != p.n:
        raise Error("SLH-DSA seeds must each be n bytes")
    p.init_tree_seed(pk_seed)
    var root = _xmss_node(p, sk_seed, pk_seed, p.d - 1, 0, p.hp, 0)
    var pk = List[UInt8](capacity=2 * p.n)
    _append(pk, pk_seed)
    _append(pk, root.as_span())
    var sk = List[UInt8](capacity=4 * p.n)
    _append(sk, sk_seed)
    _append(sk, sk_prf)
    _append(sk, Span[UInt8, ...](pk))
    return (pk^, sk^)


def slhdsa_keygen(params: SLHDSAParams = SLH_DSA_SHAKE_128F) raises -> Tuple[List[UInt8], List[UInt8]]:
    """Generate a raw public/private key pair using OS entropy."""
    var p = _get_params(params)
    var seeds = random_bytes(3 * p.n)
    try:
        var s = Span[UInt8, ...](seeds)
        return slhdsa_keygen_from_seeds(s[:p.n], s[p.n:2 * p.n], s[2 * p.n:], params)
    finally:
        zero_list_u8(seeds)


def slhdsa_sign(sk: Span[mut=False, UInt8, ...], message: Span[mut=False, UInt8, ...],
                context: Span[mut=False, UInt8, ...], params: SLHDSAParams = SLH_DSA_SHAKE_128F) raises -> List[UInt8]:
    """Sign with fresh OS randomness."""
    return slhdsa_sign_hedged(sk, message, context, params)


def slhdsa_sign(sk: Span[mut=False, UInt8, ...], message: Span[mut=False, UInt8, ...],
                context: Span[mut=False, UInt8, ...], randomizer: Span[mut=False, UInt8, ...], params: SLHDSAParams = SLH_DSA_SHAKE_128F) raises -> List[UInt8]:
    """Supply your own n-byte randomizer or omit it to use the OS."""
    var p = _get_params(params)
    if len(sk) != 4 * p.n:
        raise Error("SLH-DSA invalid private key length")
    if len(context) > 255:
        raise Error("SLH-DSA context exceeds 255 bytes")
    if len(randomizer) != p.n:
        raise Error("SLH-DSA randomizer must be n bytes")
    var prefix = _message_prefix(context, 0)
    return _sign_internal(p, sk, message, prefix.as_span(), randomizer)


def _sign_internal(shape: _Params, sk: Span[mut=False, UInt8, ...], message: Span[mut=False, UInt8, ...],
                   prefix: Span[mut=False, UInt8, ...], randomizer: Span[mut=False, UInt8, ...]) raises -> List[UInt8]:
    var p = shape.copy()
    var sk_seed = sk[:p.n]
    var pk_seed = sk[2 * p.n : 3 * p.n]
    p.init_tree_seed(pk_seed)
    var r = _message_random(p, sk[p.n:2 * p.n], randomizer, message, prefix)
    var md = _message_digest(p, Span[UInt8, ...](r), sk[2 * p.n:], message, prefix)
    var tree = _tree_index(p, Span[UInt8, ...](md))
    var leaf = _leaf_index(p, Span[UInt8, ...](md))
    var sig = List[UInt8](capacity=p.signature_size())
    _append(sig, Span[UInt8, ...](r))
    _fors_sign(p, sig, Span[UInt8, ...](md), sk_seed, pk_seed, tree, leaf)
    var root = _fors_pk_from_sig(p, Span[UInt8, ...](sig)[p.n:], Span[UInt8, ...](md), pk_seed, tree, leaf)
    for layer in range(p.d):
        var off = len(sig)
        _xmss_sign(p, sig, Span[UInt8, ...](root), sk_seed, pk_seed, layer, tree, leaf)
        root = _xmss_pk_from_sig(p, Span[UInt8, ...](sig)[off:], Span[UInt8, ...](root), pk_seed, layer, tree, leaf)
        leaf = Int(tree & UInt64((1 << p.hp) - 1))
        tree >>= UInt64(p.hp)
    # Reject an inconsistent root in an imported raw private key.
    if not _root_equal(Span[UInt8, ...](root), sk[3 * p.n:]):
        zero_list_u8(sig)
        raise Error("SLH-DSA inconsistent private key root")
    return sig^


def slhdsa_sign_deterministic(sk: Span[mut=False, UInt8, ...], message: Span[mut=False, UInt8, ...],
                              context: Span[mut=False, UInt8, ...], params: SLHDSAParams = SLH_DSA_SHAKE_128F) raises -> List[UInt8]:
    """Sign deterministically using PK.seed as the randomizer (FIPS 205)."""
    var p = _get_params(params)
    if len(sk) != 4 * p.n:
        raise Error("SLH-DSA invalid private key length")
    return slhdsa_sign(sk, message, context, sk[2 * p.n:3 * p.n], params)


def slhdsa_sign_hedged(sk: Span[mut=False, UInt8, ...], message: Span[mut=False, UInt8, ...],
                       context: Span[mut=False, UInt8, ...], params: SLHDSAParams = SLH_DSA_SHAKE_128F) raises -> List[UInt8]:
    """Sign with a fresh randomizer from the operating system."""
    var p = _get_params(params)
    if len(sk) != 4 * p.n or len(context) > 255:
        raise Error("SLH-DSA invalid signing input")
    var rnd = random_bytes(p.n)
    try:
        return slhdsa_sign(sk, message, context, Span[UInt8, ...](rnd), params)
    finally:
        zero_list_u8(rnd)


def slhdsa_verify(pk: Span[mut=False, UInt8, ...], message: Span[mut=False, UInt8, ...],
                  sig: Span[mut=False, UInt8, ...], context: Span[mut=False, UInt8, ...], params: SLHDSAParams = SLH_DSA_SHAKE_128F) -> Bool:
    """Verify the signature against the original message and context."""
    var p: _Params
    try:
        p = _get_params(params)
    except:
        return False
    if len(pk) != 2 * p.n or len(sig) != p.signature_size() or len(context) > 255:
        return False
    var prefix = _message_prefix(context, 0)
    return _verify_internal(p, pk, message, sig, prefix.as_span())


def _verify_internal(shape: _Params, pk: Span[mut=False, UInt8, ...], message: Span[mut=False, UInt8, ...],
                     sig: Span[mut=False, UInt8, ...], prefix: Span[mut=False, UInt8, ...]) -> Bool:
    var p = shape.copy()
    var pk_seed = pk[:p.n]
    p.init_tree_seed(pk_seed)
    var md = _message_digest(p, sig[:p.n], pk, message, prefix)
    var tree = _tree_index(p, Span[UInt8, ...](md))
    var leaf = _leaf_index(p, Span[UInt8, ...](md))
    var root = _fors_pk_from_sig(p, sig[p.n:p.n + p.fors_bytes()], Span[UInt8, ...](md), pk_seed, tree, leaf)
    var off = p.n + p.fors_bytes()
    for layer in range(p.d):
        root = _xmss_pk_from_sig(p, sig[off:off + p.xmss_bytes()], Span[UInt8, ...](root), pk_seed, layer, tree, leaf)
        off += p.xmss_bytes()
        leaf = Int(tree & UInt64((1 << p.hp) - 1))
        tree >>= UInt64(p.hp)
    return _root_equal(Span[UInt8, ...](root), pk[p.n:])


def slhdsa_sign_prehash(sk: Span[mut=False, UInt8, ...], message: Span[mut=False, UInt8, ...],
                        context: Span[mut=False, UInt8, ...], prehash: SLHDSAPrehash,
                        params: SLHDSAParams = SLH_DSA_SHAKE_128F) raises -> List[UInt8]:
    """Prehash the message and sign with fresh OS randomness."""
    return slhdsa_sign_prehash_hedged(sk, message, context, prehash, params)


def slhdsa_sign_prehash(sk: Span[mut=False, UInt8, ...], message: Span[mut=False, UInt8, ...],
                        context: Span[mut=False, UInt8, ...], randomizer: Span[mut=False, UInt8, ...],
                        prehash: SLHDSAPrehash, params: SLHDSAParams = SLH_DSA_SHAKE_128F) raises -> List[UInt8]:
    """Sign the original message with the chosen prehash and an n-byte randomizer."""
    var p = _get_params(params)
    if len(sk) != 4 * p.n or len(context) > 255 or len(randomizer) != p.n:
        raise Error("Invalid HashSLH-DSA signing input")
    var digest = _prehash_message(prehash, message)
    var prefix = _message_prefix(context, prehash)
    return _sign_internal(p, sk, Span[UInt8, ...](digest), prefix.as_span(), randomizer)


def slhdsa_sign_prehash_deterministic(sk: Span[mut=False, UInt8, ...], message: Span[mut=False, UInt8, ...],
                                      context: Span[mut=False, UInt8, ...], prehash: SLHDSAPrehash,
                                      params: SLHDSAParams = SLH_DSA_SHAKE_128F) raises -> List[UInt8]:
    """Prehash the message and sign it using PK.seed as the randomizer."""
    var p = _get_params(params)
    if len(sk) != 4 * p.n:
        raise Error("Invalid HashSLH-DSA private key length")
    return slhdsa_sign_prehash(sk, message, context, sk[2 * p.n:3 * p.n], prehash, params)


def slhdsa_sign_prehash_hedged(sk: Span[mut=False, UInt8, ...], message: Span[mut=False, UInt8, ...],
                               context: Span[mut=False, UInt8, ...], prehash: SLHDSAPrehash,
                               params: SLHDSAParams = SLH_DSA_SHAKE_128F) raises -> List[UInt8]:
    """Prehash the message and sign it with a fresh randomizer from the operating system."""
    var p = _get_params(params)
    if len(sk) != 4 * p.n or len(context) > 255 or not _valid_prehash(prehash):
        raise Error("Invalid HashSLH-DSA signing input")
    var rnd = random_bytes(p.n)
    try:
        return slhdsa_sign_prehash(sk, message, context, Span[UInt8, ...](rnd), prehash, params)
    finally:
        zero_list_u8(rnd)


def slhdsa_verify_prehash(pk: Span[mut=False, UInt8, ...], message: Span[mut=False, UInt8, ...],
                          sig: Span[mut=False, UInt8, ...], context: Span[mut=False, UInt8, ...],
                          prehash: SLHDSAPrehash, params: SLHDSAParams = SLH_DSA_SHAKE_128F) -> Bool:
    """Verify a HashSLH-DSA signature against the original message."""
    if not _valid_prehash(prehash):
        return False
    try:
        var p = _get_params(params)
        if len(pk) != 2 * p.n or len(sig) != p.signature_size() or len(context) > 255:
            return False
        var digest = _prehash_message(prehash, message)
        var prefix = _message_prefix(context, prehash)
        return _verify_internal(p, pk, Span[UInt8, ...](digest), sig, prefix.as_span())
    except:
        return False
