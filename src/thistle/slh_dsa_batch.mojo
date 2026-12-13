"""Hash four SHAKE chains or FORS nodes at a time for SLH-DSA."""

from std.bit import byte_swap
from std.sys import CompilationTarget
from .sha3 import SHA3Context, keccak_f1600_x4, sha3_update, shake_final_into
from .utils import StackBuffer

comptime _Word4 = SIMD[DType.uint64, 4]
comptime _has_shake_x4 = CompilationTarget.is_x86() and CompilationTarget._has_feature["avx2"]()


@always_inline
def _le_word(data: Span[mut=False, UInt8, ...], i: Int) -> UInt64:
    # Keccak reads each group of eight bytes as a little-endian word.
    var w = UInt64(0)
    comptime for j in range(8):
        w |= UInt64(data[8 * i + j]) << UInt64(8 * j)
    return w


@always_inline
def _address_pair(hi: UInt32, lo: UInt32) -> UInt64:
    # The two 32-bit address fields are big-endian on the wire.
    return UInt64(byte_swap(hi)) | (UInt64(byte_swap(lo)) << 32)


@always_inline
def _wipe(mut state: Array[_Word4, 25]):
    var ptr = state.unsafe_ptr().unsafe_bitcast[UInt64]()
    for i in range(25):
        ptr.unsafe_store[width=4, volatile=True](4 * i, _Word4(0))


@always_inline
def _pad[at: Int](mut state: Array[_Word4, 25]):
    state[at] = _Word4(0x1f)
    comptime for i in range(at + 1, 25):
        state[i] = _Word4(0)
    # At 128 bytes the suffix and the last padding bit share a word.
    state[16] ^= _Word4(0x8000000000000000)


def _shake_wots_full_x4[n: Int](mut nodes: List[UInt8],
                               sk_seed: Span[mut=False, UInt8, ...],
                               pk_seed: Span[mut=False, UInt8, ...],
                               layer: Int, tree: UInt64, leaf: Int, first_chain: Int):
    """Run all 15 steps of four WOTS+ chains and append the results in order."""
    comptime assert n == 16 or n == 24 or n == 32
    comptime words = n // 8
    comptime data_start = words + 4
    comptime pad = 2 * words + 4
    var state = Array[_Word4, 25](fill=_Word4(0))
    var pk = Array[_Word4, words](fill=_Word4(0))
    comptime for i in range(words):
        pk[i] = _Word4(_le_word(pk_seed, i))
        state[i] = pk[i]
        state[data_start + i] = _Word4(_le_word(sk_seed, i))
    var layer_word = _Word4(_address_pair(UInt32(layer), 0))
    var tree_word = _Word4(byte_swap(tree))
    var chain_word = _Word4(
        _address_pair(UInt32(first_chain), 0),
        _address_pair(UInt32(first_chain + 1), 0),
        _address_pair(UInt32(first_chain + 2), 0),
        _address_pair(UInt32(first_chain + 3), 0))
    state[words] = layer_word
    state[words + 1] = tree_word
    state[words + 2] = _Word4(_address_pair(5, UInt32(leaf)))  # WOTS_PRF
    state[words + 3] = chain_word
    _pad[pad](state)
    keccak_f1600_x4(state)
    for step in range(15):
        # Save the digest as the next input before restoring the seed.
        comptime for i in range(words):
            state[data_start + i] = state[i]
            state[i] = pk[i]
        state[words] = layer_word
        state[words + 1] = tree_word
        state[words + 2] = _Word4(_address_pair(0, UInt32(leaf)))  # WOTS_HASH
        state[words + 3] = chain_word | _Word4(UInt64(byte_swap(UInt32(step))) << 32)
        _pad[pad](state)
        keccak_f1600_x4(state)
    for lane in range(4):
        comptime for i in range(words):
            var w = state[i][lane]
            comptime for j in range(8):
                nodes.append(UInt8(w >> UInt64(8 * j)))
    _wipe(state)


def _shake_wots_verify_x4[n: Int](
    sig: Span[mut=False, UInt8, ...], digits: List[Int],
    pk_seed: Span[mut=False, UInt8, ...],
    layer: Int, tree: UInt64, leaf: Int,
) -> List[UInt8]:
    """Only sort public chains. Sorting secret chains by length would reveal their digits."""
    comptime assert n == 16 or n == 24 or n == 32
    comptime chains = 2 * n + 3
    comptime words = n // 8
    comptime data_start = words + 4
    comptime pad = 2 * words + 4
    var nodes = List[UInt8](length=chains * n, fill=0)
    # Group chains by starting step. A digit of 15 already gives the final value.
    var counts = Array[Int, 16](fill=0)
    for i in range(chains):
        counts[digits[i]] += 1
    var offsets = Array[Int, 16](fill=0)
    for d in range(1, 16):
        offsets[d] = offsets[d - 1] + counts[d - 1]
    var active = offsets[15]
    var order = Array[Int, chains](fill=0)
    for i in range(chains):
        var d = digits[i]
        if d == 15:
            for j in range(n):
                nodes[i * n + j] = sig[i * n + j]
        else:
            order[offsets[d]] = i
            offsets[d] += 1
    var pk = Array[_Word4, words](fill=_Word4(0))
    comptime for i in range(words):
        pk[i] = _Word4(_le_word(pk_seed, i))
    var layer_word = _Word4(_address_pair(UInt32(layer), 0))
    var tree_word = _Word4(byte_swap(tree))
    var leaf_word = _Word4(_address_pair(0, UInt32(leaf)))
    for base in range(0, active, 4):
        var take = min(4, active - base)
        var indices = Array[Int, 4](fill=order[base])
        var starts = Array[Int, 4](fill=15)
        var chain_word = _Word4(0)
        var value = Array[_Word4, words](fill=_Word4(0))
        for lane in range(take):
            var chain = order[base + lane]
            indices[lane] = chain
            starts[lane] = digits[chain]
            chain_word[lane] = _address_pair(UInt32(chain), 0)
            comptime for i in range(words):
                value[i][lane] = _le_word(sig, chain * words + i)
        var state = Array[_Word4, 25](fill=_Word4(0))
        for step in range(starts[0], 15):
            comptime for i in range(words):
                state[i] = pk[i]
                state[data_start + i] = value[i]
            state[words] = layer_word
            state[words + 1] = tree_word
            state[words + 2] = leaf_word
            state[words + 3] = chain_word | _Word4(UInt64(byte_swap(UInt32(step))) << 32)
            _pad[pad](state)
            keccak_f1600_x4(state)
            # Each chain keeps its original value until its first step.
            var mask = _Word4(0)
            comptime for lane in range(4):
                mask[lane] = UInt64(0) - UInt64(step >= starts[lane])
            comptime for i in range(words):
                value[i] = (state[i] & mask) | (value[i] & ~mask)
        for lane in range(take):
            comptime for i in range(words):
                var w = value[i][lane]
                comptime for j in range(8):
                    nodes[indices[lane] * n + i * 8 + j] = UInt8(w >> UInt64(8 * j))
    return nodes^


@always_inline
def _indices(height: Int, first: Int) -> _Word4:
    return _Word4(_address_pair(UInt32(height), UInt32(first)),
                  _address_pair(UInt32(height), UInt32(first + 1)),
                  _address_pair(UInt32(height), UInt32(first + 2)),
                  _address_pair(UInt32(height), UInt32(first + 3)))


@always_inline
def _prefix[n: Int](mut state: Array[_Word4, 25],
                   pk: Array[_Word4, n // 8], tree: UInt64,
                   leaf: Int, typ: UInt32, height: Int, first: Int):
    comptime words = n // 8
    comptime for i in range(words):
        state[i] = pk[i]
    state[words] = _Word4(0)  # layer = 0, high 32 bits of tree = 0
    state[words + 1] = _Word4(byte_swap(tree))
    state[words + 2] = _Word4(_address_pair(typ, UInt32(leaf)))
    state[words + 3] = _indices(height, first)


@always_inline
def _leaves[n: Int](mut nodes: Array[UInt64, 64],
                   pk: Array[_Word4, n // 8],
                   sk_seed: Span[mut=False, UInt8, ...],
                   tree: UInt64, leaf: Int, first: Int, offset: Int):
    comptime words = n // 8
    comptime start = words + 4
    var state = Array[_Word4, 25](fill=_Word4(0))
    _prefix[n](state, pk, tree, leaf, 6, 0, first)  # FORS_PRF
    comptime for i in range(words):
        state[start + i] = _Word4(_le_word(sk_seed, i))
    _pad[2 * words + 4](state)
    keccak_f1600_x4(state)
    # Feed the secret straight into F without copying it out of the state.
    comptime for i in range(words):
        state[start + i] = state[i]
    _prefix[n](state, pk, tree, leaf, 3, 0, first)  # FORS_TREE
    _pad[2 * words + 4](state)
    keccak_f1600_x4(state)
    comptime for lane in range(4):
        comptime for i in range(words):
            nodes[(offset + lane) * words + i] = state[i][lane]
    _wipe(state)


@always_inline
def _parents[n: Int](mut nodes: Array[UInt64, 64],
                     pk: Array[_Word4, n // 8], tree: UInt64,
                     leaf: Int, height: Int, first: Int, offset: Int):
    comptime words = n // 8
    comptime start = words + 4
    var state = Array[_Word4, 25](fill=_Word4(0))
    _prefix[n](state, pk, tree, leaf, 3, height, first)
    comptime for i in range(2 * words):
        state[start + i] = _Word4(nodes[2 * offset * words + i],
                                  nodes[(2 * offset + 2) * words + i],
                                  nodes[(2 * offset + 4) * words + i],
                                  nodes[(2 * offset + 6) * words + i])
    _pad[3 * words + 4](state)
    keccak_f1600_x4(state)
    comptime for lane in range(4):
        comptime for i in range(words):
            nodes[(offset + lane) * words + i] = state[i][lane]
    _wipe(state)


def _scalar_parent[n: Int](mut nodes: Array[UInt64, 64],
                           pk_seed: Span[mut=False, UInt8, ...],
                           tree: UInt64, leaf: Int, height: Int, index: Int, offset: Int):
    comptime words = n // 8
    var input = StackBuffer[UInt8, 128]()
    for i in range(n):
        input.push_unchecked(pk_seed[i])
    for _ in range(8):
        input.push_unchecked(0)
    for j in range(8):
        input.push_unchecked(UInt8(tree >> UInt64(56 - 8 * j)))
    for w in range(4):
        var v = UInt32(3)
        if w == 1:
            v = UInt32(leaf)
        elif w == 2:
            v = UInt32(height)
        elif w == 3:
            v = UInt32(index)
        for j in range(4):
            input.push_unchecked(UInt8(v >> UInt32(24 - 8 * j)))
    comptime for i in range(2 * words):
        var v = nodes[2 * offset * words + i]
        comptime for j in range(8):
            input.push_unchecked(UInt8(v >> UInt64(8 * j)))
    var ctx = SHA3Context(1088)
    sha3_update(ctx, input.as_span())
    var digest = StackBuffer[UInt8, 64]()
    shake_final_into(ctx, digest, n)
    comptime for i in range(words):
        nodes[offset * words + i] = _le_word(digest.as_span(), i)


def _shake_fors_tile[n: Int](sk_seed: Span[mut=False, UInt8, ...],
                            pk_seed: Span[mut=False, UInt8, ...],
                            tree: UInt64, leaf: Int, height: Int, index: Int) -> StackBuffer[UInt8, 64]:
    """Hash 4, 8 or 16 leaves and reduce them to a single root in the same buffer."""
    comptime assert n == 16 or n == 24 or n == 32
    comptime words = n // 8
    var pk = Array[_Word4, words](fill=_Word4(0))
    comptime for i in range(words):
        pk[i] = _Word4(_le_word(pk_seed, i))
    var nodes = Array[UInt64, 64](fill=0)
    var count = 1 << height
    var first = index << height
    for j in range(0, count, 4):
        _leaves[n](nodes, pk, sk_seed, tree, leaf, first + j, j)
    for h in range(1, height + 1):
        count >>= 1
        first >>= 1
        if count >= 4:
            for j in range(0, count, 4):
                _parents[n](nodes, pk, tree, leaf, h, first + j, j)
        else:
            for j in range(count):
                _scalar_parent[n](nodes, pk_seed, tree, leaf, h, first + j, j)
    var root = StackBuffer[UInt8, 64]()
    comptime for i in range(words):
        comptime for j in range(8):
            root.push_unchecked(UInt8(nodes[i] >> UInt64(8 * j)))
    return root^
