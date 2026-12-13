"""Provides operating-system-backed cryptographically secure randomness."""

from std.collections import List
from std.memory import Pointer
from std.sys import CompilationTarget, inlined_assembly
from .utils import volatile_wipe


@always_inline
def _getrandom_linux_x86(buf: Pointer[mut=True, UInt8, _, address_space=_], length: Int) -> Int:
    # With flags set to zero, getrandom waits for the kernel RNG to initialize.
    return Int(
        inlined_assembly[
            "syscall",
            Int64,
            constraints="={rax},0,{rdi},{rsi},{rdx},~{rcx},~{r11},~{memory}",
            has_side_effect=True
        ](Int64(318), Int64(Int(buf)), Int64(length), Int64(0))
    )


@always_inline
def _getrandom_linux_aarch64(buf: Pointer[mut=True, UInt8, _, address_space=_], length: Int) -> Int:
    return Int(
        inlined_assembly[
            """
            mov x0, x9
            mov x1, x10
            mov x2, #0
            mov x8, #278
            svc #0
            """,
            Int64,
            constraints="=&{x0},{x9},{x10},~{x1},~{x2},~{x8},~{memory}",
            has_side_effect=True
        ](Int64(Int(buf)), Int64(length))
    )


@always_inline
def _getentropy_macos_aarch64(buf: Pointer[mut=True, UInt8, _, address_space=_], length: Int) -> Int:
    # Darwin sets carry on failure. Return -errno like Linux.
    return Int(
        inlined_assembly[
            """
            mov x0, x9
            mov x1, x10
            mov x16, #500
            svc #0x80
            b.cc 1f
            neg x0, x0
        1:
            """,
            Int64,
            constraints="=&{x0},{x9},{x10},~{x1},~{x16},~{cc},~{memory}",
            has_side_effect=True
        ](Int64(Int(buf)), Int64(length))
    )


def _fill_linux(buf: Pointer[mut=True, UInt8, _, address_space=_], length: Int) raises:
    var offset = 0
    while offset < length:
        var result: Int
        comptime if CompilationTarget.is_x86():
            result = _getrandom_linux_x86(buf.unsafe_offset(offset), length - offset)
        else:
            result = _getrandom_linux_aarch64(buf.unsafe_offset(offset), length - offset)
        if result < 0:
            if result == -4:  # EINTR
                continue
            raise Error("getrandom syscall failed")
        if result == 0:
            raise Error("getrandom returned zero bytes")
        if result > length - offset:
            raise Error("getrandom returned too many bytes")
        offset += result


def _fill_macos_aarch64(buf: Pointer[mut=True, UInt8, _, address_space=_], length: Int) raises:
    var offset = 0
    while offset < length:
        var chunk = min(256, length - offset)
        var result = _getentropy_macos_aarch64(buf.unsafe_offset(offset), chunk)
        if result < 0:
            if result == -4:  # EINTR
                continue
            raise Error("getentropy syscall failed")
        if result != 0:
            raise Error("getentropy returned unexpected value")
        offset += chunk


def random_fill(buf: Span[mut=True, UInt8, ...]) raises:
    """Fill the buffer from the OS. On failure, wipe it and raise."""
    var length = len(buf)
    if length == 0:
        return
    var ptr = buf.unsafe_ptr()

    try:
        comptime if CompilationTarget.is_linux() and (CompilationTarget.is_x86() or CompilationTarget.has_neon()):
            _fill_linux(ptr, length)
        elif CompilationTarget.is_macos() and CompilationTarget.is_apple_silicon():
            _fill_macos_aarch64(ptr, length)
        else:
            CompilationTarget.unsupported_target_error[operation="random_fill"]()
    except e:
        volatile_wipe(ptr, length)
        raise e^


def random_bytes(n: Int) raises -> List[UInt8]:
    """Return n random bytes from the OS."""
    if n < 0:
        raise Error("random_bytes length must be non-negative")
    var result = List[UInt8](length=n, fill=0)
    random_fill(Span[mut=True, UInt8, ...](result))
    return result^
