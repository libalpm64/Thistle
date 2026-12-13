"""TLS 1.3 record protection, byte-stream framing and handshake reassembly."""

from std.collections import List
from std.memory import Pointer, unsafe_memcpy
from .aes_ni import AESGCMContext
from .chacha20poly1305 import chacha20_poly1305_encrypt, chacha20_poly1305_decrypt
from .tls_kdf import tls13_traffic_key_sha256, tls13_traffic_iv_sha256
from .utils import volatile_wipe, zero_list_u8

comptime TLS13_ALERT: UInt8 = 21
comptime TLS13_HANDSHAKE: UInt8 = 22
comptime TLS13_APPLICATION_DATA: UInt8 = 23
comptime TLS13_MAX_CONTENT: Int = 16384
comptime _MAX_INNER: Int = TLS13_MAX_CONTENT + 1
comptime _TAG_LEN: Int = 16
comptime TLS13_AES128_GCM_SHA256: Int = 0x1301
comptime TLS13_CHACHA20_POLY1305_SHA256: Int = 0x1303
# Both suites use the stricter AES-GCM record budget (RFC 8446, sec. 5.5).
comptime TLS13_RECORD_LIMIT: UInt64 = 16777216
comptime TLS13_AES128_GCM_RECORD_LIMIT: UInt64 = TLS13_RECORD_LIMIT
comptime TLS13_CHANGE_CIPHER_SPEC: UInt8 = 20
comptime TLS13_MAX_CIPHERTEXT: Int = TLS13_MAX_CONTENT + 256
comptime TLS13_MAX_HANDSHAKE_BODY: Int = 65536
comptime TLS13_FRAMING_BUFFER_LIMIT: Int = 131072


def _put_bytes(mut msg: List[UInt8], pos: Int, data: Span[UInt8, ...]):
    if len(data) != 0:
        unsafe_memcpy(dest=msg.unsafe_ptr().unsafe_offset(pos),
            src=data.unsafe_ptr().unsafe_address_space_cast[AddressSpace.GENERIC](), count=len(data))


def _copy_bytes(data: Span[UInt8, ...]) -> List[UInt8]:
    var result = List[UInt8](unsafe_uninit_length=len(data))
    _put_bytes(result, 0, data)
    return result^


def _suite_key_size(cipher_suite: Int) raises -> Int:
    if cipher_suite == TLS13_AES128_GCM_SHA256:
        return 16
    if cipher_suite == TLS13_CHACHA20_POLY1305_SHA256:
        return 32
    raise Error("TLS 1.3 unsupported cipher suite")


def _check_content(content_type: UInt8, size: Int) raises:
    if content_type == TLS13_APPLICATION_DATA:
        return
    if content_type == TLS13_HANDSHAKE and size > 0:
        return
    if content_type == TLS13_ALERT and size == 2:
        return
    raise Error("TLS 1.3 invalid protected content type or length")


struct _TLS13RecordKey:
    var _aead: Optional[AESGCMContext]
    var _chacha_key: Array[UInt8, 32]
    var _cipher_suite: Int
    var _iv: Array[UInt8, 12]
    var _sequence: UInt64
    var _failed: Bool

    def __init__(out self, key: Span[UInt8, ...], iv: Span[UInt8, ...], cipher_suite: Int) raises:
        if len(iv) != 12:
            raise Error("TLS 1.3 requires a 12-byte IV")
        if len(key) != _suite_key_size(cipher_suite):
            raise Error("TLS 1.3 invalid traffic key length")
        self._chacha_key = Array[UInt8, 32](fill=0)
        if cipher_suite == TLS13_AES128_GCM_SHA256:
            self._aead = Optional[AESGCMContext](AESGCMContext(key))
        else:
            self._aead = None
            for i in range(32):
                self._chacha_key[i] = key[i]
        self._cipher_suite = cipher_suite
        self._iv = Array[UInt8, 12](fill=0)
        for i in range(12):
            self._iv[i] = iv[i]
        self._sequence = 0
        self._failed = False

    def __deinit__(deinit self):
        volatile_wipe(self._iv.unsafe_ptr(), 12)
        volatile_wipe(self._chacha_key.unsafe_ptr(), 32)

    def _check(self) raises:
        if self._failed:
            raise Error("TLS 1.3 record state has failed")
        if self._sequence >= TLS13_RECORD_LIMIT:
            raise Error("TLS 1.3 record key usage limit reached")

    def _nonce(self) -> Array[UInt8, 12]:
        var nonce = Array[UInt8, 12](fill=0)
        for i in range(12):
            nonce[i] = self._iv[i]
        for i in range(8):
            nonce[11 - i] ^= UInt8(self._sequence >> UInt64(8 * i))
        return nonce^

    def _encrypt_into(
        self, nonce: Span[UInt8, ...], plaintext: Span[UInt8, ...],
        aad: Span[UInt8, ...], ciphertext: Span[mut=True, UInt8, ...],
        tag: Span[mut=True, UInt8, ...],
    ) raises:
        if self._cipher_suite == TLS13_AES128_GCM_SHA256:
            ref aes = self._aead.unsafe_value()
            aes.encrypt_into(nonce, plaintext, aad, ciphertext, tag)
        else:
            chacha20_poly1305_encrypt(
                Span[UInt8, ...](self._chacha_key), nonce, aad, plaintext, ciphertext, tag,
            )

    def _decrypt_into(
        self, nonce: Span[UInt8, ...], ciphertext: Span[UInt8, ...],
        aad: Span[UInt8, ...], tag: Span[UInt8, ...],
        plaintext: Span[mut=True, UInt8, ...],
    ) raises -> Bool:
        if self._cipher_suite == TLS13_AES128_GCM_SHA256:
            ref aes = self._aead.unsafe_value()
            return aes.decrypt_into(nonce, ciphertext, aad, tag, plaintext)
        return chacha20_poly1305_decrypt(
            Span[UInt8, ...](self._chacha_key), nonce, aad, ciphertext, tag, plaintext,
        )


def _record_key(secret: Span[UInt8, ...], cipher_suite: Int) raises -> _TLS13RecordKey:
    var key = tls13_traffic_key_sha256(secret, _suite_key_size(cipher_suite))
    try:
        var iv = tls13_traffic_iv_sha256(secret)
        try:
            return _TLS13RecordKey(Span[UInt8, ...](key), Span[UInt8, ...](iv), cipher_suite)
        finally:
            zero_list_u8(iv)
    finally:
        zero_list_u8(key)


struct TLS13RecordSealer:
    """Use a fresh key and IV for each sending epoch."""
    var _state: _TLS13RecordKey

    def __init__(out self, key: Span[UInt8, ...], iv: Span[UInt8, ...],
                 cipher_suite: Int = TLS13_AES128_GCM_SHA256) raises:
        self._state = _TLS13RecordKey(key, iv, cipher_suite)

    def __init__(out self, *, traffic_secret: Span[UInt8, ...], cipher_suite: Int) raises:
        self._state = _record_key(traffic_secret, cipher_suite)

    def seal(mut self, content_type: UInt8, content: Span[UInt8, ...], padding: Int = 0) raises -> List[UInt8]:
        """Return the complete TLSCiphertext record, including its five-byte header."""
        self._state._check()
        if len(content) > TLS13_MAX_CONTENT or padding < 0 or padding > TLS13_MAX_CONTENT - len(content):
            raise Error("TLS 1.3 record content or padding too large")
        _check_content(content_type, len(content))
        var inner_len = len(content) + 1 + padding
        var encrypted_len = inner_len + _TAG_LEN
        var record = List[UInt8](unsafe_uninit_length=5 + encrypted_len)
        record[0] = TLS13_APPLICATION_DATA
        record[1] = 3
        record[2] = 3
        record[3] = UInt8(encrypted_len >> 8)
        record[4] = UInt8(encrypted_len & 255)
        _put_bytes(record, 5, content)
        var p = record.unsafe_ptr()
        var inner = p.unsafe_offset(5)
        inner[unsafe_offset=len(content)] = content_type
        for i in range(padding):
            inner[unsafe_offset=len(content) + 1 + i] = 0
        var nonce = self._state._nonce()
        # If encryption raises, this state must never reuse its nonce.
        self._state._failed = True
        try:
            # Only the inner plaintext overlaps its ciphertext.
            self._state._encrypt_into(
                Span[UInt8, ...](nonce),
                Span[UInt8, ...](
                    unsafe_ptr=inner.unsafe_mut_cast[False]().unsafe_origin_cast[ImmutAnyOrigin](),
                    length=inner_len),
                Span[UInt8, ...](unsafe_ptr=p.unsafe_mut_cast[False]().unsafe_origin_cast[ImmutAnyOrigin](), length=5),
                Span[mut=True, UInt8, ...](unsafe_ptr=inner, length=inner_len),
                Span[mut=True, UInt8, ...](
                    unsafe_ptr=inner.unsafe_offset(inner_len).unsafe_origin_cast[MutUntrackedOrigin](),
                    length=_TAG_LEN),
            )
        except e:
            # An error may leave part of the plaintext unencrypted.
            volatile_wipe(inner, inner_len)
            raise e
        finally:
            volatile_wipe(nonce.unsafe_ptr(), 12)
        self._state._sequence += 1
        self._state._failed = False
        return record^


struct TLS13RecordOpener:
    """Discard the connection on any open error."""
    var _state: _TLS13RecordKey

    def __init__(out self, key: Span[UInt8, ...], iv: Span[UInt8, ...],
                 cipher_suite: Int = TLS13_AES128_GCM_SHA256) raises:
        self._state = _TLS13RecordKey(key, iv, cipher_suite)

    def __init__(out self, *, traffic_secret: Span[UInt8, ...], cipher_suite: Int) raises:
        self._state = _record_key(traffic_secret, cipher_suite)

    def open(mut self, record: Span[UInt8, ...]) raises -> Tuple[UInt8, List[UInt8]]:
        """Authenticate one complete record and return (inner content type, unpadded content)."""
        self._state._check()
        self._state._failed = True
        if len(record) < 5:
            raise Error("TLS 1.3 truncated record header")
        if record[0] != TLS13_APPLICATION_DATA or record[1] != 3 or record[2] != 3:
            raise Error("TLS 1.3 invalid protected record header")
        var encrypted_len = (Int(record[3]) << 8) | Int(record[4])
        if encrypted_len < _TAG_LEN + 1 or encrypted_len > _MAX_INNER + _TAG_LEN or len(record) != 5 + encrypted_len:
            raise Error("TLS 1.3 invalid protected record length")
        var inner_len = encrypted_len - _TAG_LEN
        var inner = List[UInt8](unsafe_uninit_length=inner_len)
        var nonce = self._state._nonce()
        try:
            var p = record.unsafe_ptr().unsafe_mut_cast[False]().unsafe_origin_cast[ImmutAnyOrigin]()
            if not self._state._decrypt_into(
                Span[UInt8, ...](nonce),
                Span[UInt8, ...](unsafe_ptr=p.unsafe_offset(5), length=inner_len),
                Span[UInt8, ...](unsafe_ptr=p, length=5),
                Span[UInt8, ...](unsafe_ptr=p.unsafe_offset(5 + inner_len), length=_TAG_LEN),
                Span[mut=True, UInt8, ...](inner),
            ):
                raise Error("TLS 1.3 bad record MAC")
            var end = inner_len - 1
            while end >= 0:
                if inner[end] != 0:
                    break
                end -= 1
            if end < 0:
                raise Error("TLS 1.3 missing inner content type")
            var content_type = inner[end]
            _check_content(content_type, end)
            volatile_wipe(inner.unsafe_ptr().unsafe_offset(end), inner_len - end)
            inner.resize(end, fill=0)
            self._state._sequence += 1
            self._state._failed = False
            return (content_type, inner^)
        except e:
            volatile_wipe(inner.unsafe_ptr(), inner_len)
            raise e
        finally:
            volatile_wipe(nonce.unsafe_ptr(), 12)


def _check_record_header(
    content_type: UInt8, major: UInt8, minor: UInt8, size: Int,
    initial_client_hello: Bool, allow_ciphertext: Bool,
) raises:
    if major != 3 or (minor != 3 and not (
        minor == 1 and initial_client_hello and content_type == TLS13_HANDSHAKE
    )):
        raise Error("TLS 1.3 invalid record version")
    if content_type == TLS13_HANDSHAKE and 0 < size <= TLS13_MAX_CONTENT:
        return
    if content_type == TLS13_ALERT and size == 2:
        return
    if content_type == TLS13_CHANGE_CIPHER_SPEC and size == 1:
        return
    if allow_ciphertext and content_type == TLS13_APPLICATION_DATA and 0 < size <= TLS13_MAX_CIPHERTEXT:
        return
    raise Error("TLS 1.3 invalid record content type or length")


def tls13_encode_plaintext_record(
    content_type: UInt8, content: Span[UInt8, ...],
    initial_client_hello: Bool = False,
) raises -> List[UInt8]:
    """Encode one nonempty handshake fragment, alert, or compatibility CCS."""
    if initial_client_hello and content_type != TLS13_HANDSHAKE:
        raise Error("TLS 1.3 initial ClientHello version requires handshake content")
    var minor = UInt8(1 if initial_client_hello else 3)
    _check_record_header(content_type, 3, minor, len(content), initial_client_hello, False)
    if content_type == TLS13_CHANGE_CIPHER_SPEC and content[0] != 1:
        raise Error("TLS 1.3 invalid compatibility CCS")
    var result = List[UInt8](unsafe_uninit_length=5 + len(content))
    result[0] = content_type
    result[1] = 3
    result[2] = minor
    result[3] = UInt8(len(content) >> 8)
    result[4] = UInt8(len(content) & 255)
    _put_bytes(result, 5, content)
    return result^


def tls13_decode_plaintext_record(
    record: Span[UInt8, ...], initial_client_hello: Bool = False,
) raises -> Tuple[UInt8, List[UInt8]]:
    """Decode exactly one complete plaintext record, including its header."""
    if len(record) < 5:
        raise Error("TLS 1.3 truncated record header")
    var size = (Int(record[3]) << 8) | Int(record[4])
    var content_type = record[0]
    _check_record_header(content_type, record[1], record[2], size, initial_client_hello, False)
    if len(record) != 5 + size:
        raise Error("TLS 1.3 invalid plaintext record length")
    if content_type == TLS13_CHANGE_CIPHER_SPEC and record[5] != 1:
        raise Error("TLS 1.3 invalid compatibility CCS")
    return (content_type, _copy_bytes(record[5:]))


struct _FramingBuffer:
    # Power-of-two ring. Only _used bytes starting at _head are initialized.
    var _bytes: List[UInt8]
    var _head: Int
    var _used: Int

    def __init__(out self):
        self._bytes = List[UInt8]()
        self._head = 0
        self._used = 0

    def _copy_out(self, dest: Pointer[mut=True, UInt8, _], size: Int):
        if size == 0:
            return
        var first = min(size, len(self._bytes) - self._head)
        unsafe_memcpy(dest=dest, src=self._bytes.unsafe_ptr().unsafe_offset(self._head), count=first)
        if first < size:
            unsafe_memcpy(dest=dest.unsafe_offset(first), src=self._bytes.unsafe_ptr(), count=size - first)

    def feed(mut self, data: Span[UInt8, ...]) raises:
        if len(data) > TLS13_FRAMING_BUFFER_LIMIT - self._used:
            raise Error("TLS 1.3 framing buffer limit exceeded")
        if len(data) == 0:
            return
        var required = self._used + len(data)
        var capacity = len(self._bytes)
        if required > capacity:
            capacity = max(4096, capacity)
            while capacity < required:
                capacity *= 2
            var grown = List[UInt8](unsafe_uninit_length=capacity)
            self._copy_out(grown.unsafe_ptr(), self._used)
            self._bytes = grown^
            self._head = 0
        var tail = (self._head + self._used) & (capacity - 1)
        var first = min(len(data), capacity - tail)
        var source = data.unsafe_ptr().unsafe_address_space_cast[AddressSpace.GENERIC]()
        unsafe_memcpy(dest=self._bytes.unsafe_ptr().unsafe_offset(tail), src=source, count=first)
        if first < len(data):
            unsafe_memcpy(dest=self._bytes.unsafe_ptr(), src=source.unsafe_offset(first), count=len(data) - first)
        self._used += len(data)

    def at(self, index: Int) -> UInt8:
        return self._bytes[(self._head + index) & (len(self._bytes) - 1)]

    def take(mut self, size: Int) -> List[UInt8]:
        var result = List[UInt8](unsafe_uninit_length=size)
        self._copy_out(result.unsafe_ptr(), size)
        self._head = (self._head + size) & (len(self._bytes) - 1)
        self._used -= size
        return result^


struct TLS13RecordDeframer:
    """Return complete records. Allow version 0x0301 only for the initial ClientHello.

    An oversized feed consumes nothing. Discard the deframer on malformed input.
    """
    var _buffer: _FramingBuffer

    def __init__(out self):
        self._buffer = _FramingBuffer()

    def feed(mut self, data: Span[UInt8, ...]) raises:
        self._buffer.feed(data)

    def buffered_bytes(self) -> Int:
        return self._buffer._used

    def next_record(mut self, initial_client_hello: Bool = False) raises -> List[UInt8]:
        """Return one complete raw record, or an empty list if incomplete."""
        if self.buffered_bytes() < 5:
            return List[UInt8]()
        var content_type = self._buffer.at(0)
        var size = (Int(self._buffer.at(3)) << 8) | Int(self._buffer.at(4))
        _check_record_header(
            content_type, self._buffer.at(1), self._buffer.at(2), size,
            initial_client_hello, True,
        )
        if self.buffered_bytes() < 5 + size:
            return List[UInt8]()
        if content_type == TLS13_CHANGE_CIPHER_SPEC and self._buffer.at(5) != 1:
            raise Error("TLS 1.3 invalid compatibility CCS")
        return self._buffer.take(5 + size)

    def finish(self) raises:
        if self.buffered_bytes() != 0:
            raise Error("TLS 1.3 unfinished record input")


struct TLS13HandshakeAssembler:
    """Reassemble plaintext fragments, retaining the header for the transcript.

    An oversized feed consumes nothing. Discard the assembler on invalid lengths.
    """
    var _buffer: _FramingBuffer

    def __init__(out self):
        self._buffer = _FramingBuffer()

    def feed(mut self, data: Span[UInt8, ...]) raises:
        self._buffer.feed(data)

    def buffered_bytes(self) -> Int:
        return self._buffer._used

    def next_message(mut self) raises -> List[UInt8]:
        """Return a complete handshake message, or empty if incomplete."""
        if self.buffered_bytes() < 4:
            return List[UInt8]()
        var size = (Int(self._buffer.at(1)) << 16) | (Int(self._buffer.at(2)) << 8) | Int(self._buffer.at(3))
        if size > TLS13_MAX_HANDSHAKE_BODY:
            raise Error("TLS 1.3 handshake body limit exceeded")
        if self.buffered_bytes() < 4 + size:
            return List[UInt8]()
        return self._buffer.take(4 + size)

    def finish(self) raises:
        if self.buffered_bytes() != 0:
            raise Error("TLS 1.3 unfinished handshake input")
