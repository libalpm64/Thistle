"""TLS 1.3 Hello messages. The handshake validates the contents of key shares."""

from std.collections import List
from .ml_kem import MLKEM768_PUBLICKEYBYTES, MLKEM768_CIPHERTEXTBYTES
from .tls13_record import (
    TLS13_AES128_GCM_SHA256, TLS13_CHACHA20_POLY1305_SHA256, _suite_key_size, _copy_bytes,
)
from .tls13_auth import (
    TLS13_SIG_ED25519, TLS13_SIG_MLDSA44, TLS13_SIG_MLDSA65, TLS13_SIG_MLDSA87,
    TLS13_SIG_RSA_PSS_RSAE_SHA256, TLS13_DEFAULT_SIGNATURE_SCHEME, tls13_signature_supported,
)

comptime TLS13_HELLO_AES128_GCM_SHA256 = TLS13_AES128_GCM_SHA256
comptime TLS13_HELLO_CHACHA20_POLY1305_SHA256 = TLS13_CHACHA20_POLY1305_SHA256
comptime TLS13_HELLO_X25519: Int = 0x001d
comptime TLS13_HELLO_X25519MLKEM768: Int = 0x11ec
comptime TLS13_DEFAULT_GROUP = TLS13_HELLO_X25519MLKEM768
comptime TLS13_HELLO_ED25519 = TLS13_SIG_ED25519
comptime TLS13_HELLO_MLDSA44 = TLS13_SIG_MLDSA44
comptime TLS13_HELLO_MLDSA65 = TLS13_SIG_MLDSA65
comptime TLS13_HELLO_MLDSA87 = TLS13_SIG_MLDSA87
comptime _EXT_SNI: Int = 0
comptime _EXT_GROUPS: Int = 10
comptime _EXT_SIG_ALGS: Int = 13
comptime _EXT_VERSIONS: Int = 43
comptime _EXT_SIG_ALGS_CERT: Int = 50
comptime _EXT_KEY_SHARE: Int = 51


struct TLS13ClientHello:
    var random: List[UInt8]
    var session_id: List[UInt8]
    var public_key: List[UInt8]
    var server_name: String
    var group: Int
    var signature_scheme: Int
    var cipher_suite: Int

    def __init__(out self, var random: List[UInt8], var session_id: List[UInt8],
                 var public_key: List[UInt8], var server_name: String,
                 group: Int = TLS13_DEFAULT_GROUP,
                 signature_scheme: Int = TLS13_DEFAULT_SIGNATURE_SCHEME,
                 cipher_suite: Int = TLS13_HELLO_AES128_GCM_SHA256):
        self.random = random^
        self.session_id = session_id^
        self.public_key = public_key^
        self.server_name = server_name^
        self.group = group
        self.signature_scheme = signature_scheme
        self.cipher_suite = cipher_suite


struct TLS13ServerHello:
    var random: List[UInt8]
    var session_id: List[UInt8]
    var public_key: List[UInt8]
    var group: Int
    var cipher_suite: Int

    def __init__(out self, var random: List[UInt8], var session_id: List[UInt8],
                 var public_key: List[UInt8], group: Int = TLS13_DEFAULT_GROUP,
                 cipher_suite: Int = TLS13_HELLO_AES128_GCM_SHA256):
        self.random = random^
        self.session_id = session_id^
        self.public_key = public_key^
        self.group = group
        self.cipher_suite = cipher_suite


def _u8(data: Span[UInt8, ...], mut pos: Int) raises -> Int:
    if pos >= len(data):
        raise Error("TLS 1.3 truncated hello field")
    var value = Int(data[pos])
    pos += 1
    return value


def _u16(data: Span[UInt8, ...], mut pos: Int) raises -> Int:
    var hi = _u8(data, pos)
    return (hi << 8) | _u8(data, pos)


def _skip(data: Span[UInt8, ...], mut pos: Int, n: Int) raises -> Int:
    if n < 0 or n > len(data) - pos:
        raise Error("TLS 1.3 truncated hello vector")
    var start = pos
    pos += n
    return start


def _take(data: Span[UInt8, ...], mut pos: Int, n: Int) raises -> List[UInt8]:
    var start = _skip(data, pos, n)
    return _copy_bytes(data[start:pos])


def _skip8(data: Span[UInt8, ...], mut pos: Int) raises -> Int:
    var n = _u8(data, pos)
    return _skip(data, pos, n)


def _skip16(data: Span[UInt8, ...], mut pos: Int) raises -> Int:
    var n = _u16(data, pos)
    return _skip(data, pos, n)


def _end(data: Span[UInt8, ...], pos: Int) raises:
    if pos != len(data):
        raise Error("TLS 1.3 trailing hello data")


def _hello_header(data: Span[UInt8, ...], kind: Int) raises -> Int:
    var pos = 0
    if _u8(data, pos) != kind:
        raise Error("TLS 1.3 wrong hello handshake type")
    var hi = _u8(data, pos)
    var lo = _u16(data, pos)
    if (hi << 16 | lo) != len(data) - pos:
        raise Error("TLS 1.3 invalid handshake length")
    if _u16(data, pos) != 0x0303:
        raise Error("TLS 1.3 invalid legacy_version")
    return pos


def _contains_u16(data: Span[UInt8, ...], value: Int) raises -> Bool:
    if len(data) < 2 or len(data) % 2 != 0:
        raise Error("TLS 1.3 invalid two-byte value list")
    var pos = 0
    while pos < len(data):
        if _u16(data, pos) == value:
            return True
    return False


def _append(mut out: List[UInt8], data: Span[UInt8, ...]):
    for i in range(len(data)):
        out.append(data[i])


def _put16(mut out: List[UInt8], value: Int):
    out.append(UInt8(value >> 8))
    out.append(UInt8(value & 255))


def _ext(mut out: List[UInt8], kind: Int, data: Span[UInt8, ...]):
    _put16(out, kind)
    _put16(out, len(data))
    _append(out, data)


def _finish(kind: UInt8, body: Span[UInt8, ...]) -> List[UInt8]:
    var out = List[UInt8](capacity=4 + len(body))
    out.append(kind)
    out.append(UInt8(len(body) >> 16))
    _put16(out, len(body) & 65535)
    _append(out, body)
    return out^


def _check_name(name: Span[UInt8, ...]) raises:
    # SNI accepts ASCII DNS labels, including IDNA A-labels.
    if len(name) == 0 or len(name) > 253:
        raise Error("TLS 1.3 invalid SNI hostname length")
    var label_len = 0
    var numeric = True
    var dots = 0
    for i in range(len(name)):
        var c = name[i]
        if c == 46:
            if label_len == 0 or name[i - 1] == 45:
                raise Error("TLS 1.3 invalid SNI label")
            dots += 1
            label_len = 0
            continue
        var digit = c >= 48 and c <= 57
        var alpha = (c >= 65 and c <= 90) or (c >= 97 and c <= 122)
        if not digit:
            numeric = False
        if not digit and not alpha and c != 45:
            raise Error("TLS 1.3 invalid SNI hostname character")
        if label_len == 0 and c == 45:
            raise Error("TLS 1.3 invalid SNI label")
        label_len += 1
        if label_len > 63:
            raise Error("TLS 1.3 SNI label too long")
    if label_len == 0 or name[len(name) - 1] == 45:
        raise Error("TLS 1.3 invalid final SNI label")
    if numeric and dots == 3:
        raise Error("TLS 1.3 SNI must not be an IP literal")


def _parse_name(data: Span[UInt8, ...]) raises -> String:
    var pos = 0
    var start = _skip16(data, pos)
    var names = data[start:pos]
    _end(data, pos)
    pos = 0
    if _u8(names, pos) != 0:
        raise Error("TLS 1.3 unsupported SNI name type")
    start = _skip16(names, pos)
    var host = names[start:pos]
    _end(names, pos)
    _check_name(host)
    var result = String(capacity_bytes=len(host))
    for i in range(len(host)):
        result += chr(Int(host[i]))
    return result^


def _share_length(group: Int, client: Bool) raises -> Int:
    if group == TLS13_HELLO_X25519:
        return 32
    if group == TLS13_HELLO_X25519MLKEM768:
        return 32 + (MLKEM768_PUBLICKEYBYTES if client else MLKEM768_CIPHERTEXTBYTES)
    raise Error("TLS 1.3 unsupported configured group")


def _check_signature_scheme(scheme: Int) raises:
    if not tls13_signature_supported(scheme):
        raise Error("TLS 1.3 unsupported configured signature scheme")


def _check_common(random: Span[UInt8, ...], session_id: Span[UInt8, ...],
                  public_key: Span[UInt8, ...], group: Int, client: Bool) raises:
    if len(random) != 32 or len(session_id) > 32 or len(public_key) != _share_length(group, client):
        raise Error("TLS 1.3 invalid random, session ID or key share length")


def _is_hrr(random: Span[UInt8, ...]) -> Bool:
    var hrr: List[UInt8] = [
        0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11,
        0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
        0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e,
        0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
    ]
    if len(random) != 32:
        return False
    for i in range(32):
        if random[i] != hrr[i]:
            return False
    return True


def _body_prefix(random: Span[UInt8, ...], session_id: Span[UInt8, ...]) -> List[UInt8]:
    var body: List[UInt8] = [3, 3]
    _append(body, random)
    body.append(UInt8(len(session_id)))
    _append(body, session_id)
    return body^


def tls13_encode_client_hello(random: Span[UInt8, ...], session_id: Span[UInt8, ...],
                             public_key: Span[UInt8, ...], server_name: String = "",
                             group: Int = TLS13_DEFAULT_GROUP,
                             signature_scheme: Int = TLS13_DEFAULT_SIGNATURE_SCHEME,
                             cipher_suite: Int = TLS13_HELLO_AES128_GCM_SHA256) raises -> List[UInt8]:
    _check_common(random, session_id, public_key, group, True)
    _check_signature_scheme(signature_scheme)
    _ = _suite_key_size(cipher_suite)
    var body = _body_prefix(random, session_id)
    _put16(body, 2)
    _put16(body, cipher_suite)
    body.append(1)
    body.append(0)
    var extensions = List[UInt8]()
    var versions: List[UInt8] = [2, 3, 4]
    var groups: List[UInt8] = [0, 2]
    _put16(groups, group)
    var sig_algs: List[UInt8] = [0, 2]
    _put16(sig_algs, signature_scheme)
    if signature_scheme == TLS13_SIG_RSA_PSS_RSAE_SHA256:
        # PKCS#1 v1.5 is only for signatures on certificates.
        sig_algs[1] = 8
        _put16(sig_algs, 0x0401)
        _put16(sig_algs, 0x0501)
        _put16(sig_algs, 0x0601)
    var shares = List[UInt8]()
    _put16(shares, len(public_key) + 4)
    _put16(shares, group)
    _put16(shares, len(public_key))
    _append(shares, public_key)
    if server_name.byte_length() > 0:
        var host = server_name.as_bytes()
        _check_name(host)
        var names = List[UInt8]()
        _put16(names, len(host) + 3)
        names.append(0)
        _put16(names, len(host))
        _append(names, host)
        _ext(extensions, _EXT_SNI, Span[UInt8, ...](names))
    _ext(extensions, _EXT_VERSIONS, Span[UInt8, ...](versions))
    _ext(extensions, _EXT_GROUPS, Span[UInt8, ...](groups))
    _ext(extensions, _EXT_SIG_ALGS, Span[UInt8, ...](sig_algs))
    _ext(extensions, _EXT_KEY_SHARE, Span[UInt8, ...](shares))
    _put16(body, len(extensions))
    _append(body, Span[UInt8, ...](extensions))
    return _finish(1, Span[UInt8, ...](body))


def tls13_encode_server_hello(random: Span[UInt8, ...], session_id: Span[UInt8, ...],
                             public_key: Span[UInt8, ...],
                             group: Int = TLS13_DEFAULT_GROUP,
                             cipher_suite: Int = TLS13_HELLO_AES128_GCM_SHA256) raises -> List[UInt8]:
    """Serialize ServerHello with the client's legacy session ID echoed."""
    _check_common(random, session_id, public_key, group, False)
    _ = _suite_key_size(cipher_suite)
    if _is_hrr(random):
        raise Error("TLS 1.3 HelloRetryRequest unsupported")
    var body = _body_prefix(random, session_id)
    _put16(body, cipher_suite)
    body.append(0)
    var extensions = List[UInt8]()
    var share = List[UInt8]()
    _put16(share, group)
    _put16(share, len(public_key))
    var version: List[UInt8] = [3, 4]
    _append(share, public_key)
    _ext(extensions, _EXT_KEY_SHARE, Span[UInt8, ...](share))
    _ext(extensions, _EXT_VERSIONS, Span[UInt8, ...](version))
    _put16(body, len(extensions))
    _append(body, Span[UInt8, ...](extensions))
    return _finish(2, Span[UInt8, ...](body))


def _mark_seen(mut seen: Array[UInt64, 1024], value: Int) -> Bool:
    var word = value >> 6
    var mask = UInt64(1) << UInt64(value & 63)
    var duplicate = seen[word] & mask != 0
    seen[word] |= mask
    return duplicate


def _client_groups(groups: Span[UInt8, ...], selected_group: Int) raises:
    if len(groups) < 2 or len(groups) % 2 != 0:
        raise Error("TLS 1.3 invalid supported_groups vector")
    var seen = Array[UInt64, 1024](fill=0)
    var found = False
    var pos = 0
    while pos < len(groups):
        var group = _u16(groups, pos)
        if _mark_seen(seen, group):
            raise Error("TLS 1.3 duplicate supported group")
        if group == selected_group:
            found = True
    if not found:
        raise Error("TLS 1.3 client did not offer configured group")


def _client_share(data: Span[mut=False, UInt8, ...], groups: Span[mut=False, UInt8, ...],
                  selected_group: Int) raises -> List[UInt8]:
    var pos = 0
    var start = _skip16(data, pos)
    var shares = data[start:pos]
    _end(data, pos)
    pos = 0
    var group_pos = 0
    var key = List[UInt8]()
    while pos < len(shares):
        var group = _u16(shares, pos)
        start = _skip16(shares, pos)
        var share = shares[start:pos]
        # Shares must be an ordered subsequence of the unique supported groups.
        var found = False
        while group_pos < len(groups):
            if _u16(groups, group_pos) == group:
                found = True
                break
        if not found or len(share) == 0:
            raise Error("TLS 1.3 invalid client key_share list")
        if group == selected_group:
            if len(share) != _share_length(selected_group, True):
                raise Error("TLS 1.3 invalid selected client share length")
            key = _copy_bytes(share)
    if len(key) != _share_length(selected_group, True):
        raise Error("TLS 1.3 configured key share required; HelloRetryRequest unsupported")
    return key^


def tls13_parse_client_hello(message: Span[UInt8, ...],
                            group: Int = TLS13_DEFAULT_GROUP,
                            signature_scheme: Int = TLS13_DEFAULT_SIGNATURE_SCHEME,
                            cipher_suite: Int = TLS13_HELLO_AES128_GCM_SHA256) raises -> TLS13ClientHello:
    """Require the configured offer and reject duplicate extensions."""
    _ = _share_length(group, True)
    _check_signature_scheme(signature_scheme)
    _ = _suite_key_size(cipher_suite)
    var pos = _hello_header(message, 1)
    var random = _take(message, pos, 32)
    var start = _skip8(message, pos)
    if pos - start > 32:
        raise Error("TLS 1.3 legacy session ID too long")
    var session = _copy_bytes(message[start:pos])
    start = _skip16(message, pos)
    if not _contains_u16(message[start:pos], cipher_suite):
        raise Error("TLS 1.3 client did not offer configured cipher suite")
    start = _skip8(message, pos)
    if pos - start != 1 or message[start] != 0:
        raise Error("TLS 1.3 invalid legacy compression")
    start = _skip16(message, pos)
    var extensions = message[start:pos]
    _end(message, pos)
    var seen = Array[UInt64, 1024](fill=0)
    var have_versions = False
    var have_groups = False
    var have_sigs = False
    var have_share = False
    var share_start = 0
    var share_end = 0
    var groups_start = 0
    var groups_end = 0
    var name = String()
    pos = 0
    while pos < len(extensions):
        var kind = _u16(Span[UInt8, ...](extensions), pos)
        start = _skip16(extensions, pos)
        var data = extensions[start:pos]
        if _mark_seen(seen, kind):
            raise Error("TLS 1.3 duplicate ClientHello extension")
        var p = 0
        if kind == _EXT_VERSIONS:
            var vstart = _skip8(data, p)
            _end(data, p)
            if not _contains_u16(data[vstart:p], 0x0304):
                raise Error("TLS 1.3 supported_versions must offer TLS 1.3")
            have_versions = True
        elif kind == _EXT_GROUPS:
            groups_start = start + _skip16(data, p)
            _end(data, p)
            groups_end = pos
            _client_groups(extensions[groups_start:groups_end], group)
            have_groups = True
        elif kind == _EXT_SIG_ALGS or kind == _EXT_SIG_ALGS_CERT:
            var sstart = _skip16(data, p)
            _end(data, p)
            var has_scheme = _contains_u16(data[sstart:p], signature_scheme)
            if kind == _EXT_SIG_ALGS:
                if not has_scheme:
                    raise Error("TLS 1.3 client did not offer configured signature scheme")
                have_sigs = True
        elif kind == _EXT_KEY_SHARE:
            # supported_groups may appear after key_share.
            share_start = start
            share_end = pos
            have_share = True
        elif kind == _EXT_SNI:
            name = _parse_name(data)
        elif kind == 41 or kind == 42 or kind == 44:
            raise Error("TLS 1.3 PSK, early data and retry cookies unsupported")
        elif kind == 48:
            raise Error("TLS 1.3 oid_filters forbidden in ClientHello")
    if not have_versions or not have_groups or not have_sigs or not have_share:
        raise Error("TLS 1.3 missing required ClientHello extension")
    var key = _client_share(extensions[share_start:share_end], extensions[groups_start:groups_end], group)
    return TLS13ClientHello(random^, session^, key^, name^, group, signature_scheme, cipher_suite)


def tls13_parse_server_hello(message: Span[UInt8, ...], expected_session_id: Span[UInt8, ...],
                            group: Int = TLS13_DEFAULT_GROUP,
                            cipher_suite: Int = TLS13_HELLO_AES128_GCM_SHA256) raises -> TLS13ServerHello:
    """Parse a complete ServerHello, requiring the expected session ID echo."""
    var share_length = _share_length(group, False)
    _ = _suite_key_size(cipher_suite)
    var pos = _hello_header(message, 2)
    var random = _take(message, pos, 32)
    if _is_hrr(Span[UInt8, ...](random)):
        raise Error("TLS 1.3 HelloRetryRequest unsupported")
    var start = _skip8(message, pos)
    var session = _copy_bytes(message[start:pos])
    if len(session) > 32 or len(session) != len(expected_session_id):
        raise Error("TLS 1.3 invalid legacy session ID echo")
    for i in range(len(session)):
        if session[i] != expected_session_id[i]:
            raise Error("TLS 1.3 invalid legacy session ID echo")
    if _u16(message, pos) != cipher_suite or _u8(message, pos) != 0:
        raise Error("TLS 1.3 invalid server cipher suite or compression")
    start = _skip16(message, pos)
    var extensions = message[start:pos]
    _end(message, pos)
    var have_version = False
    var have_share = False
    var key = List[UInt8]()
    pos = 0
    while pos < len(extensions):
        var kind = _u16(Span[UInt8, ...](extensions), pos)
        start = _skip16(extensions, pos)
        var data = extensions[start:pos]
        var p = 0
        if kind == _EXT_VERSIONS:
            if have_version or _u16(Span[UInt8, ...](data), p) != 0x0304:
                raise Error("TLS 1.3 invalid server supported_versions")
            _end(Span[UInt8, ...](data), p)
            have_version = True
        elif kind == _EXT_KEY_SHARE:
            if have_share or _u16(Span[UInt8, ...](data), p) != group:
                raise Error("TLS 1.3 invalid server key_share group")
            var kstart = _skip16(data, p)
            _end(data, p)
            if p - kstart != share_length:
                raise Error("TLS 1.3 invalid server key share length")
            key = _copy_bytes(data[kstart:p])
            have_share = True
        else:
            raise Error("TLS 1.3 forbidden ServerHello extension")
    if not have_version or not have_share:
        raise Error("TLS 1.3 missing required ServerHello extension")
    return TLS13ServerHello(random^, session^, key^, group, cipher_suite)
