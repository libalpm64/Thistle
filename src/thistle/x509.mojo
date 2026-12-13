"""Read RSA, Ed25519, ML-DSA or SLH-DSA public keys from a trusted DER certificate.

The caller validates the trust chain, hostname, validity dates and revocation status.
"""

from std.collections import List
from .rsa import RsaPublicKey

comptime X509_MAX_DER_BYTES: Int = 131072
comptime _MAX_DER_DEPTH: Int = 16
comptime X509_ED25519: UInt8 = 0
comptime X509_RSA: UInt8 = 1
comptime X509_ML_DSA_44: UInt8 = 17
comptime X509_ML_DSA_65: UInt8 = 18
comptime X509_ML_DSA_87: UInt8 = 19
comptime X509_SLH_DSA_SHA2_128S: UInt8 = 20
comptime X509_SLH_DSA_SHA2_128F: UInt8 = 21
comptime X509_SLH_DSA_SHA2_192S: UInt8 = 22
comptime X509_SLH_DSA_SHA2_192F: UInt8 = 23
comptime X509_SLH_DSA_SHA2_256S: UInt8 = 24
comptime X509_SLH_DSA_SHA2_256F: UInt8 = 25
comptime X509_SLH_DSA_SHAKE_128S: UInt8 = 26
comptime X509_SLH_DSA_SHAKE_128F: UInt8 = 27
comptime X509_SLH_DSA_SHAKE_192S: UInt8 = 28
comptime X509_SLH_DSA_SHAKE_192F: UInt8 = 29
comptime X509_SLH_DSA_SHAKE_256S: UInt8 = 30
comptime X509_SLH_DSA_SHAKE_256F: UInt8 = 31


struct _DERReader:
    var pos: Int
    var end: Int

    def __init__(out self, start: Int, end: Int):
        self.pos = start
        self.end = end

    def done(self) -> Bool:
        return self.pos == self.end

    def finish(self) raises:
        if not self.done():
            raise Error("X.509 unexpected trailing DER fields")

    def peek(self, data: Span[UInt8, ...]) raises -> UInt8:
        if self.done():
            raise Error("X.509 missing DER field")
        return data[self.pos]

    def read(mut self, data: Span[UInt8, ...], expected: Int = -1) raises -> Tuple[Int, Int]:
        """Return value bounds and advance over a definite, minimal DER TLV."""
        if self.end - self.pos < 2:
            raise Error("X.509 truncated DER header")
        var tag = data[self.pos]
        if tag == 0 or (tag & 31) == 31 or (expected >= 0 and Int(tag) != expected):
            raise Error("X.509 invalid or unsupported DER tag")
        var size = Int(data[self.pos + 1])
        self.pos += 2
        if size >= 128:
            var count = size & 127
            # At most three length octets are possible under the input cap.
            if count == 0 or count > 3 or count > self.end - self.pos:
                raise Error("X.509 invalid DER length")
            if data[self.pos] == 0:
                raise Error("X.509 nonminimal DER length")
            size = 0
            for _ in range(count):
                size = (size << 8) | Int(data[self.pos])
                self.pos += 1
            if size < 128:
                raise Error("X.509 nonminimal DER length")
        if size > self.end - self.pos:
            raise Error("X.509 truncated DER value")
        var start = self.pos
        self.pos += size
        return (start, self.pos)


def _oid(data: Span[UInt8, ...], start: Int, end: Int) raises:
    if start == end:
        raise Error("X.509 empty OID")
    var at_start = True
    for i in range(start, end):
        if at_start and data[i] == 0x80:
            raise Error("X.509 nonminimal OID arc")
        at_start = (data[i] & 0x80) == 0
    if not at_start:
        raise Error("X.509 unterminated OID arc")


def _integer(data: Span[UInt8, ...], start: Int, end: Int) raises:
    if start == end:
        raise Error("X.509 empty INTEGER")
    if end - start > 1:
        if (data[start] == 0 and (data[start + 1] & 128) == 0) or (
            data[start] == 255 and (data[start + 1] & 128) != 0
        ):
            raise Error("X.509 nonminimal INTEGER")


def _bits(data: Span[UInt8, ...], start: Int, end: Int) raises:
    if start == end:
        raise Error("X.509 empty BIT STRING encoding")
    var unused = Int(data[start])
    if unused > 7 or (end - start == 1 and unused != 0):
        raise Error("X.509 invalid BIT STRING unused bits")
    if unused != 0 and (Int(data[end - 1]) & ((1 << unused) - 1)) != 0:
        raise Error("X.509 nonzero BIT STRING padding")


def _ordered(data: Span[UInt8, ...], a: Int, b: Int, c: Int, d: Int) -> Bool:
    """DER SET OF ordering compares complete element encodings."""
    for i in range(min(b - a, d - c)):
        if data[a + i] != data[c + i]:
            return data[a + i] < data[c + i]
    return b - a <= d - c


def _any(mut reader: _DERReader, data: Span[UInt8, ...], depth: Int) raises:
    """Check nested DER lengths without interpreting the value."""
    if depth > _MAX_DER_DEPTH:
        raise Error("X.509 DER nesting limit exceeded")
    var tag = reader.peek(data)
    var bounds = reader.read(data)
    var start = bounds[0]
    var end = bounds[1]
    if (tag & 0xc0) == 0:
        var number = tag & 31
        if number == 0 or number == 15:
            raise Error("X.509 invalid universal DER tag")
        if number == 16 or number == 17:
            if (tag & 32) == 0:
                raise Error("X.509 primitive SEQUENCE or SET")
        elif (tag & 32) != 0 and number != 8 and number != 11 and number != 29:
            raise Error("X.509 constructed primitive DER value")
        if tag == 1 and (end - start != 1 or (data[start] != 0 and data[start] != 255)):
            raise Error("X.509 noncanonical BOOLEAN")
        if tag == 2 or tag == 10:
            _integer(data, start, end)
        if tag == 3:
            _bits(data, start, end)
        if tag == 5 and start != end:
            raise Error("X.509 invalid NULL")
        if tag == 6 or tag == 13:
            _oid(data, start, end)
    if (tag & 32) != 0:
        var inner = _DERReader(start, end)
        while not inner.done():
            _any(inner, data, depth + 1)


def _algorithm_id(data: Span[UInt8, ...], start: Int, end: Int) -> Int:
    if end - start == 3 and data[start] == 0x2b and data[start + 1] == 0x65 and data[start + 2] == 0x70:
        return Int(X509_ED25519)
    # rsaEncryption (1.2.840.113549.1.1.1)
    if end - start == 9 and data[start] == 0x2a:
        var rsa_oid: List[UInt8] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1]
        for i in range(9):
            if data[start + i] != rsa_oid[i]:
                return -1
        return Int(X509_RSA)
    # 2.16.840.1.101.3.4.3 (NIST sigAlgs) plus the parameter-set arc.
    if end - start == 9:
        var prefix: List[UInt8] = [0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3]
        for i in range(8):
            if data[start + i] != prefix[i]:
                return -1
        var id = Int(data[start + 8])
        if 17 <= id <= 31:
            return id
    return -1


def _algorithm(mut reader: _DERReader, data: Span[UInt8, ...], spki: Bool) raises -> Int:
    var seq = reader.read(data, 0x30)
    var inner = _DERReader(seq[0], seq[1])
    var oid = inner.read(data, 6)
    _oid(data, oid[0], oid[1])
    var id = _algorithm_id(data, oid[0], oid[1])
    if id == Int(X509_RSA):
        var params = inner.read(data, 5)
        if not spki or params[0] != params[1]:
            raise Error("X.509 invalid rsaEncryption identifier")
        inner.finish()
    elif id >= 0:
        inner.finish()  # parameters MUST be absent, including NULL
    elif spki:
        raise Error("X.509 unsupported subject public key algorithm")
    elif not inner.done():
        _any(inner, data, 0)
        inner.finish()
    return id


def _key_size(id: Int) raises -> Int:
    if id == Int(X509_ED25519):
        return 32
    if id == Int(X509_ML_DSA_44):
        return 1312
    if id == Int(X509_ML_DSA_65):
        return 1952
    if id == Int(X509_ML_DSA_87):
        return 2592
    if 20 <= id <= 31:
        return 32 + 16 * (((id - 20) % 6) // 2)
    raise Error("X.509 unsupported public key algorithm")


def _rsa_public_key(data: Span[mut=False, UInt8, ...]) raises -> RsaPublicKey:
    var reader = _DERReader(0, len(data))
    var seq = reader.read(data, 0x30)
    reader.finish()
    var fields = _DERReader(seq[0], seq[1])
    var n = fields.read(data, 2)
    var e = fields.read(data, 2)
    fields.finish()
    _integer(data, n[0], n[1])
    _integer(data, e[0], e[1])
    if data[n[0]] >= 128 or data[e[0]] >= 128:
        raise Error("X.509 negative RSA key component")
    var key = RsaPublicKey(data[n[0]:n[1]], data[e[0]:e[1]])
    if key.mod_bits < 2048 or key.mod_bits > 4096:
        raise Error("X.509 expected a 2048 to 4096 bit RSA key")
    return key^


def _spki(mut reader: _DERReader, data: Span[UInt8, ...]) raises -> Tuple[UInt8, List[UInt8]]:
    var seq = reader.read(data, 0x30)
    var inner = _DERReader(seq[0], seq[1])
    var id = _algorithm(inner, data, True)
    var key = inner.read(data, 3)
    inner.finish()
    var size = key[1] - key[0] - 1
    if size <= 0 or data[key[0]] != 0:
        raise Error("X.509 invalid public key BIT STRING")
    if id == Int(X509_RSA):
        _ = _rsa_public_key(data[key[0] + 1:key[1]])
    elif size != _key_size(id):
        raise Error("X.509 invalid public key size or BIT STRING padding")
    var result = List[UInt8](length=size, fill=0)
    for i in range(size):
        result[i] = data[key[0] + 1 + i]
    return (UInt8(id), result^)


def _name(mut reader: _DERReader, data: Span[UInt8, ...]) raises:
    var seq = reader.read(data, 0x30)
    var name = _DERReader(seq[0], seq[1])
    while not name.done():
        var set_bounds = name.read(data, 0x31)
        var rdn = _DERReader(set_bounds[0], set_bounds[1])
        if rdn.done():
            raise Error("X.509 empty relative distinguished name")
        var prev = -1
        var prev_end = -1
        while not rdn.done():
            var start = rdn.pos
            var atv = rdn.read(data, 0x30)
            if prev >= 0 and not _ordered(data, prev, prev_end, start, rdn.pos):
                raise Error("X.509 noncanonical RDN SET OF order")
            prev = start
            prev_end = rdn.pos
            var attr = _DERReader(atv[0], atv[1])
            var oid = attr.read(data, 6)
            _oid(data, oid[0], oid[1])
            _any(attr, data, 0)
            attr.finish()


def _time(mut reader: _DERReader, data: Span[UInt8, ...]) raises:
    var tag = reader.peek(data)
    if tag != 0x17 and tag != 0x18:
        raise Error("X.509 invalid validity time type")
    var value = reader.read(data, Int(tag))
    # RFC 5280 uses seconds and UTC ('Z') in both Time alternatives.
    if value[1] - value[0] != (13 if tag == 0x17 else 15) or data[value[1] - 1] != 0x5a:
        raise Error("X.509 invalid validity time encoding")
    for i in range(value[0], value[1] - 1):
        if data[i] < 0x30 or data[i] > 0x39:
            raise Error("X.509 invalid validity time digit")


def _extensions(mut reader: _DERReader, data: Span[UInt8, ...], require_signing: Bool) raises:
    var wrapper = reader.read(data, 0xa3)
    var explicit = _DERReader(wrapper[0], wrapper[1])
    var seq = explicit.read(data, 0x30)
    explicit.finish()
    var extensions = _DERReader(seq[0], seq[1])
    if extensions.done():
        raise Error("X.509 empty extensions list")
    var saw_usage = False
    while not extensions.done():
        var ext = extensions.read(data, 0x30)
        var fields = _DERReader(ext[0], ext[1])
        var oid = fields.read(data, 6)
        _oid(data, oid[0], oid[1])
        if fields.peek(data) == 1:
            var critical = fields.read(data, 1)
            # DEFAULT FALSE must be omitted in DER.
            if critical[1] - critical[0] != 1 or data[critical[0]] != 255:
                raise Error("X.509 noncanonical extension critical flag")
        var value = fields.read(data, 4)
        fields.finish()
        # Each extension must wrap exactly one DER value.
        var contents = _DERReader(value[0], value[1])
        # KeyUsage (2.5.29.15) must allow digital signatures for CertificateVerify.
        var start = oid[0]
        if (require_signing and oid[1] - start == 3 and data[start] == 0x55
                and data[start + 1] == 0x1d and data[start + 2] == 0x0f):
            var usage = contents.read(data, 3)
            _bits(data, usage[0], usage[1])
            if saw_usage or usage[1] - usage[0] < 2 or (data[usage[0] + 1] & 0x80) == 0:
                raise Error("X.509 invalid KeyUsage for signing")
            saw_usage = True
        else:
            _any(contents, data, 0)
        contents.finish()


def _check_input(data: Span[UInt8, ...]) raises:
    if len(data) == 0 or len(data) > X509_MAX_DER_BYTES:
        raise Error("X.509 DER input size outside limit")


def x509_extract_spki(spki: Span[UInt8, ...]) raises -> Tuple[UInt8, List[UInt8]]:
    """Extract (algorithm ID, raw public key) from exactly one DER SPKI."""
    _check_input(spki)
    var reader = _DERReader(0, len(spki))
    var key = _spki(reader, spki)
    reader.finish()
    return key^


def x509_extract_leaf_spki(cert: Span[UInt8, ...], require_signing: Bool = False) raises -> Tuple[UInt8, List[UInt8]]:
    """Return the algorithm ID and raw public key from a trusted DER certificate."""
    _check_input(cert)
    var root = _DERReader(0, len(cert))
    var outer = root.read(cert, 0x30)
    root.finish()
    var certificate = _DERReader(outer[0], outer[1])
    var tbs_bounds = certificate.read(cert, 0x30)
    var tbs = _DERReader(tbs_bounds[0], tbs_bounds[1])
    var version = 0
    if tbs.peek(cert) == 0xa0:
        var wrapper = tbs.read(cert, 0xa0)
        var explicit = _DERReader(wrapper[0], wrapper[1])
        var value = explicit.read(cert, 2)
        explicit.finish()
        # Version v1 is the ASN.1 DEFAULT and must not be encoded in DER.
        if value[1] - value[0] != 1 or cert[value[0]] < 1 or cert[value[0]] > 2:
            raise Error("X.509 invalid explicit version")
        version = Int(cert[value[0]])
    var serial = tbs.read(cert, 2)
    _integer(cert, serial[0], serial[1])
    if (cert[serial[0]] & 128) != 0 or (serial[1] - serial[0] == 1 and cert[serial[0]] == 0):
        raise Error("X.509 nonpositive certificate serial")
    var sig_start = tbs.pos
    _ = _algorithm(tbs, cert, False)
    var sig_end = tbs.pos
    _name(tbs, cert)
    var validity = tbs.read(cert, 0x30)
    var times = _DERReader(validity[0], validity[1])
    _time(times, cert)
    _time(times, cert)
    times.finish()
    _name(tbs, cert)
    var key = _spki(tbs, cert)
    # Optional unique IDs (implicit BIT STRING) must be ordered, and
    # extensions (explicit SEQUENCE) are allowed only for v3.
    if version >= 1 and not tbs.done() and tbs.peek(cert) == 0x81:
        var issuer_uid = tbs.read(cert, 0x81)
        _bits(cert, issuer_uid[0], issuer_uid[1])
    if version >= 1 and not tbs.done() and tbs.peek(cert) == 0x82:
        var subject_uid = tbs.read(cert, 0x82)
        _bits(cert, subject_uid[0], subject_uid[1])
    if version == 2 and not tbs.done() and tbs.peek(cert) == 0xa3:
        _extensions(tbs, cert, require_signing)
    tbs.finish()
    var outer_sig_start = certificate.pos
    _ = _algorithm(certificate, cert, False)
    if certificate.pos - outer_sig_start != sig_end - sig_start:
        raise Error("X.509 signature algorithm mismatch")
    for i in range(sig_end - sig_start):
        if cert[sig_start + i] != cert[outer_sig_start + i]:
            raise Error("X.509 signature algorithm mismatch")
    var signature = certificate.read(cert, 3)
    certificate.finish()
    if signature[1] - signature[0] < 2 or cert[signature[0]] != 0:
        raise Error("X.509 invalid certificate signature BIT STRING")
    return key^
