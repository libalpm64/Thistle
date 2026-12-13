"""Single-use TLS 1.3 handshakes with caller-managed I/O."""

from std.collections import List
from .ml_kem import (
    mlkem_keygen_seed_into_k, mlkem_encaps_seed_into_k, mlkem_decaps_into_k, K_768,
    INDCPA_PUBLICKEYBYTES_MAX, DECAPSKEYBYTES_MAX, CIPHERTEXTBYTES_MAX,
    MLKEM768_PUBLICKEYBYTES, MLKEM768_CIPHERTEXTBYTES,
)
from .random import random_bytes
from .sha2 import SHA256Context, sha256_update, sha256_final
from .tls_kdf import (
    tls13_handshake_secret_sha256, tls13_handshake_traffic_secret_sha256,
    tls13_master_secret_sha256, tls13_application_traffic_secret_sha256,
    tls13_traffic_key_sha256, tls13_traffic_iv_sha256, tls13_next_traffic_secret_sha256,
    tls13_finished_sha256, tls13_verify_finished_sha256,
)
from .tls13_auth import (
    TLS13_DEFAULT_SIGNATURE_SCHEME, TLS13_SIG_RSA_PSS_RSAE_SHA256, _certificate_chain,
    TLS13_MAX_CERTIFICATE_BYTES, TLS13_SIG_ED25519, TLS13_SIG_MLDSA44, TLS13_SIG_SLHDSA_SHA2_128S,
    tls13_encode_encrypted_extensions, tls13_check_encrypted_extensions,
    tls13_encode_certificate, tls13_check_certificate,
    tls13_encode_certificate_verify, tls13_parse_certificate_verify,
    tls13_encode_finished, tls13_parse_finished, tls13_certificate_verify_input_sha256,
    tls13_signature_public_key_size, tls13_signature_check_private_key,
    tls13_signature_sign, tls13_signature_verify,
)
from .tls13_hello import (
    TLS13_DEFAULT_GROUP, TLS13_HELLO_X25519, _share_length,
    tls13_encode_client_hello, tls13_parse_client_hello,
    tls13_encode_server_hello, tls13_parse_server_hello,
)
from .tls13_record import (
    TLS13RecordSealer, TLS13RecordOpener, TLS13HandshakeAssembler,
    TLS13_HANDSHAKE, TLS13_ALERT, TLS13_APPLICATION_DATA, TLS13_CHANGE_CIPHER_SPEC,
    TLS13_MAX_CONTENT, TLS13_RECORD_LIMIT, TLS13_AES128_GCM_SHA256,
    tls13_encode_plaintext_record, tls13_decode_plaintext_record, _copy_bytes, _suite_key_size,
)
from .utils import zero_list_u8, StackBuffer, zero_stack_u8
from .x25519 import x25519_public_key, x25519_checked
from .x509 import (
    x509_extract_leaf_spki, _rsa_public_key, X509_RSA, X509_ED25519, X509_ML_DSA_44, X509_ML_DSA_87,
    X509_SLH_DSA_SHA2_128S, X509_SLH_DSA_SHAKE_256F,
)


def _certificate_scheme(algorithm: UInt8, requested: Optional[Int]) raises -> Int:
    var scheme: Int
    if algorithm == X509_RSA:
        scheme = TLS13_SIG_RSA_PSS_RSAE_SHA256
    elif algorithm == X509_ED25519:
        scheme = TLS13_SIG_ED25519
    elif X509_ML_DSA_44 <= algorithm and algorithm <= X509_ML_DSA_87:
        scheme = TLS13_SIG_MLDSA44 + Int(algorithm - X509_ML_DSA_44)
    elif X509_SLH_DSA_SHA2_128S <= algorithm and algorithm <= X509_SLH_DSA_SHAKE_256F:
        scheme = TLS13_SIG_SLHDSA_SHA2_128S + Int(algorithm - X509_SLH_DSA_SHA2_128S)
    else:
        raise Error("TLS 1.3 unsupported certificate public key algorithm")
    if requested:
        if requested.value() != scheme:
            raise Error("TLS 1.3 certificate does not match the requested signature scheme")
    elif algorithm == X509_RSA or algorithm == X509_ED25519:
        raise Error("TLS 1.3 requires an explicit signature scheme for a classical certificate")
    return scheme


struct TLS13Connection:
    """Application records and directional key updates."""
    var _send: TLS13RecordSealer
    var _recv: TLS13RecordOpener
    var _send_closed: Bool
    var _recv_closed: Bool
    var _failed: Bool
    var _send_secret: List[UInt8]
    var _recv_secret: List[UInt8]
    var _update_pending: Bool
    var _post_handshake: TLS13HandshakeAssembler
    var _cipher_suite: Int

    def __init__(out self, send_secret: Span[UInt8, ...], recv_secret: Span[UInt8, ...],
                 cipher_suite: Int = TLS13_AES128_GCM_SHA256) raises:
        self._send = TLS13RecordSealer(traffic_secret=send_secret, cipher_suite=cipher_suite)
        self._recv = TLS13RecordOpener(traffic_secret=recv_secret, cipher_suite=cipher_suite)
        self._cipher_suite = cipher_suite
        self._send_closed = False
        self._recv_closed = False
        self._failed = False
        self._send_secret = _copy_bytes(send_secret)
        self._recv_secret = _copy_bytes(recv_secret)
        self._update_pending = False
        self._post_handshake = TLS13HandshakeAssembler()

    def __deinit__(deinit self):
        zero_list_u8(self._send_secret)
        zero_list_u8(self._recv_secret)

    def key_update_pending(self) -> Bool:
        """Whether a peer requested an update before our next application record."""
        return self._update_pending

    def key_update_required(self) -> Bool:
        """Reserve the final permitted record under the old key for KeyUpdate."""
        return self._update_pending or self._send._state._sequence >= TLS13_RECORD_LIMIT - 1

    def key_update(mut self, request_peer: Bool = False) raises -> List[UInt8]:
        """Send this record before using the new key. Replies must set request_peer=False."""
        if self._failed or self._send_closed:
            raise Error("TLS 1.3 connection cannot update sending keys")
        if request_peer and self._update_pending:
            raise Error("TLS 1.3 KeyUpdate response must not request another update")
        self._failed = True
        var message: List[UInt8] = [24, 0, 0, 1, UInt8(1 if request_peer else 0)]
        var record = self._send.seal(TLS13_HANDSHAKE, Span[UInt8, ...](message))
        var next_secret = tls13_next_traffic_secret_sha256(Span[UInt8, ...](self._send_secret))
        try:
            self._send = TLS13RecordSealer(
                traffic_secret=Span[UInt8, ...](next_secret), cipher_suite=self._cipher_suite)
            zero_list_u8(self._send_secret)
            self._send_secret = next_secret.copy()
        finally:
            zero_list_u8(next_secret)
        self._update_pending = False
        self._failed = False
        return record^

    def seal_records(mut self, content: Span[UInt8, ...]) raises -> List[List[UInt8]]:
        """Automatically emit a required KeyUpdate before one application record."""
        if len(content) > TLS13_MAX_CONTENT:
            raise Error("TLS 1.3 application record too large")
        var records = List[List[UInt8]]()
        if self.key_update_required():
            records.append(self.key_update())
        records.append(self.seal(content))
        return records^

    def seal(mut self, content: Span[UInt8, ...]) raises -> List[UInt8]:
        if self._failed or self._send_closed:
            raise Error("TLS 1.3 connection cannot send")
        if self.key_update_required():
            raise Error("TLS 1.3 send KeyUpdate first or use seal_records")
        self._failed = True
        var record = self._send.seal(TLS13_APPLICATION_DATA, content)
        self._failed = False
        return record^

    def close_notify(mut self) raises -> List[UInt8]:
        if self._failed or self._send_closed:
            raise Error("TLS 1.3 connection cannot send")
        self._failed = True
        var alert: List[UInt8] = [1, 0]
        var record = self._send.seal(TLS13_ALERT, Span[UInt8, ...](alert))
        self._send_closed = True
        self._failed = False
        return record^

    def open(mut self, record: Span[UInt8, ...]) raises -> Tuple[UInt8, List[UInt8]]:
        """Return application data, close_notify or KeyUpdate (empty until reassembled).
        Answer a requested update before sending more application data.
        """
        if self._failed or self._recv_closed:
            raise Error("TLS 1.3 connection cannot receive")
        self._failed = True
        var opened = self._recv.open(record)
        if opened[0] != TLS13_HANDSHAKE and self._post_handshake.buffered_bytes() != 0:
            raise Error("TLS 1.3 interleaved post-handshake message")
        if opened[0] == TLS13_ALERT:
            if opened[1][0] != 1 or opened[1][1] != 0:
                raise Error("TLS 1.3 peer alert")
            self._recv_closed = True
        elif opened[0] == TLS13_HANDSHAKE:
            self._post_handshake.feed(Span[UInt8, ...](opened[1]))
            var message = self._post_handshake.next_message()
            if len(message) != 0:
                if (len(message) != 5 or message[0] != 24 or message[4] > 1
                        or self._post_handshake.buffered_bytes() != 0):
                    raise Error("TLS 1.3 invalid or unsupported post-handshake message")
                var next_secret = tls13_next_traffic_secret_sha256(Span[UInt8, ...](self._recv_secret))
                try:
                    self._recv = TLS13RecordOpener(
                        traffic_secret=Span[UInt8, ...](next_secret), cipher_suite=self._cipher_suite)
                    zero_list_u8(self._recv_secret)
                    self._recv_secret = next_secret.copy()
                finally:
                    zero_list_u8(next_secret)
                if message[4] == 1:
                    self._update_pending = True
            self._failed = False
            return (TLS13_HANDSHAKE, message^)
        elif opened[0] != TLS13_APPLICATION_DATA:
            raise Error("TLS 1.3 unsupported post-handshake message")
        self._failed = False
        return opened^

    def peer_closed(self) -> Bool:
        return self._recv_closed


struct _TLS13Transcript:
    """Snapshot SHA-256 without finalizing the live transcript."""
    var _ctx: SHA256Context
    var _bytes: Int

    def __init__(out self):
        self._ctx = SHA256Context()
        self._bytes = 0

    def add(mut self, message: Span[UInt8, ...]) raises:
        if len(message) > 262144 - self._bytes:
            raise Error("TLS 1.3 transcript limit exceeded")
        sha256_update(self._ctx, message)
        self._bytes += len(message)

    def digest(self) -> List[UInt8]:
        var snapshot = SHA256Context(self._ctx.state)
        snapshot.count = self._ctx.count
        snapshot.buffer_len = self._ctx.buffer_len
        for i in range(snapshot.buffer_len):
            snapshot.buffer[i] = self._ctx.buffer[i]
        return sha256_final(snapshot)


struct _TLS13HandshakeCore:
    var _server: Bool
    var _group: Int
    var _cipher_suite: Int
    var _transcript: _TLS13Transcript
    var _ephemeral: List[UInt8]
    var _kem_private: List[UInt8]
    var _shared: List[UInt8]
    var _send_hs: List[UInt8]
    var _recv_hs: List[UInt8]
    var _master: List[UInt8]
    var _send_app: List[UInt8]
    var _recv_app: List[UInt8]
    var _send: Optional[TLS13RecordSealer]
    var _recv: Optional[TLS13RecordOpener]
    var _assembler: TLS13HandshakeAssembler

    def __init__(out self, server: Bool, group: Int, cipher_suite: Int) raises:
        _ = _suite_key_size(cipher_suite)
        _ = _share_length(group, not server)
        self._server = server
        self._group = group
        self._cipher_suite = cipher_suite
        self._transcript = _TLS13Transcript()
        self._ephemeral = List[UInt8]()
        self._kem_private = List[UInt8]()
        self._shared = List[UInt8](capacity=64)
        self._send_hs = List[UInt8]()
        self._recv_hs = List[UInt8]()
        self._master = List[UInt8]()
        self._send_app = List[UInt8]()
        self._recv_app = List[UInt8]()
        self._send = None
        self._recv = None
        self._assembler = TLS13HandshakeAssembler()

    def __deinit__(deinit self):
        zero_list_u8(self._ephemeral)
        zero_list_u8(self._kem_private)
        zero_list_u8(self._shared)
        zero_list_u8(self._send_hs)
        zero_list_u8(self._recv_hs)
        zero_list_u8(self._master)
        zero_list_u8(self._send_app)
        zero_list_u8(self._recv_app)

    def _new_x25519_share(mut self) raises -> List[UInt8]:
        self._ephemeral = random_bytes(32)
        var public_key = List[UInt8](length=32, fill=0)
        x25519_public_key(Span[UInt8, ...](self._ephemeral), Span[mut=True, UInt8, ...](public_key))
        return public_key^

    def _client_key_share(mut self) raises -> List[UInt8]:
        var x = self._new_x25519_share()
        if self._group == TLS13_HELLO_X25519:
            return x^
        # Hybrid shares and secrets put ML-KEM first (RFC 10024).
        var seed = random_bytes(64)
        var ek = StackBuffer[UInt8, INDCPA_PUBLICKEYBYTES_MAX]()
        var dk = StackBuffer[UInt8, DECAPSKEYBYTES_MAX]()
        try:
            if not mlkem_keygen_seed_into_k[K_768](ek, dk, Span[UInt8, ...](seed)):
                raise Error("TLS 1.3 ML-KEM key generation failed")
            self._kem_private = _copy_bytes(dk.as_span())
            var share = _copy_bytes(ek.as_span())
            for i in range(32):
                share.append(x[i])
            return share^
        finally:
            zero_list_u8(seed)
            zero_stack_u8(dk)
            zero_stack_u8(ek)

    def _x_shared(mut self, peer: Span[UInt8, ...]) raises:
        var x = List[UInt8](length=32, fill=0)
        try:
            x25519_checked(Span[UInt8, ...](self._ephemeral), peer, Span[mut=True, UInt8, ...](x))
            for i in range(32):
                self._shared.append(x[i])
        finally:
            zero_list_u8(x)
            zero_list_u8(self._ephemeral)

    def _server_key_share(mut self, peer: Span[UInt8, ...]) raises -> List[UInt8]:
        var x = self._new_x25519_share()
        if self._group == TLS13_HELLO_X25519:
            self._x_shared(peer)
            return x^
        if len(peer) != _share_length(self._group, True):
            raise Error("TLS 1.3 invalid hybrid client share length")
        var coins = random_bytes(32)
        var ct = StackBuffer[UInt8, CIPHERTEXTBYTES_MAX]()
        var kem = StackBuffer[UInt8, 32]()
        try:
            if not mlkem_encaps_seed_into_k[K_768](ct, kem, peer[:MLKEM768_PUBLICKEYBYTES], Span[UInt8, ...](coins)):
                raise Error("TLS 1.3 invalid ML-KEM encapsulation key")
            for i in range(32):
                self._shared.append(kem[i])
            self._x_shared(peer[MLKEM768_PUBLICKEYBYTES:])
            var share = _copy_bytes(ct.as_span())
            for i in range(32):
                share.append(x[i])
            return share^
        finally:
            zero_list_u8(coins)
            zero_stack_u8(kem)
            zero_stack_u8(ct)

    def _client_shared(mut self, peer: Span[UInt8, ...]) raises:
        if self._group == TLS13_HELLO_X25519:
            self._x_shared(peer)
            return
        if len(peer) != _share_length(self._group, False):
            raise Error("TLS 1.3 invalid hybrid server share length")
        var kem = StackBuffer[UInt8, 32]()
        try:
            if not mlkem_decaps_into_k[K_768](
                kem, Span[UInt8, ...](self._kem_private), peer[:MLKEM768_CIPHERTEXTBYTES]
            ):
                raise Error("TLS 1.3 ML-KEM decapsulation failed")
            # Preserve implicit rejection. Finished detects mismatched secrets.
            for i in range(32):
                self._shared.append(kem[i])
            self._x_shared(peer[MLKEM768_CIPHERTEXTBYTES:])
        finally:
            zero_stack_u8(kem)
            zero_list_u8(self._kem_private)

    def _derive_handshake(mut self) raises:
        try:
            var hs = tls13_handshake_secret_sha256(Span[UInt8, ...](self._shared))
            try:
                var digest = self._transcript.digest()
                self._send_hs = tls13_handshake_traffic_secret_sha256(
                    Span[UInt8, ...](hs), Span[UInt8, ...](digest), self._server)
                self._recv_hs = tls13_handshake_traffic_secret_sha256(
                    Span[UInt8, ...](hs), Span[UInt8, ...](digest), not self._server)
                self._master = tls13_master_secret_sha256(Span[UInt8, ...](hs))
            finally:
                zero_list_u8(hs)
        finally:
            zero_list_u8(self._shared)
            zero_list_u8(self._ephemeral)
        self._send = TLS13RecordSealer(
            traffic_secret=Span[UInt8, ...](self._send_hs), cipher_suite=self._cipher_suite)
        self._recv = TLS13RecordOpener(
            traffic_secret=Span[UInt8, ...](self._recv_hs), cipher_suite=self._cipher_suite)

    def _derive_application(mut self) raises:
        var digest = self._transcript.digest()
        self._send_app = tls13_application_traffic_secret_sha256(
            Span[UInt8, ...](self._master), Span[UInt8, ...](digest), self._server)
        self._recv_app = tls13_application_traffic_secret_sha256(
            Span[UInt8, ...](self._master), Span[UInt8, ...](digest), not self._server)
        zero_list_u8(self._master)

    def _seal_message(mut self, message: Span[UInt8, ...], mut records: List[List[UInt8]]) raises:
        var offset = 0
        while offset < len(message):
            var end = min(offset + TLS13_MAX_CONTENT, len(message))
            records.append(self._send.value().seal(TLS13_HANDSHAKE, message[offset:end]))
            offset = end
        self._transcript.add(message)

    def _receive_hello(mut self, record: Span[UInt8, ...]) raises -> List[UInt8]:
        var decoded = tls13_decode_plaintext_record(record, initial_client_hello=self._server)
        if decoded[0] != TLS13_HANDSHAKE:
            raise Error("TLS 1.3 expected plaintext handshake")
        self._assembler.feed(Span[UInt8, ...](decoded[1]))
        var message = self._assembler.next_message()
        if len(message) != 0 and self._assembler.buffered_bytes() != 0:
            raise Error("TLS 1.3 extra plaintext after Hello")
        return message^

    def _feed_protected(mut self, record: Span[UInt8, ...]) raises:
        var opened = self._recv.value().open(record)
        if opened[0] != TLS13_HANDSHAKE:
            raise Error("TLS 1.3 expected encrypted handshake record")
        self._assembler.feed(Span[UInt8, ...](opened[1]))

    def _server_signature_input(self) raises -> List[UInt8]:
        var digest = self._transcript.digest()
        return tls13_certificate_verify_input_sha256(Span[UInt8, ...](digest), True)

    def _make_finished(self) raises -> List[UInt8]:
        var digest = self._transcript.digest()
        var data = tls13_finished_sha256(Span[UInt8, ...](self._send_hs), Span[UInt8, ...](digest))
        return tls13_encode_finished(Span[UInt8, ...](data))

    def _check_finished(mut self, message: Span[UInt8, ...]) raises:
        var data = tls13_parse_finished(message)
        var digest = self._transcript.digest()
        if not tls13_verify_finished_sha256(
            Span[UInt8, ...](self._recv_hs), Span[UInt8, ...](digest), Span[UInt8, ...](data)
        ):
            raise Error("TLS 1.3 invalid Finished")
        if self._assembler.buffered_bytes() != 0:
            raise Error("TLS 1.3 data after Finished in handshake epoch")
        self._transcript.add(message)

    def _retire_handshake(mut self):
        zero_list_u8(self._send_hs)
        zero_list_u8(self._recv_hs)
        self._send = None
        self._recv = None

    def _connection(mut self) raises -> TLS13Connection:
        try:
            return TLS13Connection(
                Span[UInt8, ...](self._send_app), Span[UInt8, ...](self._recv_app), self._cipher_suite)
        finally:
            zero_list_u8(self._send_app)
            zero_list_u8(self._recv_app)


comptime _READY = 0
comptime _WAIT_CLIENT_HELLO = 1
comptime _WAIT_SERVER_HELLO = 2
comptime _WAIT_EXTENSIONS = 3
comptime _WAIT_CERTIFICATE = 4
comptime _WAIT_CERTIFICATE_VERIFY = 5
comptime _WAIT_FINISHED = 6
comptime _ESTABLISHED = 7
comptime _TAKEN = 8


comptime TLS13CertificateVerifier = def(String, List[List[UInt8]]) thin raises -> Bool


struct TLS13ClientHandshake:
    """Authenticate the server with a pinned certificate or a chain verifier."""
    var _core: _TLS13HandshakeCore
    var _verify_chain: Optional[TLS13CertificateVerifier]
    var _certificate: List[UInt8]
    var _public_key: List[UInt8]
    var _server_name: String
    var _signature_scheme: Int
    var _session_id: List[UInt8]
    var _stage: Int
    var _failed: Bool

    def __init__(out self, pinned_certificate: Span[mut=False, UInt8, ...],
                 pinned_public_key: Span[mut=False, UInt8, ...], server_name: String = "",
                 group: Int = TLS13_DEFAULT_GROUP, signature_scheme: Int = TLS13_DEFAULT_SIGNATURE_SCHEME,
                 cipher_suite: Int = TLS13_AES128_GCM_SHA256) raises:
        if len(pinned_certificate) == 0 or len(pinned_certificate) > TLS13_MAX_CERTIFICATE_BYTES:
            raise Error("TLS 1.3 requires a trusted certificate and matching public key")
        if signature_scheme == TLS13_SIG_RSA_PSS_RSAE_SHA256:
            _ = _rsa_public_key(pinned_public_key)
        elif len(pinned_public_key) != tls13_signature_public_key_size(signature_scheme):
            raise Error("TLS 1.3 invalid pinned public key length")
        self._core = _TLS13HandshakeCore(False, group, cipher_suite)
        self._verify_chain = None
        self._certificate = _copy_bytes(pinned_certificate)
        self._public_key = _copy_bytes(pinned_public_key)
        self._server_name = server_name
        self._signature_scheme = signature_scheme
        self._session_id = List[UInt8]()
        self._stage = _READY
        self._failed = False

    def __init__(out self, server_name: String, verify_chain: TLS13CertificateVerifier,
                 group: Int = TLS13_DEFAULT_GROUP,
                 signature_scheme: Int = TLS13_DEFAULT_SIGNATURE_SCHEME,
                 cipher_suite: Int = TLS13_AES128_GCM_SHA256) raises:
        """The verifier must check the hostname and validate the leaf-first DER chain."""
        if server_name == "":
            raise Error("TLS 1.3 certificate verification requires a server name")
        self._core = _TLS13HandshakeCore(False, group, cipher_suite)
        self._verify_chain = verify_chain
        self._certificate = List[UInt8]()
        self._public_key = List[UInt8]()
        self._server_name = server_name
        self._signature_scheme = signature_scheme
        self._session_id = List[UInt8]()
        self._stage = _READY
        self._failed = False

    def _authenticate(mut self, message: Span[UInt8, ...]) raises:
        if not self._verify_chain:
            tls13_check_certificate(message, self._certificate)
            return
        var chain = _certificate_chain(message)
        var verify = self._verify_chain.value()
        if not verify(self._server_name, chain):
            raise Error("TLS 1.3 server certificate verification failed")
        var parsed = x509_extract_leaf_spki(chain[0], require_signing=True)
        _ = _certificate_scheme(parsed[0], self._signature_scheme)
        self._public_key = parsed[1].copy()

    def start(mut self) raises -> List[UInt8]:
        if self._failed or self._stage != _READY:
            raise Error("TLS 1.3 ClientHello already started")
        self._failed = True
        var key = self._core._client_key_share()
        var random = random_bytes(32)
        var hello = tls13_encode_client_hello(Span[UInt8, ...](random),
            Span[UInt8, ...](self._session_id), Span[UInt8, ...](key), self._server_name,
            self._core._group, self._signature_scheme, self._core._cipher_suite)
        self._core._transcript.add(Span[UInt8, ...](hello))
        var record = tls13_encode_plaintext_record(TLS13_HANDSHAKE, Span[UInt8, ...](hello), True)
        self._stage = _WAIT_SERVER_HELLO
        self._failed = False
        return record^

    def _receive(mut self, record: Span[UInt8, ...]) raises -> List[UInt8]:
        if len(record) > 0 and record[0] == TLS13_CHANGE_CIPHER_SPEC:
            _ = tls13_decode_plaintext_record(record)
            return List[UInt8]()
        if self._stage == _WAIT_SERVER_HELLO:
            var message = self._core._receive_hello(record)
            if len(message) == 0:
                return List[UInt8]()
            var hello = tls13_parse_server_hello(
                Span[UInt8, ...](message), Span[UInt8, ...](self._session_id),
                self._core._group, self._core._cipher_suite)
            self._core._transcript.add(Span[UInt8, ...](message))
            self._core._client_shared(Span[UInt8, ...](hello.public_key))
            self._core._derive_handshake()
            self._stage = _WAIT_EXTENSIONS
            return List[UInt8]()
        self._core._feed_protected(record)
        while True:
            var message = self._core._assembler.next_message()
            if len(message) == 0:
                return List[UInt8]()
            if self._stage == _WAIT_EXTENSIONS:
                tls13_check_encrypted_extensions(Span[UInt8, ...](message), self._server_name != "")
                self._stage = _WAIT_CERTIFICATE
            elif self._stage == _WAIT_CERTIFICATE:
                self._authenticate(message)
                self._stage = _WAIT_CERTIFICATE_VERIFY
            elif self._stage == _WAIT_CERTIFICATE_VERIFY:
                var signature = tls13_parse_certificate_verify(Span[UInt8, ...](message), self._signature_scheme)
                var signed = self._core._server_signature_input()
                if not tls13_signature_verify(
                    self._signature_scheme, Span[UInt8, ...](self._public_key),
                    Span[UInt8, ...](signed), Span[UInt8, ...](signature)
                ):
                    raise Error("TLS 1.3 invalid server CertificateVerify")
                self._stage = _WAIT_FINISHED
            elif self._stage == _WAIT_FINISHED:
                self._core._check_finished(Span[UInt8, ...](message))
                self._core._derive_application()
                var finished = self._core._make_finished()
                var records = List[List[UInt8]]()
                self._core._seal_message(Span[UInt8, ...](finished), records)
                self._core._retire_handshake()
                self._stage = _ESTABLISHED
                return records.pop()
            else:
                raise Error("TLS 1.3 unexpected handshake state")
            self._core._transcript.add(Span[UInt8, ...](message))

    def receive(mut self, record: Span[UInt8, ...]) raises -> List[UInt8]:
        """Return client Finished when the server handshake completes, otherwise an empty list."""
        if self._failed or self._stage == _READY or self._stage >= _ESTABLISHED:
            raise Error("TLS 1.3 client cannot receive handshake records")
        self._failed = True
        var response = self._receive(record)
        self._failed = False
        return response^

    def established(self) -> Bool:
        return not self._failed and self._stage == _ESTABLISHED

    def take_connection(mut self) raises -> TLS13Connection:
        """Take the application epoch once, after sending the returned client Finished."""
        if not self.established():
            raise Error("TLS 1.3 client handshake incomplete")
        self._stage = _TAKEN
        return self._core._connection()


struct TLS13ServerHandshake:
    """Single-use server with provisioned DER leaf and matching signing key."""
    var _core: _TLS13HandshakeCore
    var _certificate: List[UInt8]
    var _private_key: List[UInt8]
    var _signature_scheme: Int
    var _stage: Int
    var _failed: Bool

    def __init__(out self, certificate: Span[mut=False, UInt8, ...],
                 private_key: Span[mut=False, UInt8, ...],
                 group: Int = TLS13_DEFAULT_GROUP, signature_scheme: Int = TLS13_DEFAULT_SIGNATURE_SCHEME,
                 cipher_suite: Int = TLS13_AES128_GCM_SHA256) raises:
        if len(certificate) == 0 or len(certificate) > TLS13_MAX_CERTIFICATE_BYTES:
            raise Error("TLS 1.3 invalid certificate size")
        tls13_signature_check_private_key(signature_scheme, private_key)
        self._core = _TLS13HandshakeCore(True, group, cipher_suite)
        self._certificate = _copy_bytes(certificate)
        self._private_key = _copy_bytes(private_key)
        self._signature_scheme = signature_scheme
        self._stage = _WAIT_CLIENT_HELLO
        self._failed = False

    def __deinit__(deinit self):
        zero_list_u8(self._private_key)

    def _flight(mut self, message: Span[UInt8, ...]) raises -> List[List[UInt8]]:
        var client = tls13_parse_client_hello(
            message, self._core._group, self._signature_scheme, self._core._cipher_suite)
        self._core._transcript.add(message)
        var key = self._core._server_key_share(Span[UInt8, ...](client.public_key))
        var random = random_bytes(32)
        var hello = tls13_encode_server_hello(Span[UInt8, ...](random),
            Span[UInt8, ...](client.session_id), Span[UInt8, ...](key), self._core._group, self._core._cipher_suite)
        self._core._transcript.add(Span[UInt8, ...](hello))
        self._core._derive_handshake()
        var records = List[List[UInt8]]()
        records.append(tls13_encode_plaintext_record(TLS13_HANDSHAKE, Span[UInt8, ...](hello)))
        if len(client.session_id) != 0:
            var ccs = List[UInt8](length=1, fill=1)
            records.append(tls13_encode_plaintext_record(TLS13_CHANGE_CIPHER_SPEC, Span[UInt8, ...](ccs)))
        var ee = tls13_encode_encrypted_extensions()
        self._core._seal_message(Span[UInt8, ...](ee), records)
        var cert = tls13_encode_certificate(Span[UInt8, ...](self._certificate))
        self._core._seal_message(Span[UInt8, ...](cert), records)
        var signed = self._core._server_signature_input()
        var signature: List[UInt8]
        try:
            signature = tls13_signature_sign(
                self._signature_scheme, Span[UInt8, ...](self._private_key), Span[UInt8, ...](signed))
        finally:
            zero_list_u8(self._private_key)
        var cv = tls13_encode_certificate_verify(Span[UInt8, ...](signature), self._signature_scheme)
        self._core._seal_message(Span[UInt8, ...](cv), records)
        var finished = self._core._make_finished()
        self._core._seal_message(Span[UInt8, ...](finished), records)
        self._core._derive_application()
        self._stage = _WAIT_FINISHED
        return records^

    def _receive(mut self, record: Span[UInt8, ...]) raises -> List[List[UInt8]]:
        if self._stage == _WAIT_CLIENT_HELLO:
            var message = self._core._receive_hello(record)
            if len(message) == 0:
                return List[List[UInt8]]()
            return self._flight(Span[UInt8, ...](message))
        if len(record) > 0 and record[0] == TLS13_CHANGE_CIPHER_SPEC:
            _ = tls13_decode_plaintext_record(record)
            return List[List[UInt8]]()
        self._core._feed_protected(record)
        var message = self._core._assembler.next_message()
        if len(message) != 0:
            self._core._check_finished(Span[UInt8, ...](message))
            self._core._retire_handshake()
            self._stage = _ESTABLISHED
        return List[List[UInt8]]()

    def receive(mut self, record: Span[UInt8, ...]) raises -> List[List[UInt8]]:
        """Return the server flight once ClientHello is complete."""
        if self._failed or (self._stage != _WAIT_CLIENT_HELLO and self._stage != _WAIT_FINISHED):
            raise Error("TLS 1.3 server cannot receive handshake records")
        self._failed = True
        var result = self._receive(record)
        self._failed = False
        return result^

    def established(self) -> Bool:
        return not self._failed and self._stage == _ESTABLISHED

    def take_connection(mut self) raises -> TLS13Connection:
        if not self.established():
            raise Error("TLS 1.3 server handshake incomplete")
        self._stage = _TAKEN
        return self._core._connection()


def tls13_client_from_pinned_certificate(
    certificate: Span[UInt8, ...], server_name: String = "", group: Int = TLS13_DEFAULT_GROUP,
    cipher_suite: Int = TLS13_AES128_GCM_SHA256, signature_scheme: Optional[Int] = None
) raises -> TLS13ClientHandshake:
    """Pin a trusted leaf. Specify the signature scheme for RSA or Ed25519."""
    var parsed = x509_extract_leaf_spki(certificate, require_signing=True)
    return TLS13ClientHandshake(certificate, Span[UInt8, ...](parsed[1]),
        server_name, group, _certificate_scheme(parsed[0], signature_scheme), cipher_suite)


def tls13_server_from_certificate(
    certificate: Span[UInt8, ...], private_key: Span[UInt8, ...], group: Int = TLS13_DEFAULT_GROUP,
    cipher_suite: Int = TLS13_AES128_GCM_SHA256, signature_scheme: Optional[Int] = None
) raises -> TLS13ServerHandshake:
    """Infer the post-quantum scheme from the leaf. Specify Ed25519 explicitly."""
    var parsed = x509_extract_leaf_spki(certificate, require_signing=True)
    return TLS13ServerHandshake(certificate, private_key, group, _certificate_scheme(parsed[0], signature_scheme), cipher_suite)
