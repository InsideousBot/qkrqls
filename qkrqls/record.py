"""Record layer: ChaCha20-Poly1305 DATA frames with per-direction counters."""
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from .handshake import DATA, HEADER_LEN

AEAD_TAG_LEN = 16
MAX_PLAINTEXT = 0xFFFF - AEAD_TAG_LEN
MAX_SEQ = 2**64 - 1


class RecordError(Exception):
    pass


class _Direction:
    def __init__(self, key):
        self.aead = ChaCha20Poly1305(key)
        self.seq = 0

    def nonce(self):
        if self.seq > MAX_SEQ:
            raise RecordError("sequence counter exhausted")  # shortcut: no rekey, close instead
        n = b"\0\0\0\0" + self.seq.to_bytes(8, "big")
        self.seq += 1
        return n


class RecordLayer:
    def __init__(self, send_key, recv_key):
        self._tx, self._rx = _Direction(send_key), _Direction(recv_key)

    @classmethod
    def from_keys(cls, keys, initiator):
        return cls(keys.k_i2r, keys.k_r2i) if initiator else cls(keys.k_r2i, keys.k_i2r)

    def seal(self, plaintext):
        if len(plaintext) > MAX_PLAINTEXT:
            raise RecordError("plaintext too long for one frame")
        header = bytes([DATA]) + (len(plaintext) + AEAD_TAG_LEN).to_bytes(2, "big")
        return header + self._tx.aead.encrypt(self._tx.nonce(), plaintext, header)

    def open(self, msg):
        header, body = msg[:HEADER_LEN], msg[HEADER_LEN:]
        if len(header) < HEADER_LEN or header[0] != DATA or int.from_bytes(header[1:], "big") != len(body):
            raise RecordError("bad DATA frame")
        try:
            return self._rx.aead.decrypt(self._rx.nonce(), body, header)
        except InvalidTag:
            raise RecordError("authentication failed") from None
