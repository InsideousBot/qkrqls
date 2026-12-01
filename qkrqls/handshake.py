"""Sans-I/O handshake state machines and wire framing (docs/protocol.md).

Each method takes one received framed message and returns the framed reply
(or None). Failures raise HandshakeError; its `.alert` is the frame to send
the peer before closing, if any.
"""
import hmac
import os

from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey

from .keysched import derive, transcript_hash
from .qkd import KEY_ID_LEN

VERSION = 1
HELLO, ACCEPT, FINISH, DATA, ALERT = 0x01, 0x02, 0x03, 0x10, 0x7F
NONCE_LEN, TAG_LEN, PK_LEN, CT_LEN = 32, 32, 1184, 1088
HEADER_LEN = 3

ALERT_UNKNOWN_KEY, ALERT_BAD_TAG, ALERT_BAD_MESSAGE = 1, 2, 3


class HandshakeError(Exception):
    def __init__(self, code, msg, send_alert=True):
        super().__init__(f"alert {code}: {msg}")
        self.code = code
        self.alert = frame(ALERT, bytes([code])) if send_alert else None


def frame(mtype, body):
    return bytes([mtype]) + len(body).to_bytes(2, "big") + body


def parse(msg, expected, body_len):
    """Return the body of a framed message, or raise. Received ALERTs raise too."""
    if len(msg) < HEADER_LEN or int.from_bytes(msg[1:3], "big") != len(msg) - HEADER_LEN:
        raise HandshakeError(ALERT_BAD_MESSAGE, "bad frame")
    if msg[0] == ALERT:
        raise HandshakeError(msg[3] if len(msg) > 3 else 0, "peer alert", send_alert=False)
    if msg[0] != expected or len(msg) - HEADER_LEN != body_len:
        raise HandshakeError(ALERT_BAD_MESSAGE, f"expected type {expected}")
    return msg[HEADER_LEN:]


class Initiator:
    def __init__(self, pool):
        taken = pool.take()
        if taken is None:
            raise HandshakeError(ALERT_UNKNOWN_KEY, "QKD pool exhausted", send_alert=False)
        key_id, self._k_qkd = taken
        self._sk = MLKEM768PrivateKey.generate()
        self._nonce_i = os.urandom(NONCE_LEN)
        self.hello = frame(HELLO, bytes([VERSION]) + key_id + self._nonce_i + self._sk.public_key().public_bytes_raw())
        self.keys = None

    def accept(self, msg):
        body = parse(msg, ACCEPT, NONCE_LEN + CT_LEN + TAG_LEN)
        nonce_r, ct, tag_r = body[:NONCE_LEN], body[NONCE_LEN:-TAG_LEN], body[-TAG_LEN:]
        ss = self._sk.decapsulate(ct)
        keys = derive(self._k_qkd, ss, self._nonce_i, nonce_r, transcript_hash(self.hello, msg[:-TAG_LEN]))
        if not hmac.compare_digest(tag_r, keys.tag(b"responder")):
            raise HandshakeError(ALERT_BAD_TAG, "responder tag mismatch")
        self.keys = keys
        return frame(FINISH, keys.tag(b"initiator"))


class Responder:
    def __init__(self, pool):
        self._pool = pool
        self.keys = None
        self._pending = None

    def hello(self, msg):
        body = parse(msg, HELLO, 1 + KEY_ID_LEN + NONCE_LEN + PK_LEN)
        if body[0] != VERSION:
            raise HandshakeError(ALERT_BAD_MESSAGE, "unsupported version")
        key_id, nonce_i, pk = body[1:1 + KEY_ID_LEN], body[1 + KEY_ID_LEN:1 + KEY_ID_LEN + NONCE_LEN], body[-PK_LEN:]
        taken = self._pool.take(key_id)
        if taken is None:
            raise HandshakeError(ALERT_UNKNOWN_KEY, "unknown or used QKD key id")
        k_qkd = taken[1]
        ss, ct = MLKEM768PublicKey.from_public_bytes(pk).encapsulate()
        nonce_r = os.urandom(NONCE_LEN)
        untagged = frame(ACCEPT, nonce_r + ct + b"\0" * TAG_LEN)[:-TAG_LEN]
        keys = derive(k_qkd, ss, nonce_i, nonce_r, transcript_hash(msg, untagged))
        self._pending = keys
        return untagged + keys.tag(b"responder")

    def finish(self, msg):
        tag_i = parse(msg, FINISH, TAG_LEN)
        if self._pending is None or not hmac.compare_digest(tag_i, self._pending.tag(b"initiator")):
            raise HandshakeError(ALERT_BAD_TAG, "initiator tag mismatch")
        self.keys, self._pending = self._pending, None
