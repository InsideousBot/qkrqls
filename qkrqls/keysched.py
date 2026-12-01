"""Key schedule from docs/protocol.md: HKDF-SHA256 over k_qkd || ss."""
from dataclasses import dataclass
import hashlib
import hmac

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

LABEL = b"QKRQLS v1 "


@dataclass(frozen=True)
class SessionKeys:
    k_auth: bytes
    k_i2r: bytes
    k_r2i: bytes

    def tag(self, who):
        """HMAC tag proving possession of k_auth; who is b"initiator" or b"responder"."""
        return hmac.new(self.k_auth, who, hashlib.sha256).digest()


def derive(k_qkd, ss, nonce_i, nonce_r, transcript_hash):
    salt = nonce_i + nonce_r
    ikm = k_qkd + ss

    def expand(label):
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt,
                    info=LABEL + label + transcript_hash).derive(ikm)

    return SessionKeys(expand(b"auth"), expand(b"i2r"), expand(b"r2i"))


def transcript_hash(*messages):
    return hashlib.sha256(b"".join(messages)).digest()
