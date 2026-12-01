"""QKD key pool: one-time 32-byte key blocks delivered by the QKD link.

The link writes a JSON file {key_id_hex: key_hex}; both parties load it.
`take` removes the block so it can never be used twice.
"""
import json
import os

KEY_ID_LEN = 8
KEY_LEN = 32


class KeyPool:
    def __init__(self, keys=None):
        self._keys = dict(keys or {})

    @classmethod
    def generate(cls, n):
        """Stand-in for the QKD link: n fresh random blocks."""
        return cls({os.urandom(KEY_ID_LEN): os.urandom(KEY_LEN) for _ in range(n)})

    @classmethod
    def load(cls, path):
        with open(path) as f:
            return cls({bytes.fromhex(k): bytes.fromhex(v) for k, v in json.load(f).items()})

    def save(self, path):
        with open(path, "w") as f:
            json.dump({k.hex(): v.hex() for k, v in self._keys.items()}, f)

    def __len__(self):
        return len(self._keys)

    def next_id(self):
        """Any unused key id, or None when the pool is exhausted."""
        return next(iter(self._keys), None)

    def take(self, key_id):
        """Consume and return the block, or None if unknown or already used."""
        return self._keys.pop(key_id, None)
