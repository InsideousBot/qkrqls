"""QKD key pool: one-time 32-byte key blocks delivered by the QKD link.

The link writes a JSON file {key_id_hex: key_hex} on each end; each end loads
its own copy. `take` removes the block, and for a file-backed pool it does so
under a file lock and rewrites the file, so no two processes or threads on the
same end can ever use the same block.
"""
import fcntl
import json
import os
from contextlib import contextmanager

KEY_ID_LEN = 8
KEY_LEN = 32


class KeyPool:
    def __init__(self, keys=None, path=None):
        self._keys = dict(keys or {})
        self.path = path

    @classmethod
    def generate(cls, n):
        """Stand-in for the QKD link: n fresh random blocks."""
        return cls({os.urandom(KEY_ID_LEN): os.urandom(KEY_LEN) for _ in range(n)})

    @staticmethod
    def _read(path):
        with open(path) as f:
            return {bytes.fromhex(k): bytes.fromhex(v) for k, v in json.load(f).items()}

    @classmethod
    def load(cls, path):
        return cls(cls._read(path), path)

    def save(self, path=None):
        path = path or self.path
        tmp = path + ".tmp"
        with open(tmp, "w") as f:
            json.dump({k.hex(): v.hex() for k, v in self._keys.items()}, f)
        os.replace(tmp, path)

    def __len__(self):
        return len(self._keys)

    @contextmanager
    def _locked(self):
        if not self.path:
            yield
            return
        with open(self.path + ".lock", "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self._keys = self._read(self.path)
            yield
            self.save()

    def take(self, key_id=None):
        """Consume a block: (key_id, key), or None if unknown, used, or exhausted.

        With no key_id, takes any unused block.
        """
        with self._locked():
            if key_id is None:
                key_id = next(iter(self._keys), None)
            key = self._keys.pop(key_id, None) if key_id is not None else None
            return None if key is None else (key_id, key)
