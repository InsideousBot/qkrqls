import os

from qkrqls.keysched import derive, transcript_hash
from qkrqls.qkd import KeyPool


def test_pool_take_once(tmp_path):
    pool = KeyPool.generate(3)
    pool.save(tmp_path / "pool.json")
    other = KeyPool.load(tmp_path / "pool.json")
    kid = pool.next_id()
    assert pool.take(kid) == other.take(kid)
    assert pool.take(kid) is None and other.take(kid) is None
    assert len(pool) == 2 and pool.take(b"nope") is None


def test_pool_exhausted():
    assert KeyPool().next_id() is None


def test_derive_properties():
    args = [os.urandom(32), os.urandom(32), os.urandom(32), os.urandom(32), transcript_hash(b"a", b"b")]
    k = derive(*args)
    assert k == derive(*args)
    assert len({k.k_auth, k.k_i2r, k.k_r2i}) == 3 and all(len(x) == 32 for x in (k.k_auth, k.k_i2r, k.k_r2i))
    for i in range(len(args)):  # any changed input changes every key
        mutated = list(args)
        mutated[i] = os.urandom(32)
        m = derive(*mutated)
        assert m.k_auth != k.k_auth and m.k_i2r != k.k_i2r and m.k_r2i != k.k_r2i
    assert k.tag(b"initiator") != k.tag(b"responder")
