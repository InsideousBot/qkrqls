import os

from qkrqls.keysched import derive, transcript_hash
from qkrqls.qkd import KeyPool


def test_pool_take_once(tmp_path):
    pool = KeyPool.generate(3)
    pool.save(str(tmp_path / "pool.json"))
    other = KeyPool.load(str(tmp_path / "pool.json"))
    kid, key = pool.take()
    assert other.take(kid) == (kid, key)
    assert pool.take(kid) is None and other.take(kid) is None
    assert len(pool) == 2 and pool.take(b"nope") is None


def test_file_backed_take_is_durable_across_loads(tmp_path):
    path = str(tmp_path / "pool.json")
    KeyPool.generate(2).save(path)
    first = KeyPool.load(path).take()
    second = KeyPool.load(path).take()  # a fresh process would see the first one gone
    assert first is not None and second is not None and first[0] != second[0]
    assert KeyPool.load(path).take() is None


def test_pool_exhausted():
    assert KeyPool().take() is None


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
