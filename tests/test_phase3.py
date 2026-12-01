import os

import pytest

from qkrqls.handshake import Initiator, Responder
from qkrqls.qkd import KeyPool
from qkrqls.record import MAX_PLAINTEXT, RecordError, RecordLayer


def pair():
    p = KeyPool.generate(1)
    q = KeyPool(p._keys)
    i, r = Initiator(p), Responder(q)
    r.finish(i.accept(r.hello(i.hello)))
    return RecordLayer.from_keys(i.keys, True), RecordLayer.from_keys(r.keys, False)


def test_roundtrip_both_directions_and_counters():
    a, b = pair()
    for n in range(3):
        msg = os.urandom(n * 100)
        assert b.open(a.seal(msg)) == msg
        assert a.open(b.seal(msg + b"!")) == msg + b"!"
    assert a._tx.seq == 3 and b._rx.seq == 3
    assert b.open(a.seal(b"x" * MAX_PLAINTEXT)) == b"x" * MAX_PLAINTEXT
    with pytest.raises(RecordError):
        a.seal(b"x" * (MAX_PLAINTEXT + 1))


def test_reorder_modify_replay_fail():
    a, b = pair()
    f1, f2 = a.seal(b"one"), a.seal(b"two")
    with pytest.raises(RecordError):
        b.open(f2)  # out of order: wrong counter
    a, b = pair()
    f = a.seal(b"hello")
    with pytest.raises(RecordError):
        b.open(f[:-1] + bytes([f[-1] ^ 1]))
    a, b = pair()
    f = a.seal(b"hello")
    assert b.open(f) == b"hello"
    with pytest.raises(RecordError):
        b.open(f)  # replay
    with pytest.raises(RecordError):
        b.open(b"\x01\x00\x00")  # not a DATA frame
