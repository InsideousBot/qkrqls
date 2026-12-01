import pytest

from qkrqls.handshake import ALERT_BAD_TAG, ALERT_UNKNOWN_KEY, HandshakeError, Initiator, Responder
from qkrqls.qkd import KeyPool


def pools(n=2):
    p = KeyPool.generate(n)
    return p, KeyPool(p._keys)


def flip(msg, i):
    return msg[:i] + bytes([msg[i] ^ 1]) + msg[i + 1:]


def test_happy_path():
    pi, pr = pools()
    i, r = Initiator(pi), Responder(pr)
    accept = r.hello(i.hello)
    r.finish(i.accept(accept))
    assert i.keys == r.keys and i.keys.k_i2r != i.keys.k_r2i


def test_tampered_accept_and_finish():
    pi, pr = pools()
    i, r = Initiator(pi), Responder(pr)
    accept = r.hello(i.hello)
    with pytest.raises(HandshakeError) as e:
        i.accept(flip(accept, 10))
    assert e.value.code == ALERT_BAD_TAG and e.value.alert is not None
    i2, r2 = Initiator(pi), Responder(pr)
    finish = i2.accept(r2.hello(i2.hello))
    with pytest.raises(HandshakeError):
        r2.finish(flip(finish, 5))
    assert r2.keys is None


def test_wrong_qkd_key_and_reused_id():
    pi, _ = pools()
    i = Initiator(pi)
    stranger = Responder(KeyPool({i.hello[4:12]: b"\x55" * 32}))  # same id, different key
    with pytest.raises(HandshakeError) as e:
        i.accept(stranger.hello(i.hello))
    assert e.value.code == ALERT_BAD_TAG
    pi, pr = pools()
    i, r = Initiator(pi), Responder(pr)
    r.hello(i.hello)
    with pytest.raises(HandshakeError) as e:
        Responder(pr).hello(i.hello)  # replayed HELLO
    assert e.value.code == ALERT_UNKNOWN_KEY


def test_peer_alert_and_exhausted_pool():
    pi, pr = pools(1)
    i = Initiator(pi)
    r = Responder(KeyPool())
    with pytest.raises(HandshakeError) as e:
        r.hello(i.hello)
    with pytest.raises(HandshakeError) as e2:
        i.accept(e.value.alert)
    assert e2.value.code == ALERT_UNKNOWN_KEY and e2.value.alert is None
    with pytest.raises(HandshakeError):
        Initiator(pi)
