import socket
import threading

import pytest

from qkrqls.handshake import HandshakeError
from qkrqls.qkd import KeyPool
from qkrqls.session import SecureSocket


def pair(pool_r=None):
    pi = KeyPool.generate(2)
    pr = pool_r if pool_r is not None else KeyPool(pi._keys)
    a, b = socket.socketpair()
    result = {}

    def responder():
        try:
            result["s"] = SecureSocket.accept(b, pr)
        except HandshakeError as e:
            result["err"] = e

    t = threading.Thread(target=responder)
    t.start()
    try:
        client = SecureSocket.connect(a, pi)
    finally:
        t.join()
    return client, result


def test_tcp_roundtrip():
    c, r = pair()
    s = r["s"]
    c.send(b"ping")
    assert s.recv() == b"ping"
    s.send(b"pong" * 1000)
    assert c.recv() == b"pong" * 1000
    c.close()
    assert s.recv() is None


def test_responder_without_key_alerts_initiator():
    with pytest.raises(HandshakeError) as e:
        pair(pool_r=KeyPool())
    assert e.value.code == 1
