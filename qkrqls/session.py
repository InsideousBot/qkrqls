"""SecureSocket: QKRQLS handshake + record layer over a connected blocking socket."""
from .handshake import HEADER_LEN, HandshakeError, Initiator, Responder
from .record import RecordLayer


def _read_frame(sock):
    """Read one framed message; returns None on a clean EOF before any bytes."""
    header = _read_exact(sock, HEADER_LEN)
    if header is None:
        return None
    body = _read_exact(sock, int.from_bytes(header[1:], "big"))
    if body is None:
        raise ConnectionError("peer closed mid-frame")
    return header + body


def _read_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            if buf:
                raise ConnectionError("peer closed mid-frame")
            return None
        buf += chunk
    return buf


def _run(sock, steps):
    """Drive a handshake: steps yields frames to send and receives the replies."""
    try:
        out = next(steps)
        while True:
            if out:
                sock.sendall(out)
            reply = _read_frame(sock)
            if reply is None:
                raise ConnectionError("peer closed during handshake")
            out = steps.send(reply)
    except StopIteration as done:
        return done.value
    except HandshakeError as e:
        if e.alert:
            sock.sendall(e.alert)
        sock.close()
        raise


class SecureSocket:
    def __init__(self, sock, records):
        self._sock, self._rec = sock, records

    @classmethod
    def connect(cls, sock, pool):
        def steps():
            i = Initiator(pool)
            accept = yield i.hello
            finish = i.accept(accept)
            sock.sendall(finish)
            return RecordLayer.from_keys(i.keys, True)
        return cls(sock, _run(sock, steps()))

    @classmethod
    def accept(cls, sock, pool):
        def steps():
            r = Responder(pool)
            hello = yield None
            finish = yield r.hello(hello)
            r.finish(finish)
            return RecordLayer.from_keys(r.keys, False)
        return cls(sock, _run(sock, steps()))

    def send(self, data):
        self._sock.sendall(self._rec.seal(data))

    def recv(self):
        """One application message, or None when the peer closed."""
        f = _read_frame(self._sock)
        return None if f is None else self._rec.open(f)

    def close(self):
        self._sock.close()
