"""Echo demo: responder thread and initiator in one process over loopback TCP."""
import socket
import threading

from qkrqls.qkd import KeyPool
from qkrqls.session import SecureSocket

pool_i = KeyPool.generate(4)          # the QKD link gives both ends the same blocks
pool_r = KeyPool(pool_i._keys)

srv = socket.create_server(("127.0.0.1", 0))


def responder():
    conn, _ = srv.accept()
    s = SecureSocket.accept(conn, pool_r)
    while (m := s.recv()) is not None:
        s.send(b"echo: " + m)
    s.close()


threading.Thread(target=responder, daemon=True).start()
c = SecureSocket.connect(socket.create_connection(srv.getsockname()), pool_i)
for msg in (b"hello over QKD+ML-KEM", b"second frame"):
    c.send(msg)
    print(c.recv().decode())
c.close()
print("QKD blocks left:", len(pool_i))
