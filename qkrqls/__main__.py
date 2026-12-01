"""CLI: generate a QKD pool, serve file receipts, send a file.

Transfer protocol over the channel: name frame, data frames, empty frame
(end), then the receiver answers with the SHA-256 of what it stored.
"""
import argparse
import hashlib
import os
import socket
import sys
import threading

from .handshake import HandshakeError
from .qkd import KeyPool
from .record import MAX_PLAINTEXT, RecordError
from .session import SecureSocket


def genpool(a):
    KeyPool.generate(a.n).save(a.path)
    print(f"wrote {a.n} QKD key blocks to {a.path}")


def _receive(conn, pool, out_dir):
    try:
        s = SecureSocket.accept(conn, pool)
        name = os.path.basename(s.recv().decode())
        h = hashlib.sha256()
        with open(os.path.join(out_dir, name), "wb") as f:
            while (chunk := s.recv()):
                f.write(chunk)
                h.update(chunk)
        s.send(h.digest())
        print(f"received {name} {h.hexdigest()}", flush=True)
        s.close()
    except (HandshakeError, RecordError, ConnectionError, OSError, UnicodeDecodeError) as e:
        print(f"rejected connection: {e}", file=sys.stderr, flush=True)
        conn.close()


def serve(a):
    pool = KeyPool.load(a.pool)
    srv = socket.create_server((a.host, a.port))
    print(f"listening {srv.getsockname()[0]} {srv.getsockname()[1]}", flush=True)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=_receive, args=(conn, pool, a.out), daemon=True).start()


def send(a):
    host, port = a.addr.rsplit(":", 1)
    s = SecureSocket.connect(socket.create_connection((host, int(port))), KeyPool.load(a.pool))
    h = hashlib.sha256()
    s.send(os.path.basename(a.file).encode())
    with open(a.file, "rb") as f:
        while (chunk := f.read(MAX_PLAINTEXT)):
            s.send(chunk)
            h.update(chunk)
    s.send(b"")
    receipt = s.recv()
    s.close()
    if receipt != h.digest():
        sys.exit(f"receipt mismatch: sent {h.hexdigest()}, peer stored {receipt.hex() if receipt else None}")
    print(f"sent {a.file} {h.hexdigest()} verified")


def main(argv=None):
    p = argparse.ArgumentParser(prog="qkrqls")
    sub = p.add_subparsers(required=True)
    g = sub.add_parser("genpool", help="write a shared QKD key pool file")
    g.add_argument("path")
    g.add_argument("-n", type=int, default=16)
    g.set_defaults(fn=genpool)
    sv = sub.add_parser("serve", help="receive files into a directory")
    sv.add_argument("--pool", required=True)
    sv.add_argument("--out", default=".")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=0)
    sv.set_defaults(fn=serve)
    sd = sub.add_parser("send", help="send a file to host:port")
    sd.add_argument("--pool", required=True)
    sd.add_argument("addr")
    sd.add_argument("file")
    sd.set_defaults(fn=send)
    a = p.parse_args(argv)
    try:
        a.fn(a)
    except (HandshakeError, RecordError, ConnectionError) as e:
        sys.exit(f"error: {e}")


if __name__ == "__main__":
    main()
