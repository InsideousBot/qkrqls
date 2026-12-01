"""Man-in-the-middle TCP relay for testing: captures, tampers, or cuts traffic.

    with Proxy(upstream=("127.0.0.1", port), mangle_c2s=flip_at(200)) as px:
        connect clients to px.addr
    px.captured  -> every byte seen, both directions

A mangle function takes (bytes_so_far_before_this_chunk, chunk) and returns the
chunk to forward, or raises Cut to close both sockets.
"""
import socket
import threading


class Cut(Exception):
    pass


def flip_at(offset):
    """Flip one bit at absolute stream offset `offset`."""
    def mangle(seen, chunk):
        i = offset - seen
        if 0 <= i < len(chunk):
            chunk = chunk[:i] + bytes([chunk[i] ^ 1]) + chunk[i + 1:]
        return chunk
    return mangle


def cut_at(offset):
    def mangle(seen, chunk):
        if seen + len(chunk) > offset:
            raise Cut
        return chunk
    return mangle


class Proxy:
    def __init__(self, upstream, mangle_c2s=None, mangle_s2c=None):
        self.upstream = upstream
        self.mangle = {"c2s": mangle_c2s, "s2c": mangle_s2c}
        self.captured = b""
        self._lock = threading.Lock()
        self._srv = socket.create_server(("127.0.0.1", 0))
        self.addr = self._srv.getsockname()
        threading.Thread(target=self._accept_loop, daemon=True).start()

    def _accept_loop(self):
        while True:
            try:
                client, _ = self._srv.accept()
            except OSError:
                return
            server = socket.create_connection(self.upstream)
            for src, dst, d in ((client, server, "c2s"), (server, client, "s2c")):
                threading.Thread(target=self._pump, args=(src, dst, d), daemon=True).start()

    def _pump(self, src, dst, direction):
        seen = 0
        try:
            while (chunk := src.recv(65536)):
                with self._lock:
                    self.captured += chunk
                if self.mangle[direction]:
                    chunk = self.mangle[direction](seen, chunk)
                seen += len(chunk)
                dst.sendall(chunk)
            dst.shutdown(socket.SHUT_WR)
        except (Cut, OSError):
            for s in (src, dst):
                s.close()

    def close(self):
        self._srv.close()

    __enter__ = lambda self: self
    __exit__ = lambda self, *a: self.close()
