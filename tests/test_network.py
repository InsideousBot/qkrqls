"""End-to-end: real server and client processes over TCP, through the MITM proxy."""
import hashlib
import os
import shutil
import subprocess
import sys
import threading

import pytest

from nettest.proxy import Proxy, cut_at, flip_at

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HELLO_LEN, ACCEPT_LEN = 3 + 1 + 8 + 32 + 1184, 3 + 32 + 1088 + 32


def cli(*args, **kw):
    return subprocess.run([sys.executable, "-m", "qkrqls", *args], cwd=ROOT, capture_output=True, text=True, **kw)


@pytest.fixture
def env(tmp_path):
    pool = tmp_path / "pool.json"  # initiator end's copy
    assert cli("genpool", str(pool), "-n", "8").returncode == 0
    server_pool = tmp_path / "pool_server.json"  # responder end's copy of the same blocks
    shutil.copy(pool, server_pool)
    out = tmp_path / "inbox"
    out.mkdir()
    srv = subprocess.Popen([sys.executable, "-m", "qkrqls", "serve", "--pool", str(server_pool), "--out", str(out)],
                           cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    _, host, port = srv.stdout.readline().split()
    yield {"pool": pool, "out": out, "upstream": (host, int(port)), "tmp": tmp_path, "srv": srv}
    srv.terminate()
    srv.wait()


def make_file(tmp, size, name="payload.bin"):
    marker = b"PLAINTEXT-MARKER-" + os.urandom(8).hex().encode()
    data = os.urandom(size)
    if size > len(marker):
        data = marker + data[len(marker):]
    p = tmp / name
    p.write_bytes(data)
    return p, data, marker


@pytest.mark.parametrize("size", [0, 1, 4096, 70_000, 1_000_000])
def test_file_transfer_sizes_and_no_plaintext_on_wire(env, size):
    src, data, marker = make_file(env["tmp"], size)
    with Proxy(env["upstream"]) as px:
        r = cli("send", "--pool", str(env["pool"]), f"{px.addr[0]}:{px.addr[1]}", str(src))
    assert r.returncode == 0, r.stderr
    assert (env["out"] / "payload.bin").read_bytes() == data
    assert hashlib.sha256(data).hexdigest() in r.stdout
    assert marker not in px.captured
    assert len(px.captured) < len(data) + 4000 + len(data) // 2000  # handshake + 19 B per frame


def test_tampered_handshake_is_rejected(env):
    src, *_ = make_file(env["tmp"], 100)
    with Proxy(env["upstream"], mangle_s2c=flip_at(HELLO_LEN // 2 + 40)) as px:  # inside ACCEPT ct
        r = cli("send", "--pool", str(env["pool"]), f"{px.addr[0]}:{px.addr[1]}", str(src))
    assert r.returncode != 0 and "alert 2" in r.stderr
    assert not (env["out"] / "payload.bin").exists()


def test_tampered_data_frame_is_rejected(env):
    src, *_ = make_file(env["tmp"], 10_000)
    with Proxy(env["upstream"], mangle_c2s=flip_at(HELLO_LEN + 3 + 32 + 3 + 500)) as px:  # inside first data frame
        r = cli("send", "--pool", str(env["pool"]), f"{px.addr[0]}:{px.addr[1]}", str(src))
    assert r.returncode != 0
    assert "sent" not in r.stdout
    stored = env["out"] / "payload.bin"
    assert not stored.exists() or stored.read_bytes() != src.read_bytes()


def test_connection_cut_mid_transfer(env):
    src, *_ = make_file(env["tmp"], 500_000)
    with Proxy(env["upstream"], mangle_c2s=cut_at(200_000)) as px:
        r = cli("send", "--pool", str(env["pool"]), f"{px.addr[0]}:{px.addr[1]}", str(src))
    assert r.returncode != 0


def test_concurrent_clients(env):
    files = [make_file(env["tmp"], 50_000 * (i + 1), f"f{i}.bin") for i in range(4)]
    results = [None] * 4

    def go(i):
        results[i] = cli("send", "--pool", str(env["pool"]), "%s:%d" % env["upstream"], str(files[i][0]))

    ts = [threading.Thread(target=go, args=(i,)) for i in range(4)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    for i, (p, data, _) in enumerate(files):
        assert results[i].returncode == 0, results[i].stderr
        assert (env["out"] / f"f{i}.bin").read_bytes() == data


def test_pool_exhaustion_and_foreign_pool(env, tmp_path):
    src, *_ = make_file(env["tmp"], 10)
    foreign = tmp_path / "foreign.json"
    cli("genpool", str(foreign), "-n", "1")
    r = cli("send", "--pool", str(foreign), "%s:%d" % env["upstream"], str(src))
    assert r.returncode != 0 and "alert 1" in r.stderr  # server never had that key id
    for _ in range(8):  # drain the shared pool
        assert cli("send", "--pool", str(env["pool"]), "%s:%d" % env["upstream"], str(src)).returncode == 0
    r = cli("send", "--pool", str(env["pool"]), "%s:%d" % env["upstream"], str(src))
    assert r.returncode != 0 and "exhausted" in r.stderr
