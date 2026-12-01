# qkrqls

QKRQLS (Quantum-Key-Reinforced Quantum-resistant Lattice Scheme): an
authenticated secure channel keyed by **both** a one-time QKD key block and an
ML-KEM-768 shared secret. Protocol: [docs/protocol.md](docs/protocol.md).
Build phases: [docs/plan.md](docs/plan.md).

| Module | Phase | Holds |
|---|---|---|
| `qkrqls/qkd.py` | 1 | `KeyPool`: one-time QKD key blocks, JSON load/save |
| `qkrqls/keysched.py` | 1 | HKDF key schedule, transcript hash, MAC tags |
| `qkrqls/handshake.py` | 2 | Framing, `Initiator`/`Responder` state machines, alerts |
| `qkrqls/record.py` | 3 | ChaCha20-Poly1305 `RecordLayer` |
| `qkrqls/session.py` | 4 | `SecureSocket` over a connected TCP socket |
| `qkrqls/__main__.py` | 5 | CLI: `genpool`, `serve`, `send` (file transfer with SHA-256 receipt) |
| `nettest/proxy.py` | 5 | Man-in-the-middle TCP relay for tests: capture, bit-flip, cut |

Requires Python 3.13+ and `cryptography` >= 45 (ships ML-KEM).

```bash
python3 -m pytest
```

```bash
python3 demo.py
```

## Network use

Generate a pool and give each end its own copy (the QKD link does this in
production; each end consumes blocks from its own file under a lock):

```bash
python3 -m qkrqls genpool pool.json -n 16 && cp pool.json pool_server.json
```

```bash
python3 -m qkrqls serve --pool pool_server.json --out inbox --port 4433
```

```bash
python3 -m qkrqls send --pool pool.json 127.0.0.1:4433 somefile.bin
```

`tests/test_network.py` is the network test environment: it starts a real
`serve` process, runs `send` processes through `nettest.proxy.Proxy`, and
checks transfers of 0 B to 1 MB arrive intact, no plaintext marker appears on
the wire, bit-flips in the handshake or in data frames are rejected, a cut
connection fails cleanly, four concurrent clients each get their own QKD
block, and a foreign or exhausted pool is refused.

Feeding a real link: have the QKD post-processing write `pool.json` as
`{key_id_hex: key_hex}` (8-byte ids, 32-byte keys) on both ends, then
`KeyPool.load("pool.json")`.
