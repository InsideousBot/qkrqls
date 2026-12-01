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

Requires Python 3.13+ and `cryptography` >= 45 (ships ML-KEM).

```bash
python3 -m pytest
```

```bash
python3 demo.py
```

Feeding a real link: have the QKD post-processing write `pool.json` as
`{key_id_hex: key_hex}` (8-byte ids, 32-byte keys) on both ends, then
`KeyPool.load("pool.json")`.
