# QKRQLS

**Quantum-Key-Reinforced Quantum-resistant Lattice Scheme**: an authenticated,
encrypted channel whose session keys are derived from *two independent
secrets*, a one-time key block delivered by a quantum key distribution (QKD)
link and a shared secret from the ML-KEM-768 lattice KEM (FIPS 203). An
attacker has to break both the physical QKD layer and the post-quantum KEM to
read a single byte.

Pure Python, one dependency (`cryptography`), fully tested end to end over real
TCP with a man-in-the-middle test harness.

```
  QKD link ──► one-time key block ─┐
                                   ├─► HKDF ─► session keys ─► ChaCha20-Poly1305 frames
  ML-KEM-768 ──► shared secret ────┘
```

---

## Contents

1. [Why this exists](#why-this-exists)
2. [Threat model](#threat-model)
3. [How it works](#how-it-works)
   - [QKD key pool](#1-qkd-key-pool)
   - [Handshake](#2-handshake)
   - [Key schedule](#3-key-schedule)
   - [Record layer](#4-record-layer)
   - [Transport and file transfer](#5-transport-and-file-transfer)
4. [Quick start](#quick-start)
5. [Network test environment](#network-test-environment)
6. [Repository layout](#repository-layout)
7. [Limitations and roadmap](#limitations-and-roadmap)
8. [References](#references)

---

## Why this exists

QKD links such as the BB84 receiver in `qkd-rx` deliver
information-theoretically secret key material, but at a low rate and only
between two fixed endpoints with an authenticated classical channel. Lattice
KEMs deliver unlimited key material at line rate, but their security rests on
a computational assumption that could one day fall to cryptanalysis.

Each layer covers the other's weakness:

| Failure | QKD-only channel | KEM-only channel | QKRQLS |
|---|---|---|---|
| Lattice cryptanalysis breakthrough | safe | broken | **safe** (QKD block still secret) |
| Side channel or implementation flaw in the QKD hardware | broken | safe | **safe** (KEM secret still unknown) |
| Recorded traffic decrypted years later ("harvest now, decrypt later") | safe | safe with ML-KEM | **safe** |
| Attacker without the QKD block tries to connect | rejected | accepted (no authentication) | **rejected** |

QKRQLS is useful wherever a QKD link already exists and you want its secrecy
to reinforce, rather than replace, conventional post-quantum cryptography:
inter-site links between data centres, backhaul for a metro QKD network, or a
lab testbed that needs a real protocol on top of a prototype receiver.

## Threat model

- **Adversary**: full control of the classical network (read, modify, inject,
  replay, drop). May have a large quantum computer. May compromise *either*
  the QKD layer *or* the lattice assumption, but not both.
- **Trusted**: the two endpoints, and that the QKD link delivered identical
  key blocks to both of them without the adversary learning them.
- **Guarantees**: confidentiality and integrity of application data, mutual
  authentication (each side proves it holds the same QKD block), replay
  resistance, forward secrecy (ephemeral KEM keypair, QKD block deleted after
  use).
- **Not defended**: denial of service. A forged HELLO naming a valid key id
  burns that block on the responder. The QKD link replenishes the pool.

## How it works

The full normative spec is [docs/protocol.md](docs/protocol.md). This section
is the guided tour.

### 1. QKD key pool

`qkrqls/qkd.py`

The QKD post-processing stage produces a stream of secret bits. QKRQLS consumes
it as **key blocks**: an 8-byte random id and a 32-byte key. Each end stores
its copy of the pool as a JSON file `{key_id_hex: key_hex}`.

The one rule that matters: **a block is used exactly once, by both ends,
whether or not the handshake succeeds.** `KeyPool.take()` enforces this. For a
file-backed pool it acquires an exclusive `flock`, reloads the file, removes
the block, and atomically rewrites the file *before* returning the key. Two
concurrent connections, two processes, or a crash between take and use can
never reuse a block.

### 2. Handshake

`qkrqls/handshake.py`, three messages, no certificates.

```
Initiator                                          Responder
─────────                                          ─────────
k_qkd ← pool.take()                 (any unused block, id = key_id)
(sk, pk) ← ML-KEM.KeyGen()
nonce_i ← random(32)

        HELLO: version ‖ key_id ‖ nonce_i ‖ pk
        ─────────────────────────────────────────►
                                                   k_qkd ← pool.take(key_id)   unknown → ALERT 1
                                                   (ss, ct) ← ML-KEM.Encaps(pk)
                                                   nonce_r ← random(32)
                                                   th ← SHA-256(HELLO ‖ ACCEPT without tag)
                                                   keys ← Derive(k_qkd, ss, nonce_i, nonce_r, th)
                                                   tag_r ← HMAC(k_auth, "responder")
        ACCEPT: nonce_r ‖ ct ‖ tag_r
        ◄─────────────────────────────────────────
ss ← ML-KEM.Decaps(sk, ct)
th, keys as above
verify tag_r                        mismatch → ALERT 2
tag_i ← HMAC(k_auth, "initiator")
        FINISH: tag_i
        ─────────────────────────────────────────►
                                                   verify tag_i                 mismatch → ALERT 2

        ══════════ DATA frames, both directions ══════════
```

Why it is built this way:

- **Authentication is the QKD block.** QKD already requires an authenticated
  classical channel, so both ends already share a secret. The HMAC tags prove
  possession of `k_auth`, which cannot be computed without both `k_qkd` *and*
  the KEM secret. No PKI, no signatures, nothing to revoke.
- **The transcript hash binds everything.** `th` covers the key id, both
  nonces, the KEM public key and the ciphertext. Any byte an attacker changes
  in flight changes `th`, hence every derived key, hence the tags fail.
- **Replay is impossible by construction.** A replayed HELLO names a key id
  the responder has already consumed and is refused with ALERT 1.
- **Wire format** is `type(1) ‖ length(2) ‖ body` with fixed-size fields, so
  parsing is a slice, not a parser.

### 3. Key schedule

`qkrqls/keysched.py`, HKDF-SHA256 (RFC 5869).

```
salt   = nonce_i ‖ nonce_r
ikm    = k_qkd ‖ ss                          two secrets, fixed order
prk    = HKDF-Extract(salt, ikm)
k_auth = HKDF-Expand(prk, "QKRQLS v1 auth" ‖ th, 32)
k_i2r  = HKDF-Expand(prk, "QKRQLS v1 i2r"  ‖ th, 32)
k_r2i  = HKDF-Expand(prk, "QKRQLS v1 r2i"  ‖ th, 32)
```

Concatenating both secrets into the extract step is the standard hybrid
combiner: the output is pseudorandom as long as *either* input is. Separate
keys per direction mean the two data streams never share a nonce space.

### 4. Record layer

`qkrqls/record.py`, ChaCha20-Poly1305 (RFC 8439).

Every application message becomes one DATA frame:

```
┌──────┬──────────┬───────────────────────────┬──────────┐
│ 0x10 │ len (2)  │ ciphertext                │ tag (16) │
└──────┴──────────┴───────────────────────────┴──────────┘
  └── AAD ──┘       nonce = 0x00000000 ‖ seq(8)
```

Each direction keeps its own 64-bit sequence counter. The counter is the
nonce, so it is never sent: a reordered, dropped, or replayed frame decrypts
under the wrong nonce and fails authentication, which closes the connection.
The 3-byte header is authenticated as associated data, so the length cannot
be tampered with either. Overhead is 19 bytes per frame.

### 5. Transport and file transfer

`qkrqls/session.py` wraps any connected blocking socket:

```python
s = SecureSocket.connect(sock, KeyPool.load("pool.json"))   # initiator
s = SecureSocket.accept(sock,  KeyPool.load("pool.json"))   # responder
s.send(b"...");  msg = s.recv()   # None when the peer closes
```

The handshake machines are sans-I/O (they take a message, return a message),
so the same code can be driven by asyncio or a different transport later.

`python3 -m qkrqls` builds a file-transfer tool on top: the sender streams
the file name, then 64 KB frames, then an empty end-of-file frame; the
receiver stores the file and answers with its SHA-256; the sender refuses to
report success unless the digest matches what it sent.

## Quick start

Requirements: Python 3.13+ and `cryptography` 45 or newer (it ships
ML-KEM). No other dependencies.

```bash
python3 -m pip install cryptography pytest
```

Run the test suite:

```bash
python3 -m pytest
```

In-process echo demo:

```bash
python3 demo.py
```

Two-terminal file transfer. First generate a pool and give each end its own
copy, which is what the QKD link does in production:

```bash
python3 -m qkrqls genpool pool.json -n 16 && cp pool.json pool_server.json
```

Receiver:

```bash
python3 -m qkrqls serve --pool pool_server.json --out inbox --port 4433
```

Sender:

```bash
python3 -m qkrqls send --pool pool.json 127.0.0.1:4433 somefile.bin
```

Each transfer consumes one block from both pool files. Feeding a real link
means having the QKD post-processing stage write `{key_id_hex: key_hex}`
entries into both files.

## Network test environment

`tests/test_network.py` is a full black-box test rig. It launches a real
`serve` process, runs real `send` processes, and routes them through
`nettest/proxy.py`, a man-in-the-middle TCP relay that records every byte and
can flip a bit at any stream offset or cut the connection.

| Scenario | Expected and verified |
|---|---|
| Transfers of 0 B, 1 B, 4 KB, 70 KB, 1 MB | Stored file is byte-identical; receipt digest matches |
| Plaintext marker planted in the payload | Marker never appears in the captured wire bytes |
| Wire overhead | Under 19 bytes per frame plus one handshake |
| Bit flipped inside ACCEPT (KEM ciphertext) | Initiator aborts with ALERT 2, nothing stored |
| Bit flipped inside a data frame | Receiver rejects, sender gets no receipt |
| Connection cut at 200 KB | Sender exits non-zero |
| Four concurrent senders | Each consumes a distinct QKD block; all four files intact |
| Sender with a pool the receiver never had | Refused with ALERT 1 |
| Pool drained after 8 transfers | Ninth attempt fails before touching the network |

Reuse the proxy for your own experiments:

```python
from nettest.proxy import Proxy, flip_at
with Proxy(upstream=("127.0.0.1", 4433), mangle_c2s=flip_at(3000)) as px:
    ...   # connect clients to px.addr; inspect px.captured
```

## Repository layout

| Path | Build phase | Purpose |
|---|---|---|
| `docs/protocol.md` | – | Normative wire format, handshake, key schedule, security notes |
| `docs/plan.md` | – | Phased build plan and explicit non-goals |
| `qkrqls/qkd.py` | 1 | `KeyPool`: durable, locked, take-once QKD key blocks |
| `qkrqls/keysched.py` | 1 | HKDF key schedule, transcript hash, HMAC tags |
| `qkrqls/handshake.py` | 2 | Framing, `Initiator` / `Responder` state machines, alerts |
| `qkrqls/record.py` | 3 | `RecordLayer`: AEAD frames with per-direction counters |
| `qkrqls/session.py` | 4 | `SecureSocket` over a connected socket |
| `qkrqls/__main__.py` | 5 | CLI: `genpool`, `serve`, `send` |
| `nettest/proxy.py` | 5 | MITM relay: capture, bit-flip, cut |
| `tests/` | all | Unit tests per phase plus the network rig |
| `demo.py` | 4 | Loopback echo in one process |

## Limitations and roadmap

Deliberately out of v1, listed so nobody waits for them:

- **No rekeying.** A connection is limited to 2^64 frames per direction,
  then must be closed and reopened (which consumes a new QKD block).
- **One cipher suite.** ML-KEM-768, HKDF-SHA256, ChaCha20-Poly1305. The
  version byte in HELLO is where negotiation would go.
- **No real QKD driver.** The pool is a file the link's post-processing
  writes. Hooking a live `qkd-rx` sifted-key output into `KeyPool` is the
  natural next step.
- **Blocking I/O only.** The handshake is sans-I/O, so an asyncio transport is
  a small addition.
- **Unix only.** Pool locking uses `fcntl.flock`; do not place pool files on
  NFS.
- **Not audited.** The protocol design follows standard constructions (hybrid
  HKDF combiner, transcript-bound MACs, counter-nonce AEAD), and the primitives
  come from `cryptography`, but this code has not had independent review.

## References

- FIPS 203, *Module-Lattice-Based Key-Encapsulation Mechanism Standard* (ML-KEM)
- RFC 5869, *HMAC-based Extract-and-Expand Key Derivation Function (HKDF)*
- RFC 8439, *ChaCha20 and Poly1305 for IETF Protocols*
- Bennett and Brassard, *Quantum cryptography: Public key distribution and coin tossing* (BB84), 1984
- ETSI GS QKD 014, *Protocol and data format of REST-based key delivery API* (the kind of interface a production pool loader would consume)

## License

MIT, see [LICENSE](LICENSE).
