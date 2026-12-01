# QKRQLS build plan

Each phase ends with its own tests passing (`python3 -m pytest`). Spec:
[protocol.md](protocol.md).

| Phase | Deliverable | Files | Done when |
|---|---|---|---|
| 1 | QKD key pool + key schedule | `qkrqls/qkd.py`, `qkrqls/keysched.py` | pool take-once semantics tested; Derive is deterministic, direction keys differ, any changed input changes every key |
| 2 | Handshake | `qkrqls/handshake.py` | Initiator and Responder driven by hand over an in-memory pipe agree on keys; tampered ACCEPT/FINISH, wrong QKD key, and reused key id all abort |
| 3 | Record layer | `qkrqls/record.py` | seal/open round-trips, sequence counters advance, reordered or modified frames fail to open |
| 4 | Transport + demo | `qkrqls/session.py`, `demo.py` | `SecureSocket` over TCP runs the handshake and exchanges data between two threads; demo prints an echoed message |
| 5 | CLI + network test environment | `qkrqls/__main__.py`, `nettest/proxy.py`, `tests/test_network.py` | Separate server and client processes transfer files through a MITM proxy; tampering, cuts, concurrency, and pool exhaustion all behave per spec |

Out of scope for v1 (named so nobody waits for them): rekeying, multiple
cipher suites, a real QKD link driver (pool is loaded from a file the link
writes), async I/O. Fragmentation above the frame size is done by the file
transfer CLI, not by the record layer.
