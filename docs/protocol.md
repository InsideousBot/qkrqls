# QKRQLS v1 protocol

QKRQLS: Quantum-Key-Reinforced Quantum-resistant Lattice Scheme. A two-party
authenticated secure channel whose session keys come from **two independent
secrets**: a one-time key block delivered by a QKD link (such as the BB84
receiver in `qkd-rx`) and an ML-KEM-768 shared secret. Breaking the channel
needs both the QKD layer and the lattice KEM to fail.

## Parties and prerequisites

- **Initiator (I)** opens the connection; **Responder (R)** accepts it.
- Both hold the same **QKD key pool**: a set of `(key_id, 32-byte key)` entries
  produced by the QKD link. A key block is consumed by exactly one handshake
  and never reused, by either side, whether the handshake succeeds or not.
  Consumption is durable: each end rewrites its pool file under a lock before
  the block is used, so a crash or a concurrent connection cannot reuse it.
- No certificates or signatures. Possession of the QKD key block is the
  authentication: QKD already requires an authenticated classical channel, and
  the same pre-shared secret is used here.

## Primitives

| Role | Primitive |
|---|---|
| KEM | ML-KEM-768 (FIPS 203), pk 1184 B, ct 1088 B, ss 32 B |
| KDF | HKDF-SHA256 (RFC 5869) |
| MAC | HMAC-SHA256 |
| AEAD | ChaCha20-Poly1305 (RFC 8439), 12-byte nonce, 16-byte tag |
| Hash | SHA-256 |

## Wire format

Every message is `type(1) || length(2, big-endian) || body`. Length covers the
body only. Field sizes are fixed, so bodies are concatenations.

| Type | Name | Direction | Body |
|---|---|---|---|
| 0x01 | HELLO | I → R | `version(1)=0x01 ‖ key_id(8) ‖ nonce_i(32) ‖ kem_pk(1184)` |
| 0x02 | ACCEPT | R → I | `nonce_r(32) ‖ kem_ct(1088) ‖ tag_r(32)` |
| 0x03 | FINISH | I → R | `tag_i(32)` |
| 0x10 | DATA | both | `ciphertext ‖ aead_tag(16)` |
| 0x7f | ALERT | both | `code(1)` |

## Handshake

```
I                                           R
  pool.take(key_id) -> k_qkd
  (kem_sk, kem_pk) = ML-KEM.KeyGen()
  nonce_i = random(32)
  ------------- HELLO ---------------------->
                                              k_qkd = pool.take(key_id)   (unknown id -> ALERT 0x01)
                                              (ss, ct) = ML-KEM.Encaps(kem_pk)
                                              nonce_r = random(32)
                                              th = SHA256(HELLO ‖ ACCEPT_without_tag)
                                              keys = Derive(k_qkd, ss, nonce_i, nonce_r, th)
                                              tag_r = HMAC(k_auth, "responder")
  <------------ ACCEPT ----------------------
  ss = ML-KEM.Decaps(kem_sk, ct)
  th, keys as above
  verify tag_r              (mismatch -> ALERT 0x02, abort)
  tag_i = HMAC(k_auth, "initiator")
  ------------- FINISH --------------------->
                                              verify tag_i   (mismatch -> ALERT 0x02, abort)
  DATA frames may now flow in both directions.
```

`HELLO` and `ACCEPT` in the transcript hash are the full framed messages
(type, length, body), with the 32-byte `tag_r` stripped from ACCEPT.

## Key schedule

```
salt = nonce_i ‖ nonce_r
ikm  = k_qkd ‖ ss                      (64 bytes; both secrets, fixed order)
prk  = HKDF-Extract(salt, ikm)
k_auth = HKDF-Expand(prk, "QKRQLS v1 auth" ‖ th, 32)
k_i2r  = HKDF-Expand(prk, "QKRQLS v1 i2r"  ‖ th, 32)
k_r2i  = HKDF-Expand(prk, "QKRQLS v1 r2i"  ‖ th, 32)
```

Because `th` covers both nonces, the KEM public key and ciphertext, and the
QKD key id, the MAC tags authenticate the whole handshake. A party that lacks
either `k_qkd` or `ss` cannot produce a valid tag.

## Record layer

- One AEAD key and one 64-bit sequence counter per direction, starting at 0.
- Nonce = `0x00000000 ‖ seq(8, big-endian)`.
- AAD = the 3-byte frame header (`0x10 ‖ length`).
- A failed AEAD open closes the connection. The counter never wraps: after
  2^64 - 1 frames the sender must close.
- Maximum plaintext per frame: 65535 - 16 bytes. Larger application messages
  are split by the sender and reassembled by the application.

## Security notes

- **Hybrid secrecy.** `ikm` concatenates both secrets before extraction, so the
  derived keys are pseudorandom if either input is.
- **Replay.** Nonces and single-use QKD blocks make each transcript unique;
  replaying HELLO fails at the responder because `key_id` is already consumed.
- **Key consumption on bad HELLO.** A forged HELLO with a valid `key_id` burns
  that block on the responder side (denial of service, not a break). The QKD
  link replenishes the pool.
- **Forward secrecy.** The KEM keypair is ephemeral and the QKD block is
  deleted after use, so recorded traffic cannot be decrypted later.
