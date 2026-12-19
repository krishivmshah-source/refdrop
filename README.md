# refdrop

`refdrop` is an experiment in exchanging small encrypted configuration blobs across isolated peers using rotating Git refs or DNS `TXT` records, written in pure Rust (`std` only).

## How it works

1. **Rendezvous naming (`src/crypto.rs`)**: Peers sharing a pre-shared key compute `HMAC-SHA256(psk, epoch_slot)` to derive a short-lived Git ref (`refs/drops/e<slot>/<tag>`) or DNS query name (`s<idx>.<tag>.drop.mesh`).
2. **Envelope encryption (`src/crypto.rs`)**: Payloads are encrypted with RFC 8439 ChaCha20 and authenticated with HMAC-SHA256 using keys derived via RFC 5869 HKDF-SHA256. SHA-256, HKDF, and ChaCha20 are implemented directly in `src/crypto.rs` and checked against NIST/RFC test vectors.
3. **XOR peeling erasure code (`src/erasure.rs`)**: Ciphertext is split into `K` fixed-size data shards plus pairwise, even/odd, modulo-3, and global XOR parity shards. On receipt, a peeling decoder repeatedly resolves degree-1 equations to recover lost shards.
4. **Wire framing (`src/wire.rs`)**: Encodes shards either as RFC 1035 binary DNS response packets (`TYPE=16 TXT`) or Git loose blob objects (`blob <len>\0...`).

## Packet-loss simulation

`cargo run --release -- simulate-loss` runs 2,000 random drop trials per loss rate across 17 shards:

| UDP packet loss | Recovery rate |
| :--- | ---: |
| 10% | 99.95% |
| 20% | 97.90% |
| 30% | 90.95% |
| 35% | 82.85% |

## Usage

```bash
cargo test --release
cargo run --release -- all
```

## License

MIT
