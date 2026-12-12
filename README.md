# crypto-asm

Verified Lean 4 crypto layer of the asm family: M2a (SHA-256/512, HMAC, HKDF),
M2b generic pieces (AES-128, GHASH, GCM), M2c (X25519, Ed25519, P-256,
secp256k1, RSA verification, DER/ASN.1, certificate structure and time), the
libp2p canonical public-key/Peer-ID protobuf codecs, and their frozen RV64 ASM
leaves with the accompanying full-input and differential proofs.

## Layout

| Path | Contents |
| --- | --- |
| `lean/CryptoAsm/` | Executable specs (`Spec/{Crypto,Identity}`), proof assets (`Refinement`), probe/proof-test modules (`Tests`) |
| `asm/rv64/CryptoAsm/Asm/` | LeanAsm-based ASM leaves for the crypto routines, DER/ASN.1 and identity codecs |
| `asm/x86-64/` | Kraken-verified x86-64 track (first family application target; placeholder until the leaf port unit) |
| `platform/` | Host adapter glue (deferred unit) |
| `tests/` | Python differential harnesses per area |
| `bench/` | Instruction-count and resource measurements (deferred unit) |

## Dependencies

| Dependency | Pin |
| --- | --- |
| Lean toolchain | `leanprover/lean4:v4.35.0` |
| [codec-asm](https://github.com/NyxFoundation/codec-asm) | `6f6ca3a505e970926cb12ac6b387b20e806435f7` (M1 codecs, frozen RV64 base, encode helpers) |
| [Kraken](https://github.com/AeneasVerif/kraken) | `58b530af382b0739e72531ff0a153f284b792873` (family pin, goldilocks-asm pattern) |

TLS label expansion (M2b QUIC-side pieces) belongs to quic-asm per the family
ruling; the tls-label test coverage rides in quic-asm (`Tests.HashCrypto.ProofAudit`,
`Tests.HashCrypto` label cases). Provenance: assets extracted from
[NyxFoundation/p2p-asm](https://github.com/NyxFoundation/p2p-asm) (see `LICENSES/`).
Family standard: [verity@d67f082/docs/asm-standard/ARCHITECTURE.md](https://github.com/NyxFoundation/verity/blob/d67f082ae2f85d1c557bab1e9ed39f13aea9a5f7/docs/asm-standard/ARCHITECTURE.md).

## Build

```sh
lake build
lake exe crypto-asm-tests
lake exe crypto-asm-kraken-smoke
lake env lean lean/CryptoAsm/Tests/Axioms.lean
```
