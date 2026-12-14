# Quantaureum Key and Address Derivation Specification

Status: normative for all SDKs in this repository.
Tracking issue: GHSA-v5c2-h66v-2mw4 ("One mnemonic, four different addresses
across the official SDKs — funds sent to secp addresses are unspendable").

## 1. The single canonical derivation

Every Quantaureum account derived from a BIP-39 mnemonic MUST be derived with
exactly the following algorithm. There are no alternative schemes, no
"Ethereum-compatible mode", and no other coin types.

```text
path      = m/44'/1668'/0'/0/{index}      (coin type 1668 is mandatory)
ikm       = LE32(len(mnemonic)) || mnemonic || LE32(len(path)) || path
salt      = "quantaureum-dilithium3"       (append password bytes only for
                                            the password-variant constructor)
info      = "dilithium3-seed-v1"
material  = HKDF-SHA256(ikm, salt, info)   (>= 32 bytes of output)
seed      = material[:32]                  (circl mode3 SeedSize)
keypair   = Dilithium3.NewKeyFromSeed(seed)   (CRYSTALS-Dilithium3, round-3)
pubkey    = 1952 bytes
address   = SHA3-256(pubkey)[12:32]        (last 20 bytes, lowercase hex,
                                            "0x" + 40 hex chars)
```

Notes:

- The HKDF input keying material is the **raw mnemonic bytes** (the UTF-8
  phrase as written, trimmed), NOT the BIP-39 PBKDF2 seed. Passing the
  BIP-39 seed instead silently produces a different (unspendable) key.
- String-level APIs trim the phrase before use (Go `strings.TrimSpace`,
  TypeScript `mnemonic.trim()`). Bytes-level APIs (e.g. the TypeScript
  `generateKeyPairFromMnemonicBytes`) do NOT trim: callers must pass the
  exact trimmed mnemonic bytes, or the derived key will differ from the
  string-level result.
- Known cross-SDK parsing fork (deliberate, fail-closed): the TypeScript
  coin-type gate accepts digits-only coin segments, so it rejects inputs
  that Go's `fmt.Sscanf("%d")` happens to accept (trailing garbage such as
  `1668abc`, or whitespace such as ` 1668`; signed inputs such as `+1668`
  are rejected by both sides). Keys derived through the Go SDK on such
  non-canonical garbage/whitespace paths are therefore not recoverable
  through the TypeScript SDK. Canonical paths (plain digits, coin type
  1668) behave identically on both sides.
- The 4-byte length prefixes are little-endian and domain-separate the
  mnemonic from the path.
- When a password is used with the password-variant constructor, the
  password bytes are appended to the salt; with an empty password the
  derivation is byte-identical to the no-password path.
- HKDF-SHA256 output is a stream: the first 32 bytes are the Dilithium3
  generation seed regardless of the total requested length. Reference
  implementations request 8160 bytes (the RFC 5869 maximum) and feed them
  to `mode3.GenerateKey` as deterministic randomness; `circl` consumes the
  first 32 bytes as the seed, which is exactly what the TypeScript
  implementation passes to `dilithium3_keypair_from_seed`. The two are
  byte-identical.

## 2. Reference implementations (compliant)

The Go SDK is the reference implementation. The TypeScript SDK is the second
compliant implementation and is pinned to the same cross-SDK test vectors.

| Implementation | Location | Evidence |
|---|---|---|
| Node offline tool | `cmd/mnemonic2key/main.go` | same HKDF construction, path validation, coin type 1668 |
| Go SDK | `sdks/go-sdk/accounts/mnemonic.go` | path constant `:22`; raw-mnemonic HKDF `:119-143`, `:259-304` |
| TypeScript SDK | `sdks/ts-sdk/src/quantum-crypto/dilithium3.ts` | path `:65`; coin-type 1668 gate (Go parity, digits-only; deliberate strictness fork documented above) `:68-114`, enforced `:161` and on the public HKDF primitive `:185`; real BIP-39 validation `:155`; HKDF seed `:177-214`; address `:256-265` |
| Cross-SDK vectors (Go) | `sdks/go-sdk/accounts/mnemonic_vectors_test.go` | 3 pinned vectors, public test mnemonic |
| Cross-SDK vectors (TS) | `sdks/ts-sdk/src/quantum-crypto/dilithium3.vectors.test.ts` | asserts the same seeds and addresses |

Node-side address rule (read-only reference): the node derives every account
address as the last 20 bytes of SHA3-256 over a 1952-byte Dilithium3 public
key (`types/types.go:171-186`, `AddressFromPublicKeyE`), and transaction
signature verification only accepts Dilithium3 public keys
(`crypto/generate.go:765-810`, `PublicKeyFromBytes`). A spend from address A
is only valid when A = SHA3-256(1952-byte Dilithium3 pubkey)[12:32] for the
signing key.

## 3. Cross-SDK test vectors

All vectors use the public BIP-39 test mnemonic (safe to publish, carries no
funds):

```text
abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about
```

| index | path | Dilithium3 seed (hex, 32 bytes) | address |
|---|---|---|---|
| 0 | `m/44'/1668'/0'/0/0` | `85f518b996d0d439e105ec2b303ad1cc6584cfd6cb6996fbe0721208abdf0de3` | `0x30466ffd5365f76161af88c50e92d1aa8e85a8c0` |
| 1 | `m/44'/1668'/0'/0/1` | `8d8ef5c213927035574ad2e2f1a3c9aa283276e1508af3fcb21e5a4361960346` | `0x805924969bacf0cb4cf64c1c31f513af9b364746` |
| 2 | `m/44'/1668'/0'/0/2` | `43d5f9c52b23379c12170115819bb99c6ee890f97e6c70a7e27f8177694f644f` | `0x416e1d5fea0bd5a5b957693be358e36f214db7c0` |

An SDK either reproduces these vectors byte-for-byte, or it must not offer
mnemonic-based key derivation at all (fail closed).

## 4. SDK compliance status

| SDK | Mnemonic derivation | Status |
|---|---|---|
| Go | canonical (Dilithium3 + HKDF, coin type 1668) | compliant (reference) |
| TypeScript | canonical (same vectors) | compliant |
| Python | removed | fail-closed: `Wallet.from_mnemonic` always raises `ValidationError` (`sdks/python-sdk/quantaureum/signers/wallet.py`) |
| Rust | removed | fail-closed: `accounts::mnemonic::from_mnemonic` always returns `Error::MnemonicNotSupported` (`sdks/rust-sdk/src/accounts/mnemonic.rs`, `src/error.rs`) |
| Java | removed | fail-closed: `Account.fromMnemonic(...)` and `MnemonicUtils.derivePrivateKey(...)` always throw `UnsupportedOperationException` (`sdks/java-sdk/src/main/java/com/quantaureum/sdk/accounts/`) |
| C++ | removed | fail-closed: `Account::fromMnemonic(...)` always throws `std::runtime_error` (`sdks/cpp-sdk/src/account.cpp`) |

The fail-closed methods exist purely for API compatibility: they accept their
old parameters and always fail with a static message that names the canonical
derivation and the migration path (derive with the Go SDK or
`cmd/mnemonic2key`, then import the resulting key). They never echo the
mnemonic back in error text.

## 5. Historical deviations (why this document exists)

Before the fail-closed fix, the four secp256k1-based SDKs each derived a
DIFFERENT Ethereum-style account from the same mnemonic:

| SDK | Historical (broken) scheme | Result |
|---|---|---|
| Rust | k256 secp256k1, standard BIP-32 (compressed pubkeys), path `m/44'/60'`, address = keccak256(X \|\| Y)[12:] | address family 1 |
| Python | secp256k1, NON-standard BIP-32 (64-byte uncompressed pubkeys as chain input), address = keccak256, EIP-55 checksum form | address family 2 (different private keys from Rust) |
| C++ | secp256k1, address = keccak256(0x04 \|\| X \|\| Y)[12:] | address family 3 (same keys as Rust, different address) |
| Java | secp256k1 via BouncyCastle/web3j, BIP-32 path `m/44'/60'` | address family 1-adjacent (Ethereum-style) |

The Go and TypeScript SDKs always derived the canonical Dilithium3 address.
One mnemonic therefore produced at least four different addresses depending
on which official SDK a user picked.

### Why secp-derived addresses are permanently unspendable

The node only ever accepts Dilithium3 signatures, and binds each spend to
`From = SHA3-256(Dilithium3 pubkey)[12:32]`. A keccak256-derived 20-byte
address has no corresponding Dilithium3 secret key (inverting the address to
a lattice key is computationally infeasible), so no valid transaction can
ever be constructed from it. Funds sent to such an address are **lost**;
there is no recovery path, neither client-side nor node-side.

## 6. Guidance for SDK implementers

1. If you implement mnemonic derivation, implement the algorithm in section 1
   exactly and pin the vectors in section 3 in your test suite.
2. If you cannot implement Dilithium3 (e.g. a secp256k1-only SDK), do NOT
   derive any key from a mnemonic. Fail closed with a static message pointing
   at the Go SDK / `cmd/mnemonic2key` and key import, and add a regression
   test asserting the failure.
3. Mnemonic phrase generation and validation (BIP-39) MAY remain supported —
   only mnemonic-to-key DERIVATION is fail-closed in non-canonical SDKs.
4. Never echo mnemonic material in errors, logs, or exception text.
5. Deriving with a non-1668 coin type is a security bug, not a feature: it
   can leak key material across chains.

## 7. Known limitation (node-side)

The node cannot distinguish a keccak-derived address from any other address:
both are plain 20-byte values, and the chain stores no derivation metadata.
The node therefore cannot warn at transfer time that a recipient address was
produced by a retired secp-based SDK. Mitigation lives entirely in client
tooling: the fail-closed SDKs above, this document, and the SDK README
warnings. An address that has never been associated with a Dilithium3
public key on chain should be treated with suspicion by wallets and block
explorers, but that is a UI-level heuristic, not a protocol guarantee.
