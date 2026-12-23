# Quantaureum (QAU)

Quantaureum is a post-quantum Layer 1 blockchain written in Go. It is an independent, maintainer-led project. Read the "Network status" section before integrating.

## Network status

| Network | Chain ID | Status |
|---|---|---|
| Mainnet | 1668 | Running. Six validator nodes, held by early supporters and operated by the team; independent validator onboarding is not open yet. No public staking, no exchange listing. |
| Testnet | 1669 | Running again since 2026-12-12 with three operator-run validators; the public RPC at https://testnet-rpc.quantaureum.com is serving. |

Mainnet is live and running publicly: the block explorer at https://quantaureum.com/explorer/ shows live blocks, and the genesis block is dated 2026-09-07 21:20 UTC. Major network announcements will be made in this README, in Releases, and on the website at the same time.

## What is implemented

- Consensus: QPOS (proof of stake with locked validator stake and auto-compounding rewards). Blocks and votes are signed individually with Dilithium3 by each validator and finalized by a stake-weighted quorum; an opt-in, experimental seal path can add a single Dilithium3 signature under a threshold group key, produced by an in-house multi-party protocol that has not been independently audited
- Signatures: CRYSTALS-Dilithium3 (round-3 parameter set, implemented with cloudflare/circl), a lattice-based signature scheme built on the Module-LWE and Module-SIS problems. The round-3 wire format is not the FIPS 204 ML-DSA-65 format and is not interoperable with it (3,293-byte vs 3,309-byte signatures)
- Node-to-node channels use CRYSTALS-Kyber768 (round-3 CRYSTALS-Kyber, implemented with circl) — same wire sizes as FIPS 203 ML-KEM-768, but a different shared-secret derivation, and the two are not interoperable
- Protocol-level authorization accepts no ECDSA, BLS or Ed25519 signature for transactions, blocks, votes or checkpoints. Classical cryptography is not absent from the codebase: the contract layer exposes secp256k1 ecrecover and bn256 precompiles, and RPC endpoints can be served over standard TLS
- Account derivation from mnemonics has one canonical scheme: Dilithium3 keys from HKDF-SHA256 over the raw mnemonic at `m/44'/1668'/0'/0/0`, address = last 20 bytes of SHA3-256 over the 1952-byte public key. Addresses derived by Ethereum-style keccak schemes cannot be spent from on this chain. See sdks/DERIVATION.md for the normative specification and SDK compliance status
- Contract path: QASM / QVM is the only supported contract path

## What is not usable yet

These surfaces exist in code but are not live. Do not integrate against them until the note is removed.

- Account abstraction (ERC-4337): eth_* and qau_* user-operation methods are registered and the Bundler is tested, but nothing consumes bundles on chain. eth_sendUserOperation and qau_sendUserOperation refuse submissions with an explicit error.
- evm_snapshot / evm_revert: registered, not implemented. Calls fail with an explicit error (-32603).
- Snap sync: stub. Use full sync.
- EVM compatibility layer: disabled. Solidity deployments are rejected at the RPC boundary. See docs/EVM-COMPATIBILITY.md.

## About the Solidity files in this repository

The repository contains Solidity sources under contracts/ and evmcompat/. They are retained for three reasons: reference ABIs for the bridge and rollup anchoring, test fixtures for the disabled EVM compatibility layer, and historical context. None of them can be deployed on testnet or mainnet. They are not part of the supported contract path and are not covered by SECURITY.md.

## Requirements

- Go 1.26 or newer (see go.mod)

## Build and test

```
go build ./...
go test ./node ./consensus ./p2p
```

## Repository layout

- cmd/, node/, consensus/, p2p/, crypto/, rpc/, qvm/, qzkp/, params/: Go node, consensus, cryptography and chain logic
- benchmark/: benchmark harness
- sdks/: official SDKs. Go and TypeScript implement the canonical mnemonic derivation; Python, Rust, Java and C++ are fail-closed (they refuse to derive mnemonic keys). See sdks/DERIVATION.md
- docs/: network and mechanism documentation; historical and draft semantics are preserved and marked as such

## Governance

Maintainer-led review. There is no foundation, council, DAO or token-holder vote over this repository. See GOVERNANCE.md. Any governance structure described on the website is a proposal, not something that exists today.

## Token

QAU is the native token. It is not pegged to any fiat currency or commodity. There are no gold reserves, vaults, insurance arrangements, physical redemption rights or reserve audits. Total supply and genesis allocation are documented in docs/TOKEN_ECONOMICS.md.

## Security

Report vulnerabilities via GitHub private vulnerability reporting (Security tab → "Report a vulnerability") or by email to security@quantaureum.com. See SECURITY.md for scope, response targets and the bounty policy.

## Contributors

See [CONTRIBUTORS.md](CONTRIBUTORS.md) for the contributor list, including security researchers who reported vulnerabilities through responsible disclosure.

## License

Apache License 2.0. See LICENSE.
