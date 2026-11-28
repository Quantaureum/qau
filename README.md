# Quantaureum (QAU)

Quantaureum is a post-quantum Layer 1 blockchain written in Go. It is an independent, maintainer-led project. Read the "Network status" section before integrating.

## Network status

| Network | Chain ID | Status |
|---|---|---|
| Mainnet | 1668 | Running, maintainer-operated validators only. No public staking, no exchange listing, no independent validators. Not a public launch. |
| Testnet | 1669 | Not currently running: the RPC, explorer and faucet endpoints are all offline (HTTP 502 / connection timeout as of 2026-11-28). Do not rely on it for integration until this row says Open. |

Mainnet parameters exist in code and the maintainer runs nodes against them to validate sync and state-root behaviour. That is not a launch. A public mainnet launch will be announced in this README, in Releases, and on the website at the same time, with a block explorer and a validator list.

## What is implemented

- Consensus: QPOS (proof of stake with locked validator stake and auto-compounding rewards) with QTD / GM-QTD committee-signed finality
- Signatures: Dilithium3 / ML-DSA-65 (NIST FIPS 204) via cloudflare/circl
- Key encapsulation: Kyber768 / ML-KEM-768 (NIST FIPS 203)
- No ECDSA, no classical fallback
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
- docs/: network and mechanism documentation; historical and draft semantics are preserved and marked as such

## Governance

Maintainer-led review. There is no foundation, council, DAO or token-holder vote over this repository. See GOVERNANCE.md. Any governance structure described on the website is a proposal, not something that exists today.

## Token

QAU is the native token. It is not pegged to any fiat currency or commodity. There are no gold reserves, vaults, insurance arrangements, physical redemption rights or reserve audits. Total supply and genesis allocation are documented in docs/TOKEN_ECONOMICS.md.

## Security

Report vulnerabilities to security@quantaureum.com. See SECURITY.md for scope, response targets and the bounty policy.

## License

Apache License 2.0. See LICENSE.
