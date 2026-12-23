# Security fixes — 2026-12-23 advisories

This document records the fixes for the four advisories reported on
2026-12-22 (GHSA-4qr5-m36v-8w6w, GHSA-9hp5-fvq2-g4wm, GHSA-qxc5-mcj7-wpwv,
GHSA-qqpf-8qpw-g4q9). All behavior changes are either non-consensus P2P/node
ingress validation or gated behind a height activation so historical replay is
unchanged until the gate is armed.

## GHSA-4qr5-m36v-8w6w — TCP Neighbors discovery-table poisoning

**Issue.** The TCP discovery handler accepted `MsgTypeNeighbors` from any peer
without an outstanding `FindNode` request and inserted bare (unsigned) node
records. `Table.addNodeInternal` matched an existing node ID before its
quarantine check and replaced the stored IP/port with the supplied endpoint,
allowing one peer to repoint honest node entries and persist the poisoned
table.

**Fix.**

- `p2p/host.go` records an outstanding `FindNode` request per peer when a
  lookup is sent (`recordPendingFindNode`, 30s TTL). `handleNeighbors` now
  consumes that request and drops unsolicited or duplicate responses.
- `p2p/discover/table.go` only permits an existing bucket/replacement entry's
  endpoint to change when the incoming node carries a signed ENR validated by
  `ValidateNodeID` (or in `skipIDValidation` scale-test mode). Bare
  ENR-less candidates (including endpoint-proved ones) may refresh an identical
  endpoint but can never repoint a known node ID. New ENR-less nodes remain
  quarantined until endpoint proof as before.
- Cert-rotation reconnects now retain and enforce the authenticated expected
  peer ID instead of dialing through identity-blind `Host.Connect`.

Regression tests: `p2p/discover/ghsa_neighbors_test.go`,
`p2p/ghsa_neighbors_test.go`.

## GHSA-9hp5-fvq2-g4wm — Unsigned BlockResp suppresses block production

**Issue.** `MsgTypeBlockResp` was not covered by payload signature
verification, its validator only checked size, and `handleBaseProtocol`
enqueued every contained block onto `blockCh`. `node.blockProcessingLoop`
accepted zero `ChainID` and called `NotifyIncomingBlock` (setting
`highestKnown` and the syncing flag that gates block production) before any
signature validation, so a connected peer could send an unsigned fake block to
stall production.

**Fix.**

- `p2p/message_validator.go`: `BlockResponseValidator` decodes the response
  and enforces per-entry bounds; `VerifyBlockPayload` reuses the configured
  payload-level Dilithium3 block verifier.
- `p2p/host.go`: every block inside `BlockResp` is verified before it can be
  written to `blockCh`; invalid entries are dropped.
- `node/node.go`: `validateIncomingP2PBlock` requires a non-zero matching
  `ChainID` and a valid proposer signature (via `blockValidator`) for every
  non-genesis network block before the sync buffer or `NotifyIncomingBlock`
  path is reached. Missing validator configuration fails closed.

Regression tests: `p2p/ghsa_blockresp_test.go`,
`node/ghsa_incoming_block_test.go`.

## GHSA-qxc5-mcj7-wpwv — SSTORE-clear refund accounting

**Issue.** `opSStore` credited the clear refund before `Consume`/`SetState`;
the interpreter applied a per-frame `FinalUsed()` cap even on reverted or
out-of-gas frames; call opcodes returned `callGas - result.GasUsed` (including
sub-frame refunds) before checking error/revert status; and repeated
`0 -> X -> 0` cycles on the same dirty slot re-credited the refund each time.

**Fix (height-gated).**

A new `qvm.Interpreter` / `Executor` setting and node config field:

```json
"qvmRefundFixActivationHeight": <height>
```

- `0` / unset keeps the historical accounting for all blocks (replay-safe).
- At and after the configured height (identical on every node), the QVM uses a
  transaction-wide raw refund tracker shared across call frames:
  - Credits are applied only after `Consume` and `SetState` succeed.
  - Each slot's clear claim is tracked relative to its committed value, so one
    slot can contribute at most one clear refund regardless of repeated
    clear/re-set cycles.
  - Each frame snapshots the tracker; failed/reverted frames and failed
    CREATE/CREATE2 deployments roll it back.
  - Call opcodes only return genuinely unused gross gas; exceptional halts
    consume the full frame allocation and refunds are never spendable inside
    a sub-call.
  - The 1/5 cap is applied once at the top-level result for surviving work.
  - The JIT path falls back to the interpreter while the fix is active so both
    engines cannot diverge.
- The gate is wired through block production, sync/validation, node replay and
  the tx executor (`node/config.go`, `node/block_producer.go`,
  `node/syncer.go`, `node/node.go`, `txpool/executor.go`).

Regression tests: `qvm/ghsa_sstore_refund_test.go`.

## GHSA-qqpf-8qpw-g4q9 — SDK constructors (duplicate) and residual BIP/Java issues

**Status.** The Python/Rust/Java/C++ secp256k1 account constructors were
already fail-closed before this report (duplicate of the earlier
GHSA-v9h2-qqm5-492v / GHSA-8p53-mgv2-jvj9 reports). The residual issues
raised in this report were still present and are fixed here:

- C++ `BIP39::mnemonicToSeed` and every `BIP32` derivation/key-extraction
  entry point now throw a static fail-closed error instead of deriving
  secp256k1 key material; BIP-39 phrase generation, validation and entropy
  conversion remain available. Header docs and README updated.
- Java `Account.java` no longer imports or exposes the nonexistent
  `Dilithium3` / `Dilithium3Signature` classes/methods, so the SDK source
  compiles as shipped. README no longer presents unreachable signing flows.
- Python `quantaureum/__init__.py` docstring no longer shows a removed
  `Wallet.create_random()` flow.
- `sdks/DERIVATION.md`, `sdks/cpp-sdk/README.md` and
  `sdks/java-sdk/README.md` updated accordingly.

Regression coverage: `sdks/cpp-sdk/tests/test_account_mnemonic_fail_closed.cpp`
extended for BIP-39/BIP-32 fail-closed entry points.
