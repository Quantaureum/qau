# Full security audit run-2 fixes (2026-12-22)

Source audit run-2 was executed against commit `7c6ddc9` (branch
`fix/ghsa-r9-20261222`). The full structured report, coverage ledger,
needs-validation list and evidence live outside the repository under
`security-audit-skill/qau/run-2`. This document summarizes the source fixes
applied in the local `fix/audit-run2-20261222` worktree.

## Consensus, staking and contracts

- **R9 header finality guard**: parent-relative jump/decrease bounds were
  removed from `HeaderFinalityCheckpointsValidForHeader`. Post-activation
  header finality values are never adopted (`adoptHeaderFinality` returns
  false), and per-node local QPOS checkpoints legitimately differ after a
  restart; parent-relative bounds rejected honest headers and stalled the
  chain during the rollout. Validation now enforces only structural bounds
  (`justifiedEpoch < headerEpoch`, `finalizedEpoch <= justifiedEpoch`).
- **stQAU `extractForStaking`**: the liquid-backing gate now computes
  `SELFBALANCE - totalQueued` directly and reverts when `totalQueued >
  SELFBALANCE` (the previous effective-backing minus outstanding subtraction
  wrapped modulo 2^256). Slot 9/11 accounting updates moved before the external
  owner CALL (CEI) to prevent reentrant repayment from leaving phantom
  `extractedOutstanding`. `contracts/qasm/stqau.hex` was reassembled.
- **QSwap router ABI**: deadline-bearing mutators now use the correct Keccak
  selectors: `addLiquidity(uint256,uint256)` `0x9cd441da`,
  `removeLiquidity(uint256,uint256)` `0x9d7de6b3`,
  `swapExactQauForToken(uint256,uint256)` `0x37c689b3`,
  `swapTokenForQau(uint256,uint256,uint256)` `0x60654f00`. The previous
  dispatcher kept legacy selectors while reading a deadline word, making all
  mutating router calls revert for standard ABI clients. `qswap_router.hex`,
  docs, tests and seed/smoke helpers were updated.
- **Permanent-slash withdraw gate**: `MarkValidatorSlashedByAddress` records a
  permanent slash by address even when the validator has already left the
  active set; `txpool`/replay lookups are height-aware so a historical
  pre-slash withdrawal is not rejected during boot replay.

## P2P, snap sync and networking

- **GossipSub**: unjoined topic messages are dropped before validator/payload
  signature verification; zero-ID IHAVE entries now consume the per-peer IHAVE
  budget; per-peer scored topics are capped at 64; disconnected peers are
  removed from the scorer and stale scores are swept on heartbeat.
- **Snap sync**: storage pages are staged per account and imported only on the
  final page followed by `VerifyImportedStorage` (a MoreComing page followed by
  silence no longer persists unverified storage). `DecodeSnapStorageResponse`
  rejects impossible entry counts before preallocating, account buffering has a
  256 MiB cumulative byte cap, and state responses must match the target height.

## QVM and account abstraction

- **EntryPoint address**: `EntryPointAddressHex` is now a valid 40-hex-digit
  non-zero address with fail-fast initialization; `HandleOps` requires the
  bundle entry point to match.
- **EntryPoint InitCode**: codeless senders are rejected unless InitCode leaves
  code at `uo.Sender`; InitCode gas is included in total gas; simulation runs
  the same InitCode path inside its snapshot.
- **Jump-destination cache**: bounded by estimated retained bytes (32 MiB) in
  addition to the 4096-entry cap, with oversized single entries not cached.

## RPC, txpool, rollup, wallet and CLI

- **RPC HMAC replay**: nonce expiry tracks the signed timestamp's freshness
  window (`ts + 6m`) instead of a fixed 6-minute first-seen age, preventing
  replay of captured future-stamped requests while still fresh.
- **DeFi `qau_removeLiquidity`**: optional slippage bounds are parsed from the
  documented indices 3 and 4 for 8-argument calls and bound into the signature.
- **Config**: `allowLegacyDefiSignatures=true` is rejected on mainnet/production
  networks.
- **Bundler**: per-sender and global validation budgets are reserved atomically
  so a sender at its sub-cap cannot consume the global budget.
- **Rollup fraud prover**: verification runs without holding `fp.mu`, removing
  the ABBA deadlock with `BatchManager` finalization/challenge; the engine now
  propagates the transaction signature verifier and ChainID enforcement into
  `StateManager` so batch execution and fraud-proof re-simulation verify
  transaction authorization.
- **QTD DKG**: verification vectors cover every 31-byte share chunk (below the
  BLS12-381 field order) instead of only `threshold` 32-bit words; verifiers
  require exact full coverage; decoder vector-count bound raised to 512.
- **Distributed TSS**: round-1 broadcast W is checked against the stored
  commitment in both arrival orders.
- **Dilithium3 v1**: threshold-5 missing-response detection uses
  `signer.fullMask` instead of hardcoded `0xF`.
- **Key tooling**: `keyexportgate.Mainnet` parses declared chain IDs and only
  allows known non-mainnet IDs 1333/1669 (malformed/unknown values fail closed);
  `stakeall` no longer accepts the keystore password in argv (env, TTY prompt or
  piped stdin; password slice zeroized).

## Open findings requiring coordinated consensus / rollup work

The audit also confirmed source findings left open in this patch: the epoch
census proposer table is not authenticated against elected proposers;
session-key rotation/revocation is not enforced for block proposal signatures;
epoch penalty collection mutates shared QPOS stake outside StateDB rollback;
and rollup fraud-proof verification still conflates deterministic batch
execution failure with an invalid proof (tracked in NEEDS-VALIDATION.md). Deployment-dependent activation/config checks and CI deploy-workflow
controls are tracked in the external `NEEDS-VALIDATION.md`.
