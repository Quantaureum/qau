# Proposer liveness exclusion and slot-boundary readiness (R118, Ethereum model)

> Status: implemented, epoch-gated, off by default. Before enabling on a network, every node must run the same binary and configure the same `proposerLivenessActivationEpoch`.

## 1. Problem

QAU has a 12-second slot clock (`Slot = (timestamp - genesisTime) / 12`, 32 slots per epoch). A slot is not a block: each slot has exactly one designated proposer, elected deterministically per epoch, and a block is only produced if that proposer is online and acting. Block cadence therefore degrades whenever a slot is assigned to someone who does not produce:

1. **Dead validator seats.** The proposer schedule is a deterministic permutation of the *whole* validator set (legacy Fisher-Yates shuffle) or a stake-weighted draw over it (R102). Both keep assigning slots to a validator that is permanently offline. With 1 of 6 seats dead, ~1/6 of all slots are assigned to nobody and produce nothing. Observed cadence on the production mainnet with one dead genesis seat among six: **~18.9 s average block interval, 63.7 % slot coverage** (last 200 blocks), with 33 of 163 assigned slots owned by the dead seat and 17 skipped by live proposers.
2. **Slot-boundary transients.** The remaining skipped slots were live proposers returning early at the slot boundary because `tryProduceBlock` saw a momentary `IsSyncing()`, a not-yet-received first peer status, or `highestKnown > tipHeight` for a block that had been announced but not yet imported. A second contributor: the syncer's `syncing` / `syncActive` flags were raised the instant a peer announced a block (`NotifyIncomingBlock`) but only cleared on the next 5-second `checkSync` tick, so a node that imported the previous slot's block within milliseconds still reported "syncing" for up to 5 seconds — long enough to miss the slot it was elected to produce.

The slot clock must not depend on how many validators exist. If the network is to scale to thousands of validators, a validator that stops attesting must stop being assigned slots, and a proposer that is briefly behind by a block must not lose its slot to bookkeeping lag. The target is **one block per 12-second slot with live validators**, independent of validator count.

## 2. How Ethereum does it

Ethereum's beacon chain solves the same problem with three mechanisms (none of which uses backup proposers):

| Mechanism | Ethereum | Purpose |
|---|---|---|
| Fixed slot clock | 12 s slot, 32-slot epoch | Cadence is a protocol constant, not derived from validator count |
| Single random proposer per slot | RANDAO-seeded shuffle, seed known ~1 epoch ahead | One designated proposer; missed slots are normal, not forks |
| Attestation-based liveness | Validators attest every epoch; inactivity leak penalizes non-attesting validators and eventually ejects them (balance below `EJECTION_BALANCE`, 16 ETH) | A dead validator stops being assigned duty and loses stake; live validators keep proposing |
| Head update clears sync state | A node that has imported the head knows it is at the head immediately | A brief block-propagation race does not cost a slot |
| Stake weighting | Effective balance weights proposer/attester selection (32 ETH cap per validator) | Sybil resistance (R102 on QAU) |
| Fork choice | LMD-GHOST + proposer boost; Casper FFG finality | Reorg safety |

Ethereum can drop a dead validator's duty because the **attestation record is on-chain**: every epoch's participation is committed in the state, so every node derives the same liveness picture without communication. With 500,000 validators a missed slot is expected (~1 %); the 12 s clock holds because duty is spread across live validators, not because dead seats are tolerated.

QAU already has the first three building blocks: fixed 12 s slots, 32-slot epochs, and one VRF-shuffled designated proposer per slot whose identity is cross-verified on every block (`VerifyProposer` / `ValidateProposerEligibility`). It also already commits a per-epoch **attestation census** on-chain: the epoch-boundary block's `Header.Attestations` carries the full list of attestations for the previous epoch (`SerializeAttestationCensus`, R59/R60). That census is the QAU analog of Ethereum's on-chain attestation record, and it is already used to settle epoch rewards deterministically. R118 builds proposer liveness on top of it.

## 3. R118 design

### 3.1 Inactivity exclusion from proposer election (`R118-ETH-LIVENESS`)

**Rule.** From `proposerLivenessActivationEpoch` onward, an active validator is *excluded* from proposer selection for target epoch `E` if it attested in **NONE** of the evidence epochs:

```
evidence epochs = { E - ProposerInactivityEvidenceLag, ..., E - ProposerInactivityEvidenceLag - ProposerInactivityWindowEpochs + 1 }
                = { E - 2, E - 3 }        (lag = 2, window = 2)
```

**Where the evidence comes from.** The census of epoch `X` is embedded in the header of the epoch-boundary block, i.e. the block whose slot is the first slot of epoch `X + 1` (`slot % 32 == 0`). For target epoch `E`, epoch `E - 2`'s census is committed in the first block of epoch `E - 1` — at least one whole epoch before `E` starts — so every node has it in its block store before it must elect anyone for `E`. The node-side resolver (`node/attestation_liveness.go`) walks back from the local tip to that boundary block, deserializes the census and maps `ValidatorIndex` through the same index domain epoch-reward settlement uses (`CanonicalRewardValidators` / `CanonicalLivenessOrder`: address-sorted when the canonical reward order is active for that epoch, live insertion order otherwise).

**Why a two-epoch all-missed window.** A validator that missed a single epoch (restart, transient network fault) keeps proposing: exclusion requires zero attestations across both evidence epochs. A permanently dead validator is excluded from epoch `E` as soon as two full epochs have passed without a single attestation and stays excluded until it attests again. A newly added validator has no census entries yet and is excluded for at most the window length before its first attestations appear — a natural activation ramp, mirroring Ethereum's validator activation queue.

**Fail-open.** The gate returns "no exclusion" (selection is byte-identical to the legacy rule) when:
- the gate is disabled (`activation == 0`) or `epoch < activation`;
- neither evidence epoch has a usable census (boundary slot missed, header field empty/malformed, local chain not yet reaching the boundary slot, or block store unreadable);
- applying the exclusion would leave no active candidate.

If one of the two evidence epochs is available and the other is not, the available one is used with a stricter guard: exclusion then applies only when exactly one active validator is missing from that evidence (the unambiguous dead-seat case). If two or more active validators are missing from a partial-window census (e.g. a degraded census during a rolling restart), the gate fails open rather than stripping an honest validator of its slots. A complete window (both evidence censuses present) keeps the full union rule, which tolerates a single missed epoch per validator and can exclude multiple dead seats. Selection never dead-ends.

**Determinism.** The exclusion is a pure function of the canonical chain (boundary headers) and the validator set. The same rule is applied in every selection path:

| Path | Location | Role |
|---|---|---|
| Legacy shuffle selection | `consensus/qpos_proposer.go` `GetProposerForSlot` | Block producer + block validator (`VerifyProposer`) |
| Weighted table build (R102) | `consensus/r102_weighted_proposer.go` `buildWeightedEpochTableLocked` | R102 regime: excluded validator carries zero weight |
| Census proposer index | `consensus/qpos_proposer.go` `getProposerIndexForSlotUnlocked` | Committed proposer table embedded in the epoch census |

All three must agree, or the census would commit a different proposer than the elected one. Regression tests assert equality of the elected proposer, the census index and two independent QPOS instances in both regimes.

**Configuration.**

| Field | Meaning |
|---|---|
| `proposerLivenessActivationEpoch` (node config, JSON key `proposerLivenessActivationEpoch`) | First epoch at which the exclusion applies. `0` / unset = disabled. Must be identical on every node; a divergent value forks the chain at the activation epoch because proposer identity is cross-verified. |

QPOS API: `SetProposerLivenessActivation(epoch)`, `SetAttestationLivenessProvider(fn)`, constants `ProposerInactivityWindowEpochs = 2`, `ProposerInactivityEvidenceLag = 2`. The provider is invoked with a lightweight `(Address, Active)` snapshot (`ValidatorLivenessEntry`) so the per-slot path does not pay `Validators()`'s deep-copy cost; the provider must not call back into QPOS and must be deterministic for a given canonical chain. The node wires the resolver in `node/block_producer.go` (`initValidatorSet`) and invalidates its cache on fork rollback (`node/node.go` `SetOnForkRollback`).

**Rollback / fork handling.** The resolver caches evidence per epoch keyed by a fingerprint of the canonical validator list. `Invalidate()` drops all entries on fork rollback. Negative verdicts that are permanent for the current chain (missed boundary slot, malformed census) are cached; "tip has not reached the boundary yet" and block-store read failures are never cached. In the legacy and census paths the exclusion is recomputed on every call from the resolver cache, so an invalidated entry is re-read immediately. (The R102 weighted table cache bakes the exclusion at build time and is invalidated by validator-set changes, not by fork rollback; a reorg deeper than the evidence window while the weighted regime is active is a documented residual, not a mainnet posture.)

### 3.2 Slot-boundary readiness wait (`R118-SLOT-WAIT`)

`tryProduceBlock` no longer returns immediately on the first transient blocker. After the state-trust, state-ready and no-peer guards, `waitForSlotReadiness` polls (150 ms) for up to `slotReadinessWait = 3 s` until all of these clear:

- `IsSyncing()` is false;
- when peers are connected, at least one peer status has been received (`PeerStatusReceived`);
- `highestKnown <= tipHeight`.

A real sync (height gap `> slotReadinessMaxGap = 4`) is refused at once — waiting cannot close it within a slot, and the node must keep syncing. At the deadline the slot is skipped exactly as before. The 3 s bound leaves ample time inside the 12 s slot to build and broadcast. The in-lock stale-tip guard and the `produceSyncGapThreshold = 0` check remain as final defenses.

### 3.3 Immediate sync-flag clear on catch-up (`R118-SYNC-CLEAR`)

The syncer clears `syncing` / `syncActive` as soon as the local head reaches `highestKnown` — right after a block import advances `currentHeight` (`ProcessBlock`, both the already-in-store fast path and the apply path) and in `UpdateCurrentHeight` — instead of waiting for the next 5-second `checkSync` tick. Guards: an open gap, an in-progress snap sync, or `highestKnown == 0` (no peer height known yet) keep the flags set, matching `checkSync`'s own conditions. This removes the up-to-5-second window in which a caught-up node still looked busy to the producer.

### 3.4 Boundary census independent of the last slot's block (`R118-CENSUS-BOUNDARY`)

The liveness gate reads the attestation census embedded in the epoch-boundary block, so that census must exist for every epoch. Investigation during the first activation on the production network showed it did not: `processEpochBoundary` (census collection, finality update, reward settlement) was reachable only from `tryAttest` at the epoch's last slot, which requires a canonical block for that slot. Whenever the last slot produced no block (a missed slot, e.g. assigned to a dead seat), no node processed the epoch boundary; the next boundary block embedded the empty 8-byte census frame, the epoch settled zero rewards, and the liveness gate saw an empty census for that epoch and failed open.

Fix: the produce loop runs `ensureEpochBoundaryProcessed(nextSlot)` at the first tick of every epoch (`nextSlot % 32 == 0`) **before** `tryProduceBlock`, so the previous epoch's boundary processing — including census collection — always runs and caches the census before a boundary block is built on that tick, whether or not the last slot had a block. A mutex-protected per-epoch claim (`claimEpochBoundary`) makes the produce-loop trigger and the attest-path trigger mutually exclusive, so each epoch is processed exactly once per node. The census itself is unchanged: validators only check the signatures of committed attestations, so a boundary block produced from the produced-loop census is accepted exactly like the attest-path one. All nodes must run the same binary so every boundary-block producer embeds a census.

## 4. What R118 does not change

- **No backup proposers, no slot reassignment.** A slot still has exactly one designated proposer. If that proposer is offline but was not yet excludable (e.g. it died less than two epochs ago), the slot is missed — Ethereum behaves the same way (~1 % missed slots on mainnet).
- **No slashing or idle penalty for inactivity.** QAU already computes an inactivity penalty (2× base reward per epoch) inside `computeEpochRewardsUnlocked` from the census; R118 only uses the census for election eligibility. The dormant `SlashingManager.CheckDowntime` stays unwired.
- **R102 weighted proposer is not enabled by R118.** The weighted regime already exists and honours the liveness gate when configured; enabling it is a separate decision requiring its own `weightedConsensusCutoverEpoch` coordinated across the fleet. R118 is independent of and compatible with it.
- **No wire-format change.** The census format is unchanged; no new RPC methods; no database schema change.

## 5. Limitations and scaling notes (important for 3,000–5,000 validators)

1. **Census size grows linearly with validator count.** The census carries one full Dilithium3 signature (~3.3 KB) per attestation entry, and every attesting validator contributes at least one entry per epoch. At 3,000–5,000 validators an epoch census is on the order of **10–16 MB**, which exceeds practical block/header size limits and P2P message limits and would make boundary blocks unpropagatable. R118 is correct at the current validator count and small hundreds; **the attestation census must move to a commitment scheme before large-N operation** — e.g. commit a Merkle root / aggregate signature of participation in the header and carry the individual attestations in the block body (or in an aggregated attestation committee structure), keeping the header O(1). This is the single largest scaling gap and is out of scope for R118.
2. **Liveness exclusion is all-or-nothing per epoch.** A validator that attests once per epoch stays eligible; there is no proportional penalty or quadratic leak as in Ethereum. With many validators and rare downtime this is acceptable; with sustained partial participation a future upgrade can weight eligibility by participation rate.
3. **Evidence window is two epochs.** Detection of a newly dead validator takes up to two epochs + activation at the next epoch boundary. A validator that dies mid-epoch keeps its remaining slots for that epoch (unless its evidence epochs already show absence).
4. **Operational precondition: block history retention.** A node must retain at least the last `lag + window + 1 = 5` epochs of blocks so its resolver can read the boundary headers. Pruning newer history makes that node fail open and disagree with producers that still hold the evidence. All current validators are full block-storing nodes.
5. **Historical/behind-tip validation.** The resolver reads the local best chain. A node validating headers for blocks far ahead of its local tip (e.g. header-first catch-up across the activation epoch) has no local evidence and fails open; nodes performing initial syncing skip strict election verification (existing syncing-mode behaviour), and non-sealers trust the canonical proposer (R58).
6. **Validator-set churn and census index domain.** Like epoch-reward settlement, the resolver maps census indices through `CanonicalRewardValidators(epoch, live)`. If the live insertion order differs across nodes while the canonical order is disabled, both settlement and liveness mapping would differ between nodes — the pre-existing M4-F4 domain issue; enabling `epochRewardsCanonicalOrderActivationEpoch` removes the ambiguity.
7. **Deep reorgs deeper than the evidence window** with the weighted regime enabled: see §3.1 residual.
8. **Degraded single-census evidence (guarded, R118c).** When one of the two evidence epochs has no census (its boundary slot produced no block) and the remaining census is itself degraded (low participation, e.g. during rolling restarts), the union over the available evidence can miss more than one active validator. The single-evidence rule therefore excludes ONLY when exactly one active validator is missing (the unambiguous dead-seat case); with two or more missing from a partial window the gate fails open, so an honest validator absent from a degraded census is not stripped of its slots. A complete window (both censuses present) still uses the full union rule. This is a consensus rule change and was rolled out fleet-wide together with the rest of the release.
9. **Finality and committee scaling** (TSS 4-of-6 quorum, `MaxValidators` default 100 in the staking economics config, committee partitioning R103) are untouched by R118; they are separate tracks.

## 6. Deployment checklist

1. All nodes run the same binary carrying R118.
2. Set the **same** `proposerLivenessActivationEpoch` (a future epoch, e.g. current epoch + 3) in every validator's `config.json`. The value must be non-zero and identical fleet-wide. R118 does not require a specific epoch to be chosen; the gate simply reads it at startup.
3. Restart validators with the new binary/config. At the activation epoch the first slot's proposer is computed with the exclusion; all nodes must already hold the boundary blocks of epoch `E-2` and `E-3` (they do, as full nodes with continuous history).
4. Observe: log line `R118 proposer liveness exclusion armed: activationEpoch=... window=2 lag=2` at startup; after activation, slots formerly assigned to the dead seat are assigned to live validators and the block cadence approaches 12 s.

## 7. Tests

| Test | Property |
|---|---|
| `consensus/qpos_liveness_test.go` `TestR118_LivenessExcludesDeadValidatorLegacy` | Dead seat never elected from activation epoch onward; census index == elected index; below activation identical to legacy |
| `TestR118_LivenessWindowIsAllMissedRule` | Attested in one of two evidence epochs → still eligible |
| `TestR118_LivenessFailOpen` | No provider / nil evidence / empty census / disabled gate → byte-identical legacy schedule |
| `TestR118_LivenessPartialEvidence` | One evidence epoch missing → available epoch still used |
| `TestR118_LivenessWeightedAndCensus` | Weighted regime excludes the dead validator's weight; census index matches; determinism across instances |
| `TestR118_LivenessExcludedNeverPrimaryButAltStillFound` | Excluding the shuffle's primary hands the slot to an eligible alternate |
| `node/r118_liveness_and_slot_wait_test.go` `TestR118_Resolver*` | Boundary census lookup, missed slot / empty / malformed census, cache invalidation after rollback, canonical order |
| `TestR118_ResolverFeedsQPOSLivenessGate` | End-to-end resolver → QPOS → elected proposer == census index, all live validators still elected |
| `TestR118_SlotReadinessBlocker`, `TestR118_SlotWaitClearsTransientAndAbandonsRealSync` | Pure readiness decision and bounded wait behaviour |
| `TestR118_SyncerClearsTransientSyncOnCatchUp` | Sync flags clear immediately on catch-up; guards for open gap / snap sync / unknown peer height |
| `TestR118_CensusBoundaryRunsWithoutLastSlotBlock` | Boundary processing runs at the first tick of the new epoch even when no attest path ran for the last slot; each epoch is processed at most once |

## 8. References

- `consensus/qpos_liveness.go` — gate logic, activation setter, canonical liveness order
- `consensus/qpos_proposer.go`, `consensus/r102_weighted_proposer.go` — selection paths
- `node/attestation_liveness.go` — evidence resolver over epoch-boundary censuses
- `node/block_producer.go` — `waitForSlotReadiness`, wiring
- `node/syncer.go` — `clearSyncFlagIfCaughtUpLocked`
- `consensus/epoch_rewards_census.go` — census format and settlement
- `docs/qpos-weighted-consensus-plan.md` — R102/R103 weighted election and committees
