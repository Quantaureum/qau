# QTD sealer-list binding, unstake slash gate, and restore hardening (R123)

Three security fixes from private vulnerability reports, implemented together.

## 1. GHSA-x52v-2gr8-6g5c: QTD seal sealer-list binding

**Defect.** `QTDFinalityState` verified a QTD threshold seal signature over
`QTDDomainSep || chainID || epoch || slot || blockHash` only, while the
2/3-stake quorum was computed over a wire-supplied `sealers` list
(`ReceiveSealAnnouncement`, `SubmitCompletedSeal`). A valid signature could be
paired with a forged list naming high-stake validators who never signed, and
the receiving node stored that list as the finality record.

**Fix.** A new activation-gated message format appends a canonical commitment
to the sealer set:

```
QTDDomainSep || chainID || epoch || slot || blockHash
|| sealerCount(uint32 BE) || sorted-unique sealer indices (int64 BE each)
```

- `consensus/qtd_sealer_binding.go`: `SetQTDSealerBindingActivation(epoch)`,
  `qtdSignedMessageFor` / `QTDSignedMessageFor`, sorted/de-duplicated
  commitment encoding.
- Sign paths (`AggregateAndCompleteSeal`, `completeSealLocked`, node
  `tdilithium3_signing_seal.go` executor attempts) and verification paths
  (`SubmitCompletedSeal`, `ReceiveSealAnnouncement`,
  `VerifyInstantFinalityWithSealers`, `VerifyStardustFinality` using the
  header's `ExecutiveSealers`) all use the bound message from the activation
  epoch onward. At/after activation there is NO fallback to the unbound
  message; before activation the legacy message is byte-identical.
- Config: `node.Config.QTDSealerBindingActivationEpoch` (JSON
  `qtdSealerBindingActivationEpoch`, 0 = disabled). Must be identical on every
  node; choose a future epoch and roll the binary fleet-wide before it.

## 2. GHSA-m3h2-q84r-jqfr: permanently slashed accounts cannot claim unstake principal

**Defect.** The unstake ledger added by GHSA-75m6 tracks withdrawable
principal in staking-contract storage, but the slashing path only reduces
in-memory validator stake (`ValidatorSet.ReduceStake` /
`ValidatorManager.SlashStake`) and never debits the ledger, so a validator
slashed 100% for double-signing could still withdraw its full principal.

**Fix.** `TxExecutor.executeWithdrawUnstake` consults an optional
permanently-slashed predicate (`SetUnstakeLedgerPermanentSlashLookup`) and
rejects the claim for permanently slashed accounts. The production wiring:

- `node/block_producer.go` and `node/syncer.go`: predicate =
  `qpos.IsPermanentlySlashedAddress` (new method on QPOS, checks
  `permanentlySlashedAddrs` and permanent `slashedValidators` entries;
  temporary jails are not permanent).
- `node/node.go` boot replay: predicate rebuilt from persisted
  `slashing_record:` entries in the block store DB
  (`loadPersistedPermanentSlashedAddresses`, permanent reasons only), so
  restart replay applies the same gate.

The ledger activates on mainnet at height 550,000, so the gate takes effect
together with the existing GHSA-75m6 activation.

## 3. GHSA-22x9-ww2m-h9vj: qauctl restore hardening

**Defect.** `restoreBackup` checked `strings.HasPrefix(header.Name, "keystore")`
on the raw tar entry name before `filepath.Clean`, so `./keystore/evil.json` or
`chaindata/../keystore/evil.json` bypassed `--skip-keystore`. The extraction
path also followed pre-existing symlinks, honored tar header mode bits
(including 0777), and had no total extracted-size cap.

**Fix** (`cmd/qauctl/cmd/restore.go`):

- reject absolute names and traversal before anything else; `filepath.Clean`
  first, then evaluate `--skip-keystore` on the canonical slash-separated path
  (`keystore` or `keystore/...`);
- reject symlink/hardlink tar entries; refuse to traverse or overwrite
  existing symlinks in the target path (`os.Lstat` per component);
- ignore tar header permission bits: files are always written `0600`,
  directories `0700`, with the mode enforced on pre-existing files too;
- cap total extracted bytes (`restoreMaxTotalBytes`, default 64 GiB) in
  addition to the 1 GiB per-file limit, and reject truncated entries.

Tests: `consensus/r123_qtd_sealer_binding_test.go`,
`consensus/r123_slash_lookup_test.go`,
`txpool/r123_unstake_slash_gate_test.go`,
`node/r123_slashing_replay_lookup_test.go`,
`cmd/qauctl/cmd/restore_r123_test.go`.
