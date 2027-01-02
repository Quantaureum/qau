// Quantaureum Node source, version 1.0.0.
package node

// R86-STAKING-SCAN-CHECKPOINT: cold start used to rescan every block from
// genesis on every boot — tens of minutes on a developed chain, on every
// restart, even after a clean shutdown — because the staking scan kept no
// record of how far it had gotten. The scan now checkpoints the staking
// transactions it collected (the scan's accumulated input, not the derived
// staking state) together with the height and canonical block hash it
// covered. A later boot that still finds the anchor hash on its chain trusts
// the checkpointed transactions for the range they cover and only reads the
// blocks above it; both paths then replay the same block-ordered pipeline
// (genesis stakes first, then every collected operation in chain order), so
// the rebuilt staking state is identical to a full scan of the same tip by
// construction. A missing, corrupt, or non-matching checkpoint falls back to
// the full genesis scan, and a crash mid-scan simply leaves the previous
// checkpoint in place, so the next boot re-reads everything above it — no
// staking transaction can be skipped.

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/quantaureum/qau/economics"
	"github.com/quantaureum/qau/encoding"
	"github.com/quantaureum/qau/types"
)

var (
	errStakingCheckpointUnsupportedVersion = errors.New("unsupported checkpoint version")
	errStakingCheckpointBadHeight          = errors.New("record height outside checkpoint coverage")
	errStakingCheckpointBadRecord          = errors.New("malformed checkpoint record")
)

const (
	// stakingScanCheckpointVersion bumps on an incompatible checkpoint layout;
	// files with any other version are discarded and the full scan reruns.
	//
	// v2: the classifier aligned with the live block-processing path (AND of
	// recipient and tx type). v1 checkpoints were written with the looser OR
	// classifier and may contain records that are not staking transactions at
	// all (an ordinary transfer to the staking system address was collected as
	// a stake), so every v1 file is discarded and the full scan reruns.
	// GHSA-p3pj-jr6q-7c67.
	//
	// v3: records carry Seq, the scanner's per-pass collection order, so the
	// replay can restore the exact in-block transaction order across the
	// stake/unstake/reward category split. Checkpoints written before this
	// field existed cannot order same-block operations and are discarded.
	// GHSA-8r75-98wg-h57w.
	//
	// v4 (GHSA-j5w9): records carry TxHash/Status for the execution-receipt
	// gate; v3 files predate the gate and are discarded so the full scan
	// reruns under the gating rule.
	//
	// v5 (GHSA-75m6-p68m-v953): withdraw_unstake transactions are collected as
	// their own category so the replay consumes the same unstake requests the
	// live mirror completes. v4 files have no withdraw records and are
	// discarded so the full scan reruns under the new classification.
	stakingScanCheckpointVersion = 5

	// stakingScanCheckpointFile is the checkpoint file name inside the node
	// data directory.
	stakingScanCheckpointFile = "staking_scan_checkpoint.json"

	// stakingScanCheckpointInterval is how often a running node advances the
	// checkpoint toward the current tip, so a restart after long uptime still
	// resumes near the head.
	stakingScanCheckpointInterval = 30 * time.Second
)

// stakingScanRecord is one staking-related transaction collected by the scan,
// checkpointed so a restart can replay it without re-reading its block. The
// From/To/Value/PublicKey/BlockHeight fields mirror exactly the parts of
// encoding.Transaction the scan consumes; Seq is scan metadata — the record's
// position within its scan pass — and lets the replay restore the exact
// in-block transaction order across the stake/unstake/reward category split.
//
// GHSA-j5w9 (checkpoint v4): TxHash identifies the executed transaction so
// the replay can re-derive the execution-receipt gate from the persisted
// receipt (Status=1 only), and Status records the receipt verdict observed at
// collection time (always 1 — failed executions are never collected). The
// replay re-derives the gate rather than trusting Status, so a stale or
// corrupted checkpoint cannot mint or drop weight on its own.
type stakingScanRecord struct {
	From        string `json:"from"`
	To          string `json:"to,omitempty"`
	Value       string `json:"value,omitempty"`
	PublicKey   []byte `json:"public_key,omitempty"`
	BlockHeight uint64 `json:"block_height"`
	TxHash      string `json:"tx_hash"`
	Status      int    `json:"status"`
	Seq         uint64 `json:"seq,omitempty"`
}

// stakingScanCheckpoint is the persisted scan coverage: every staking
// transaction collected in blocks [1..LastHeight], anchored to the canonical
// block hash at LastHeight.
type stakingScanCheckpoint struct {
	Version       int                 `json:"version"`
	LastHeight    uint64              `json:"last_height"`
	LastBlockHash string              `json:"last_block_hash"`
	Stakes        []stakingScanRecord `json:"stakes,omitempty"`
	Unstakes      []stakingScanRecord `json:"unstakes,omitempty"`
	Rewards       []stakingScanRecord `json:"rewards,omitempty"`
	// Withdraws lists withdraw_unstake transactions (GHSA-75m6-p68m-v953).
	// They carry no value in the tx; the amount comes from the unstake request
	// recorded at replay time.
	Withdraws []stakingScanRecord `json:"withdraws,omitempty"`
}

// stakingScanResult carries what one scan pass collected. contiguousThrough is
// the last height of an unbroken run of readable blocks from the start of the
// range (a checkpoint may only claim contiguously read coverage), and
// anchorHash is the canonical hash observed for that height at scan time, used
// to detect a reorg between the scan and the checkpoint write.
//
// GHSA-j5w9: receiptsIncomplete reports that the scan stopped at a block
// whose staking transactions' execution receipts are not available locally
// (the block was staged without execution, e.g. fast sync). Coverage up to
// contiguousThrough is complete and gated; the tail above it is replayed by a
// later pass once the receipts exist.
type stakingScanResult struct {
	stakes             []stakingScanRecord
	unstakes           []stakingScanRecord
	rewards            []stakingScanRecord
	withdraws          []stakingScanRecord
	blocksRead         uint64
	contiguousThrough  uint64
	anchorHash         types.Hash
	receiptsIncomplete bool
}

// validate checks that every checkpointed record round-trips into the data the
// scan would have collected. A checkpoint that fails validation is discarded
// in favor of a full scan rather than replaying corrupted input.
func (cp *stakingScanCheckpoint) validate() error {
	if cp.Version != stakingScanCheckpointVersion {
		return errStakingCheckpointUnsupportedVersion
	}
	if cp.LastHeight == 0 {
		return errStakingCheckpointBadHeight
	}
	for _, group := range [][]stakingScanRecord{cp.Stakes, cp.Unstakes, cp.Rewards, cp.Withdraws} {
		for _, rec := range group {
			if rec.BlockHeight == 0 || rec.BlockHeight > cp.LastHeight {
				return errStakingCheckpointBadHeight
			}
			if _, err := types.ParseHexAddress(rec.From); err != nil {
				return errStakingCheckpointBadRecord
			}
			if rec.To != "" {
				if _, err := types.ParseHexAddress(rec.To); err != nil {
					return errStakingCheckpointBadRecord
				}
			}
			if rec.Value != "" {
				if _, ok := new(big.Int).SetString(rec.Value, 10); !ok {
					return errStakingCheckpointBadRecord
				}
			}
			// GHSA-j5w9 (v4): every record must identify its transaction so
			// the replay can re-derive the execution-receipt gate, and only
			// successfully executed transactions are ever checkpointed. Seq
			// is written by every v4 writer but is not range-checkable here
			// (Seq=0 is a legitimate first-collection value and the JSON
			// omitempty tag makes it indistinguishable from an omitted
			// field); the replay's stable sort is the Seq-missing defense.
			if len(rec.TxHash) != 64 {
				return errStakingCheckpointBadRecord
			}
			if _, err := hex.DecodeString(rec.TxHash); err != nil {
				return errStakingCheckpointBadRecord
			}
			if rec.Status != 1 {
				return errStakingCheckpointBadRecord
			}
		}
	}
	return nil
}

// bigIntValue parses the record's value, returning nil for absent or invalid
// values (matching a nil tx.Value in the original scan path).
func (r stakingScanRecord) bigIntValue() *big.Int {
	if r.Value == "" {
		return nil
	}
	if v, ok := new(big.Int).SetString(r.Value, 10); ok {
		return v
	}
	return nil
}

// chainTransaction converts the record into the view the staking manager
// consumes.
func (r stakingScanRecord) chainTransaction() economics.ChainTransaction {
	tx := economics.ChainTransaction{
		Value:       r.bigIntValue(),
		BlockHeight: r.BlockHeight,
	}
	if addr, err := types.ParseHexAddress(r.From); err == nil {
		tx.From = addr
	}
	if r.To != "" {
		if addr, err := types.ParseHexAddress(r.To); err == nil {
			tx.To = &addr
		}
	}
	return tx
}

// stakingScanCheckpointPath returns the checkpoint file path, or "" when the
// node has no data directory to persist one in.
func (n *Node) stakingScanCheckpointPath() string {
	if n.config == nil || n.config.DataDir == "" {
		return ""
	}
	return filepath.Join(n.config.DataDir, stakingScanCheckpointFile)
}

// removeStakingScanCheckpoint deletes the persisted checkpoint file. Used by
// the GHSA-j5w9 rescan when a checkpointed record no longer verifies against
// the persisted receipt: the cache cannot be trusted, so the next pass
// re-derives everything from the blocks themselves.
func (n *Node) removeStakingScanCheckpoint() {
	path := n.stakingScanCheckpointPath()
	if path == "" {
		return
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		nodeLog.Warn("Failed to remove staking scan checkpoint: %v", err)
	}
}

// repairStakingScanCheckpointAfterFork truncates the staking scan checkpoint
// when a fork rollback replaced the block its anchor covered (and everything
// above it).
//
// R121-STAKING-CKPT-FORK (2026-12-21): the checkpoint is anchored to the block
// hash at LastHeight. A self-produced fork block that R117 heals away leaves a
// checkpoint anchored to a block that is no longer canonical; every later boot
// rejected it ("anchor hash no longer matches the canonical chain") and fell
// back to a full-genesis rescan — 35-56 minutes on slow validator disks during
// which the node serves no RPC and cannot attest (hit on two validators after
// the R119 restart). Records for blocks below forkHeight are still canonical
// (the fork replaced blocks >= forkHeight), so truncating to forkHeight-1 and
// re-anchoring to the canonical hash at that height preserves them and keeps
// the next boot fast. If the checkpoint already anchors to the current chain
// (e.g. a rescan completed while this repair waited for the scan lock), it is
// left untouched. It runs in its own goroutine from the fork-rollback callback
// so it never blocks the syncer.
func (n *Node) repairStakingScanCheckpointAfterFork(forkHeight uint64) {
	if n == nil || n.blockStore == nil || forkHeight == 0 {
		return
	}
	path := n.stakingScanCheckpointPath()
	if path == "" {
		return
	}
	n.stakingScanMu.Lock()
	defer n.stakingScanMu.Unlock()
	data, err := os.ReadFile(path)
	if err != nil {
		return // no checkpoint (or unreadable): nothing to repair
	}
	var cp stakingScanCheckpoint
	if err := json.Unmarshal(data, &cp); err != nil || cp.validate() != nil {
		// Corrupt or incompatible checkpoint: drop it so it cannot fail
		// validation on every boot.
		n.removeStakingScanCheckpoint()
		return
	}
	if hash, err := n.blockStore.GetBlockHash(cp.LastHeight); err == nil && hash.String() == cp.LastBlockHash {
		return // already anchored to the canonical chain
	}
	if forkHeight <= 1 || cp.LastHeight < forkHeight {
		// Nothing below the fork can be salvaged (or the mismatch was not
		// caused by this fork): remove the unusable checkpoint.
		n.removeStakingScanCheckpoint()
		return
	}
	newHeight := forkHeight - 1
	hash, err := n.blockStore.GetBlockHash(newHeight)
	if err != nil {
		n.removeStakingScanCheckpoint()
		return
	}
	cp.LastHeight = newHeight
	cp.LastBlockHash = hash.String()
	cp.Stakes = stakingRecordsUpTo(cp.Stakes, newHeight)
	cp.Unstakes = stakingRecordsUpTo(cp.Unstakes, newHeight)
	cp.Rewards = stakingRecordsUpTo(cp.Rewards, newHeight)
	cp.Withdraws = stakingRecordsUpTo(cp.Withdraws, newHeight)
	out, err := json.Marshal(&cp)
	if err != nil {
		n.removeStakingScanCheckpoint()
		return
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, out, 0600); err != nil {
		nodeLog.Warn("Staking scan checkpoint fork repair: write failed: %v", err)
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		nodeLog.Warn("Staking scan checkpoint fork repair: rename failed: %v", err)
		return
	}
	nodeLog.Info("R121-STAKING-CKPT-FORK: truncated staking scan checkpoint to height %d after fork rollback at height %d",
		newHeight, forkHeight)
}

// loadValidatedStakingScanCheckpoint loads the persisted checkpoint and
// accepts it only when the current chain still confirms its coverage: the
// block at LastHeight must exist and hash to the recorded anchor. Any mismatch
// (fresh node, corrupt file, unknown version, rewound or reorged chain)
// returns nil so the caller falls back to the full genesis scan.
// Caller must hold stakingScanMu.
func (n *Node) loadValidatedStakingScanCheckpoint(latestHeight uint64) *stakingScanCheckpoint {
	path := n.stakingScanCheckpointPath()
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if !os.IsNotExist(err) {
			nodeLog.Warn("Ignoring unreadable staking scan checkpoint: %v", err)
		}
		return nil
	}
	var cp stakingScanCheckpoint
	if err := json.Unmarshal(data, &cp); err != nil {
		nodeLog.Warn("Ignoring corrupt staking scan checkpoint: %v", err)
		return nil
	}
	if err := cp.validate(); err != nil {
		// R124: migrate a legacy v4 checkpoint forward when no withdraw_unstake
		// transaction can exist in its coverage. v5 only added the Withdraws
		// category (GHSA-75m6-p68m-v953); withdraw transactions are rejected by
		// the executor below the activation height, so a v4 checkpoint anchored
		// strictly below that height has complete coverage and does not need a
		// full-genesis rescan (35-56 minutes on validator disks).
		if errors.Is(err, errStakingCheckpointUnsupportedVersion) && cp.Version == 4 &&
			cp.LastHeight < n.unstakeWithdrawActivationHeight() {
			cp.Version = stakingScanCheckpointVersion
			cp.Withdraws = nil
			if migErr := cp.validate(); migErr != nil {
				nodeLog.Warn("Ignoring invalid legacy v4 staking scan checkpoint: %v", migErr)
				return nil
			}
			nodeLog.Info("R124: migrated legacy staking scan checkpoint v4 to v5 at height %d (below withdraw activation height %d)",
				cp.LastHeight, n.unstakeWithdrawActivationHeight())
		} else {
			nodeLog.Warn("Ignoring invalid staking scan checkpoint: %v", err)
			return nil
		}
	}
	if cp.LastHeight > latestHeight {
		nodeLog.Warn("Ignoring staking scan checkpoint at height %d above chain tip %d", cp.LastHeight, latestHeight)
		return nil
	}
	hash, err := n.blockStore.GetBlockHash(cp.LastHeight)
	if err != nil || hash.String() != cp.LastBlockHash {
		nodeLog.Warn("Ignoring staking scan checkpoint at height %d: anchor hash no longer matches the canonical chain", cp.LastHeight)
		return nil
	}
	return &cp
}

// scanStakingTransactions reads blocks [fromHeight..toHeight] and collects the
// staking-related transactions in block order, classifying them exactly as the
// live block-processing path (syncStakingFromBlock) does. A block that cannot
// be read is skipped (the same tolerance the full scan has always had) but ends
// the contiguous run, so a checkpoint never claims a range that was not fully
// read.
// Caller must hold stakingScanMu.
func (n *Node) scanStakingTransactions(fromHeight, toHeight uint64) stakingScanResult {
	var res stakingScanResult
	res.contiguousThrough = fromHeight - 1

	stakingContract := economics.StakingContractAddress
	unstakeContract := economics.UnstakeContractAddress
	rewardsContract := economics.RewardsContractAddress

	// seq numbers the records this pass collects, following the block's
	// transaction list order. The replay sorts by (BlockHeight, Seq), so
	// operations inside one block are replayed in exactly the order live
	// processing encountered them — the category split into stakes/unstakes/
	// rewards slices must not reorder them (GHSA-8r75-98wg-h57w).
	seq := uint64(0)

	for height := fromHeight; height <= toHeight; height++ {
		blk, err := n.blockStore.GetBlockByHeight(height)
		if err != nil {
			nodeLog.Warn("Staking scan hit unreadable block %d; contiguous coverage ends at %d", height, res.contiguousThrough)
			break
		}
		res.blocksRead++
		res.contiguousThrough = height
		n.stakingScanBlocksRead.Add(1)

		// GHSA-j5w9: this block's candidates are collected only when every
		// collected transaction's execution receipt is locally available.
		// A missing receipt means the block was staged without execution
		// (fast sync) — the gate cannot be evaluated, so the checkpointable
		// range ends here and the retry resumes above the frontier once the
		// state rebuild has persisted the receipts.
		var blockStakes, blockUnstakes, blockRewards, blockWithdraws []stakingScanRecord
		receiptsIncomplete := false

		for _, tx := range blk.Transactions {
			// Classification MUST match the live block-processing path in
			// syncStakingFromBlock exactly: recipient AND tx type must both
			// match. The previous OR fallback ("matching recipient alone" or
			// "matching type alone") collected an ordinary transfer to the
			// staking system address as a stake, so a rebuilding node
			// registered a validator and stake weight that continuously
			// running nodes never created — a validator-set divergence
			// between live and rebuilt nodes. GHSA-p3pj-jr6q-7c67.
			// The executor refuses stake/unstake transactions whose To does
			// not match the system contract (canonical
			// VerifyTransactionAuthorization enforces TxTypeStake =>
			// To == contract), so there are no legitimate legacy
			// To-less staking transactions to recover.
			isStake := tx.To != nil && *tx.To == stakingContract && tx.Type == encoding.TxTypeStake
			isUnstake := tx.To != nil && *tx.To == unstakeContract && tx.Type == encoding.TxTypeUnstake
			// GHSA-75m6-p68m-v953: withdraw_unstake targets the staking contract
			// (0x...1001) with the same strict AND classification as the live
			// mirror in syncStakingFromBlock.
			isWithdraw := tx.To != nil && *tx.To == stakingContract && tx.Type == encoding.TxTypeWithdrawUnstake
			isReward := tx.To != nil && *tx.To == rewardsContract

			if !isStake && !isUnstake && !isWithdraw && !isReward {
				continue
			}

			toHex := ""
			if tx.To != nil {
				toHex = tx.To.ToHexAddress()
			}

			rec := stakingScanRecord{
				From:        tx.From.ToHexAddress(),
				To:          toHex,
				PublicKey:   append([]byte(nil), tx.PublicKey...),
				BlockHeight: height,
			}
			if tx.Value != nil {
				rec.Value = tx.Value.String()
			}

			// Categorize by operation type (same branch order as the original
			// scan: a positive-value stake wins over an unstake type match).
			// GHSA-j5w9: each candidate is gated on its execution receipt —
			// only Status=1 executions are collected; a failed execution is
			// skipped (it moved no funds); a missing receipt stops the scan.
			if isStake && tx.Value != nil && tx.Value.Sign() > 0 {
				applied, ready := n.stakingReceiptGate(tx.Hash())
				if !ready {
					receiptsIncomplete = true
					break
				}
				if !applied {
					nodeLog.Info("Staking scan skips failed stake tx at block %d: from=%x (receipt Status=0)",
						height, tx.From[:8])
					continue
				}
				rec.TxHash = hex.EncodeToString(tx.Hash().Bytes())
				rec.Status = 1
				rec.Seq = seq
				seq++
				nodeLog.Info("Found stake tx at block %d: from=%x, value=%s",
					height, tx.From[:8], tx.Value.String())
				blockStakes = append(blockStakes, rec)
			} else if isUnstake {
				applied, ready := n.stakingReceiptGate(tx.Hash())
				if !ready {
					receiptsIncomplete = true
					break
				}
				if !applied {
					nodeLog.Info("Staking scan skips failed unstake tx at block %d: from=%x (receipt Status=0)",
						height, tx.From[:8])
					continue
				}
				rec.TxHash = hex.EncodeToString(tx.Hash().Bytes())
				rec.Status = 1
				rec.Seq = seq
				seq++
				nodeLog.Info("Found unstake tx at block %d: from=%x", height, tx.From[:8])
				blockUnstakes = append(blockUnstakes, rec)
			} else if isWithdraw {
				applied, ready := n.stakingReceiptGate(tx.Hash())
				if !ready {
					receiptsIncomplete = true
					break
				}
				if !applied {
					nodeLog.Info("Staking scan skips failed withdraw tx at block %d: from=%x (receipt Status=0)",
						height, tx.From[:8])
					continue
				}
				rec.TxHash = hex.EncodeToString(tx.Hash().Bytes())
				rec.Status = 1
				rec.Seq = seq
				seq++
				nodeLog.Info("Found withdraw_unstake tx at block %d: from=%x", height, tx.From[:8])
				blockWithdraws = append(blockWithdraws, rec)
			} else if isReward {
				applied, ready := n.stakingReceiptGate(tx.Hash())
				if !ready {
					receiptsIncomplete = true
					break
				}
				if !applied {
					nodeLog.Info("Staking scan skips failed reward claim tx at block %d: from=%x (receipt Status=0)",
						height, tx.From[:8])
					continue
				}
				rec.TxHash = hex.EncodeToString(tx.Hash().Bytes())
				rec.Status = 1
				rec.Seq = seq
				seq++
				nodeLog.Info("Found reward claim tx at block %d: from=%x", height, tx.From[:8])
				blockRewards = append(blockRewards, rec)
			}
		}

		if receiptsIncomplete {
			// Discard this block's partial collection; the checkpointable
			// range ends at the previous height. Blocks without staking
			// transactions never trigger this — the frontier tracks exactly
			// where mirror decisions became unevaluable.
			nodeLog.Warn("Staking scan stopped at block %d: staking transaction receipts not available yet; contiguous coverage ends at %d (rescan retries above the frontier)",
				height, res.contiguousThrough-1)
			res.contiguousThrough = height - 1
			res.receiptsIncomplete = true
			break
		}

		res.stakes = append(res.stakes, blockStakes...)
		res.unstakes = append(res.unstakes, blockUnstakes...)
		res.rewards = append(res.rewards, blockRewards...)
		res.withdraws = append(res.withdraws, blockWithdraws...)
	}

	if res.contiguousThrough >= 1 {
		if hash, err := n.blockStore.GetBlockHash(res.contiguousThrough); err == nil {
			res.anchorHash = hash
		}
	}
	return res
}

// maybeSaveStakingScanCheckpoint assembles and atomically persists the
// checkpoint covering [1..scan.contiguousThrough], concatenating the trusted
// base records (if any) with the freshly scanned ones. It refuses to write
// when the scan produced no anchored coverage or when the anchor hash is no
// longer canonical (the chain moved under the scan). Caller must hold
// stakingScanMu.
func (n *Node) maybeSaveStakingScanCheckpoint(base *stakingScanCheckpoint, scan stakingScanResult) {
	path := n.stakingScanCheckpointPath()
	if path == "" || scan.contiguousThrough == 0 || scan.anchorHash == (types.Hash{}) {
		return
	}
	if now, err := n.blockStore.GetBlockHash(scan.contiguousThrough); err != nil || now != scan.anchorHash {
		nodeLog.Warn("Staking scan checkpoint not written: chain moved under the scan at height %d", scan.contiguousThrough)
		return
	}

	cp := &stakingScanCheckpoint{
		Version:       stakingScanCheckpointVersion,
		LastHeight:    scan.contiguousThrough,
		LastBlockHash: scan.anchorHash.String(),
		// The scan may have collected transactions beyond a gap in store
		// coverage; only records at or below the contiguous height belong in
		// the checkpoint, or the next resume would replay them twice.
		Stakes:    stakingRecordsUpTo(scan.stakes, scan.contiguousThrough),
		Unstakes:  stakingRecordsUpTo(scan.unstakes, scan.contiguousThrough),
		Rewards:   stakingRecordsUpTo(scan.rewards, scan.contiguousThrough),
		Withdraws: stakingRecordsUpTo(scan.withdraws, scan.contiguousThrough),
	}
	if base != nil {
		// base covers [1..base.LastHeight] and the scan covers the blocks
		// above it; both are in block order (and Seq-ordered within each scan
		// segment), so concatenation preserves the replay order.
		cp.Stakes = append(base.Stakes, cp.Stakes...)
		cp.Unstakes = append(base.Unstakes, cp.Unstakes...)
		cp.Rewards = append(base.Rewards, cp.Rewards...)
		cp.Withdraws = append(base.Withdraws, cp.Withdraws...)
	}

	data, err := json.Marshal(cp)
	if err != nil {
		nodeLog.Warn("Failed to marshal staking scan checkpoint: %v", err)
		return
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		nodeLog.Warn("Failed to write staking scan checkpoint: %v", err)
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		nodeLog.Warn("Failed to rename staking scan checkpoint: %v", err)
		return
	}
	nodeLog.Info("Staking scan checkpoint saved at height %d (%d stake, %d unstake, %d reward, %d withdraw txs)",
		cp.LastHeight, len(cp.Stakes), len(cp.Unstakes), len(cp.Rewards), len(cp.Withdraws))
}

// stakingRecordsUpTo keeps only the records at or below height, in order.
func stakingRecordsUpTo(recs []stakingScanRecord, height uint64) []stakingScanRecord {
	kept := make([]stakingScanRecord, 0, len(recs))
	for _, rec := range recs {
		if rec.BlockHeight <= height {
			kept = append(kept, rec)
		}
	}
	return kept
}

// stakingScanOpKind discriminates the three collected record groups during the
// block-ordered replay.
type stakingScanOpKind int

const (
	stakingScanOpStake stakingScanOpKind = iota
	stakingScanOpUnstake
	stakingScanOpReward
	stakingScanOpWithdraw
)

// stakingScanOp is one replay step: a collected record plus its category.
type stakingScanOp struct {
	kind   stakingScanOpKind
	record stakingScanRecord
}

// mergeStakingScanOps interleaves the three per-category record lists into one
// timeline in chain order: ascending block height, and within a block the
// scanner's collection order (Seq, which follows the block's transaction
// list). The sort is stable, so records whose Seq cannot discriminate them
// (all-zero Seqs — unreachable from validate() today, since the version gate
// rejects every writer older than v3; this is defense against a future
// same-version writer that omits Seq) keep their append order — the
// category-append order — instead of an arbitrary map-like shuffle. A
// checkpoint resume feeds base records (heights at or below base.LastHeight)
// followed by freshly scanned ones (strictly greater heights), so
// (BlockHeight, Seq) is a total order over the merged input.
func mergeStakingScanOps(stakes, unstakes, rewards, withdraws []stakingScanRecord) []stakingScanOp {
	ops := make([]stakingScanOp, 0, len(stakes)+len(unstakes)+len(rewards)+len(withdraws))
	for _, rec := range stakes {
		ops = append(ops, stakingScanOp{kind: stakingScanOpStake, record: rec})
	}
	for _, rec := range unstakes {
		ops = append(ops, stakingScanOp{kind: stakingScanOpUnstake, record: rec})
	}
	for _, rec := range rewards {
		ops = append(ops, stakingScanOp{kind: stakingScanOpReward, record: rec})
	}
	for _, rec := range withdraws {
		ops = append(ops, stakingScanOp{kind: stakingScanOpWithdraw, record: rec})
	}
	sort.SliceStable(ops, func(i, j int) bool {
		if ops[i].record.BlockHeight != ops[j].record.BlockHeight {
			return ops[i].record.BlockHeight < ops[j].record.BlockHeight
		}
		return ops[i].record.Seq < ops[j].record.Seq
	})
	return ops
}

// startStakingScanCheckpointing periodically advances the staking scan
// checkpoint to the current tip so a later restart — even after long uptime —
// resumes from near the head instead of from the last boot.
func (n *Node) startStakingScanCheckpointing() {
	if n.blockStore == nil || n.stakingManager == nil {
		return
	}

	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		ticker := time.NewTicker(stakingScanCheckpointInterval)
		defer ticker.Stop()
		defer func() {
			if r := recover(); r != nil {
				nodeLog.Error("panic in startStakingScanCheckpointing: %v", r)
			}
		}()

		for {
			select {
			case <-ticker.C:
				n.advanceStakingScanCheckpoint()
			case <-n.ctx.Done():
				return
			}
		}
	}()
}

// advanceStakingScanCheckpoint extends the checkpoint with a fresh scan of the
// blocks above it. It is a no-op when a full scan already owns the scan lock,
// when the node is far behind (the syncer owns catch-up there), or when no
// valid checkpoint exists (the next full scan writes the first one).
func (n *Node) advanceStakingScanCheckpoint() {
	if !n.stakingScanMu.TryLock() {
		return
	}
	defer n.stakingScanMu.Unlock()

	latestHeight, err := n.blockStore.GetLatestHeight()
	if err != nil || latestHeight == 0 {
		return
	}
	if n.isFarBehindForStakingSync() {
		return
	}
	base := n.loadValidatedStakingScanCheckpoint(latestHeight)
	if base == nil || latestHeight <= base.LastHeight {
		return
	}
	scan := n.scanStakingTransactions(base.LastHeight+1, latestHeight)
	if scan.contiguousThrough <= base.LastHeight {
		return
	}
	n.maybeSaveStakingScanCheckpoint(base, scan)
}
