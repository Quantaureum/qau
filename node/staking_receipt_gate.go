// Quantaureum Node source, version 1.0.0.
package node

// GHSA-j5w9-9p4p-64p2: failed stake transactions created unbacked validator
// weight. The staking mirror (syncStakingFromBlock, the full-chain rescan)
// credited stake/unstake transactions from their raw fields without checking
// whether execution actually succeeded. An account could queue two stake
// transactions funded for one (the pool validates each against the balance
// without reserving the combined amount); the second fails at execution
// (Status=0, gas and nonce consumed, transfer reverted) yet both were
// mirrored, minting consensus weight backed by nothing.
//
// The fix is a single gate shared by EVERY path that replays staking
// transactions into the ledger: a transaction's mirror side effects apply
// only when a locally persisted execution receipt exists and reports
// Status=1. Receipts are consensus data — the producer persists them
// (block_producer.go), syncing validators re-execute and persist them
// (syncer.applyBlockInternal), and the boot-time replay persists them
// (replayBlocksToRestoreState) — so the gate is a deterministic function of
// (chain, receipts) and both mirror paths converge on the same ledger.
//
// Fail-closed on a missing receipt: a node that has not (yet) executed the
// block locally (fast-sync staging stores blocks without execution) cannot
// know the outcome and must NOT guess from raw transaction fields. It skips
// the mirror for that transaction, marks the rescan pending, and the R79/R86
// rescan reconciles once the state rebuild has produced the receipts. The
// scan stops checkpointing at the first block whose staking transactions
// lack receipts, so a checkpoint never claims coverage the gate could not
// evaluate and the retry only rescans the unrebuilt tail.

import (
	"encoding/hex"
	"fmt"

	"github.com/quantaureum/qau/types"
)

// errStakingReceiptsPending is returned by syncStakingFromChain when the
// scan or the replay hit staking transactions whose execution receipts are
// not (yet) available locally. Callers keep the resync queued; a later pass
// completes once the state rebuild has persisted the receipts.
var errStakingReceiptsPending = fmt.Errorf("staking receipt gate: execution receipts not yet available locally")

// stakingReceiptGate reports whether a staking transaction's mirror side
// effects may be applied, per the execution-receipt gate:
//
//   - applied=true,  ready=true:  a persisted receipt exists with Status=1 —
//     execution succeeded; apply the mirror.
//   - applied=false, ready=true:  a persisted receipt exists with Status!=1 —
//     execution failed (the transfer reverted; gas and nonce were still
//     consumed); skip the mirror.
//   - applied=false, ready=false: no persisted receipt — the node has not
//     executed this block locally (fast-sync staging) or the receipt is
//     lost; fail closed, skip the mirror, and requeue the R79 rescan.
//
// A nil block store (unit-constructed nodes) also fails closed.
func (n *Node) stakingReceiptGate(txHash types.Hash) (applied, ready bool) {
	if n.blockStore == nil {
		return false, false
	}
	receipt, err := n.blockStore.GetReceipt(txHash)
	if err != nil || receipt == nil {
		return false, false
	}
	return receipt.Status == 1, true
}

// stakingRecordGate is the record-level form of the gate used by the rescan
// replay (applyStakingScanResults): it re-derives the gate decision from the
// persisted receipt for a checkpointed scan record's transaction hash, so a
// stale or corrupted checkpoint can never mint or drop weight on its own.
// ready=false means the receipt could not be verified (missing or malformed
// record hash) and the caller must fail the rescan closed.
func (n *Node) stakingRecordGate(txHashHex string) (applied, ready bool) {
	raw, err := hex.DecodeString(txHashHex)
	if err != nil || len(raw) != types.HashLength {
		return false, false
	}
	var h types.Hash
	copy(h[:], raw)
	return n.stakingReceiptGate(h)
}
