// Quantaureum Node source, version 1.0.0.
package consensus

import "sync/atomic"

// EPOCH-PENALTY-ATOMICITY activation gate (audit run-2 finding
// audit2/epoch-penalty-outside-state-rollback).
//
// Strict epoch penalties used to call QPOS.DebitValidatorStakeForPenalty
// directly while ApplyEpochRewards ran, before the block was committed or its
// state root verified. A rejected boundary block therefore kept the in-memory
// stake debit while StateDB rolled back, and a restart rehydrated the
// unpenalized stake. From this activation epoch onward the stake debit is
// recorded in deterministic chain state (staking contract storage) and applied
// to QPOS only after the block is accepted, with startup/rollback reconciling
// QPOS stakes from that ledger.
//
// 0 (the default) preserves the legacy behavior byte-for-byte for historical
// replay. Must be identical on every node and armed only at a coordinated
// future epoch because the ledger storage entry participates in the state root
// whenever a stake-backed penalty is collected.
var epochPenaltyStateAtomicityActivation atomic.Uint64

// SetEpochPenaltyStateAtomicityActivation installs the activation epoch. 0
// disables the atomic state-backed penalty path.
func SetEpochPenaltyStateAtomicityActivation(epoch uint64) {
	epochPenaltyStateAtomicityActivation.Store(epoch)
}

// EpochPenaltyStateAtomicityActivation returns the configured activation epoch
// (0 = legacy immediate QPOS stake mutation).
func EpochPenaltyStateAtomicityActivation() uint64 {
	return epochPenaltyStateAtomicityActivation.Load()
}

// EpochPenaltyStateAtomicityActive reports whether strict epoch penalties for
// a boundary block at the given block epoch use the state-backed deferred
// stake-debit path.
func EpochPenaltyStateAtomicityActive(blockEpoch uint64) bool {
	activation := epochPenaltyStateAtomicityActivation.Load()
	return activation != 0 && blockEpoch >= activation
}
