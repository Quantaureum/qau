// Quantaureum Node source, version 1.0.0.
package consensus

import (
	"sort"

	"github.com/quantaureum/qau/types"
)

// R118-ETH-LIVENESS (2026-12-21): inactivity-based exclusion from proposer
// election — the Ethereum inactivity-leak idea adapted to a per-slot elected
// proposer.
//
// PROBLEM: the per-epoch proposer schedule is a deterministic permutation of
// the WHOLE validator set (legacy shuffle) or a stake-weighted draw over it
// (R102). Both keep assigning slots to a validator that is permanently dead
// (mainnet: a genesis seat whose host has been unreachable for weeks). Slots
// assigned to the dead seat simply produce nothing, so with 1 of 6 seats dead
// the chain loses ~1/6 of its slots and the observed block cadence degrades
// from 12s to ~19s even when every live validator is healthy. Adding more
// validators must not change the slot clock: Ethereum keeps its 12s slot with
// hundreds of thousands of validators because a validator that stops
// attesting stops being assigned duty (inactivity leak / ejection), not
// because the network tolerates missing slots.
//
// DESIGN (deterministic, activation-gated, fail-open):
//
//   - Evidence: each epoch's attestation census is committed on-chain in the
//     header of the epoch-boundary block (the block at the first slot of the
//     next epoch, slot % SlotsPerEpoch == 0). It lists every validator that
//     attested at least once during that epoch.
//   - Window: for target epoch E the gate consults evidence epochs
//     E-ProposerInactivityEvidenceLag (newest) down to
//     E-(ProposerInactivityEvidenceLag+ProposerInactivityWindowEpochs-1).
//     With lag=2 and window=2 that is epochs E-2 and E-3. E-2's census is
//     committed in the first block of epoch E-1, i.e. at least one whole
//     epoch before E begins, so every node has it in its block store before
//     it has to elect anyone for E.
//   - Rule: an active validator is EXCLUDED for epoch E when it attested in
//     NONE of the evidence epochs ("missed the whole window"). Missing a
//     single epoch (restart, transient network blip) does not exclude an
//     honest validator; a dead validator is excluded from epoch E as soon as
//     two full epochs have passed without a single attestation, and stays
//     excluded until it attests again.
//   - Fail-open: when NO evidence epoch is available (e.g. the boundary slot
//     was missed so no census was ever committed) or when the exclusion
//     would leave no eligible candidate, the gate returns nil and selection
//     is byte-identical to the legacy rule. Selection never dead-ends.
//   - Determinism: the gate is a pure function of the canonical chain (the
//     boundary block headers) and the validator set. Proposer and validators
//     apply the SAME rule in GetProposerForSlot (block path), the weighted
//     table builder (R102) and getProposerIndexForSlotUnlocked (census
//     path), so the committed census proposer equals the elected proposer.
//
// The per-QPOS fields live in block.go next to the R102 weighted-proposer
// cache; this file holds the gate logic, the configuration setters and the
// shared helpers.
const (
	// ProposerInactivityWindowEpochs is the number of consecutive evidence
	// epochs a validator must have ZERO attestations in to be excluded.
	ProposerInactivityWindowEpochs = 2

	// ProposerInactivityEvidenceLag is how many epochs behind the target
	// epoch the newest evidence epoch sits. Lag=2 means the newest census
	// used is epoch-2, committed on-chain by the first block of epoch-1 —
	// always available before epoch E starts.
	ProposerInactivityEvidenceLag = 2
)

// AttestationLivenessProvider returns the set of validator addresses that
// attested at least once during `epoch`, as committed by that epoch's
// on-chain attestation census. `liveness` is the live validator snapshot the
// caller is selecting over (live insertion order, read-only). A nil return
// means "evidence unavailable for this epoch" (boundary block missing,
// census absent or unreadable); the gate then fails open. An empty non-nil
// map means the census exists on chain but lists no attestations.
//
// CONTRACT: the provider MUST NOT call back into QPOS (it is invoked while
// the caller may hold q.mu) and MUST be deterministic for a given canonical
// chain so every node derives the same exclusion set.
type AttestationLivenessProvider func(epoch uint64, liveness []ValidatorLivenessEntry) map[types.Address]struct{}

// livenessGate is an unlocked snapshot of the QPOS liveness configuration.
type livenessGate struct {
	activation uint64
	provider   AttestationLivenessProvider
}

// SetProposerLivenessActivation installs the first epoch at which the
// inactivity exclusion applies. 0 keeps the legacy behavior. Call ONCE at
// node startup from config; every validator of the network MUST use the
// same value or the chain forks at the activation epoch. Cached weighted
// tables are dropped so the value takes effect immediately.
func (q *QPOS) SetProposerLivenessActivation(epoch uint64) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.proposerLivenessActivation != epoch {
		q.proposerLivenessActivation = epoch
		q.weightedCumCache = nil
	}
}

// GetProposerLivenessActivation returns the configured activation epoch
// (0 = disabled).
func (q *QPOS) GetProposerLivenessActivation() uint64 {
	q.mu.RLock()
	defer q.mu.RUnlock()
	return q.proposerLivenessActivation
}

// SetAttestationLivenessProvider installs the census evidence provider. It
// must be called before any proposer election for an epoch at/after the
// activation epoch. Cached weighted tables are dropped so the provider takes
// effect immediately.
func (q *QPOS) SetAttestationLivenessProvider(fn AttestationLivenessProvider) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.attestationLivenessProvider = fn
	q.weightedCumCache = nil
}

// livenessGateSnapshot copies the gate configuration under q.mu.RLock.
// Callers must NOT hold q.mu.
func (q *QPOS) livenessGateSnapshot() livenessGate {
	q.mu.RLock()
	defer q.mu.RUnlock()
	return livenessGate{activation: q.proposerLivenessActivation, provider: q.attestationLivenessProvider}
}

// livenessGateSnapshotLocked copies the gate configuration without locking.
// Callers MUST hold q.mu (RLock or Lock).
func (q *QPOS) livenessGateSnapshotLocked() livenessGate {
	return livenessGate{activation: q.proposerLivenessActivation, provider: q.attestationLivenessProvider}
}

// active reports whether the gate is enabled for the given epoch.
func (g livenessGate) active(epoch uint64) bool {
	return g.activation != 0 && epoch >= g.activation
}

// excluded returns the set of validator addresses excluded from proposer
// selection for `epoch`, or nil when the gate is off, evidence is
// unavailable, or applying it would leave no active candidate (fail-open).
//
// The provider is called with a lightweight (Address, Active) snapshot of
// the live validator list; it resolves census indices through the same
// canonical reward index domain the epoch-reward settlement uses.
func (g livenessGate) excluded(epoch uint64, validators *ValidatorSet) map[types.Address]struct{} {
	if !g.active(epoch) || g.provider == nil || validators == nil {
		return nil
	}
	if epoch < uint64(ProposerInactivityEvidenceLag+ProposerInactivityWindowEpochs) {
		return nil
	}
	live := validators.LivenessSnapshot()
	if len(live) == 0 {
		return nil
	}

	// Union of attested addresses over the evidence window. Any evidence
	// epoch counts as activity in the window.
	attested := make(map[types.Address]struct{})
	evidenceCount := 0
	for i := 0; i < ProposerInactivityWindowEpochs; i++ {
		evidenceEpoch := epoch - uint64(ProposerInactivityEvidenceLag+i)
		set := g.provider(evidenceEpoch, live)
		if set == nil {
			continue
		}
		evidenceCount++
		for addr := range set {
			attested[addr] = struct{}{}
		}
	}
	if evidenceCount == 0 {
		return nil
	}

	var excluded map[types.Address]struct{}
	remainingActive := 0
	missingActive := 0
	for i := range live {
		if !live[i].Active {
			continue
		}
		if _, ok := attested[live[i].Address]; !ok {
			if excluded == nil {
				excluded = make(map[types.Address]struct{})
			}
			excluded[live[i].Address] = struct{}{}
			missingActive++
		} else {
			remainingActive++
		}
	}
	if excluded == nil || remainingActive == 0 {
		// Everyone active would be excluded (or nobody is inactive): fail
		// open to the legacy rule instead of dead-ending proposer selection.
		return nil
	}
	// R118c-PARTIAL-EVIDENCE-GUARD (2026-12-21): when only PART of the
	// evidence window is available (a boundary census is missing), the
	// remaining census may itself be degraded (low participation during a
	// rolling restart). Only the unambiguous single-missing-validator case
	// may exclude then; two or more missing active validators fail open so an
	// honest validator absent from a degraded census is not stripped of its
	// slots for one or two epochs (observed with a live validator after a
	// restart while the other evidence boundary was missed). A COMPLETE window
	// keeps the full union rule, which tolerates one missed epoch per
	// validator and supports excluding multiple dead seats.
	if evidenceCount < ProposerInactivityWindowEpochs && missingActive > 1 {
		return nil
	}
	return excluded
}

// proposerLivenessExcludedIdx reports whether validator index idx is in the
// liveness-excluded address set. A nil/empty set never excludes anyone.
func proposerLivenessExcludedIdx(excluded map[types.Address]struct{}, validators *ValidatorSet, idx int) bool {
	if len(excluded) == 0 || validators == nil {
		return false
	}
	addr, ok := validators.ValidatorAddressAt(idx)
	if !ok {
		return false
	}
	_, found := excluded[addr]
	return found
}

// CanonicalLivenessOrder returns the liveness snapshot in the census index
// domain for the given epoch: address-sorted when the canonical epoch-reward
// order is active for that epoch, otherwise unchanged (identity, no copy).
// This mirrors CanonicalRewardValidators / CanonicalizeCensusIndices so the
// node-side evidence resolver maps census ValidatorIndex values through the
// exact same order epoch-reward settlement resolves them against.
func CanonicalLivenessOrder(epoch uint64, live []ValidatorLivenessEntry) []ValidatorLivenessEntry {
	if !EpochRewardsUseCanonicalOrder(epoch) {
		return live
	}
	sorted := append([]ValidatorLivenessEntry(nil), live...)
	sort.Slice(sorted, func(i, j int) bool {
		return validatorAddressLess(sorted[i].Address, sorted[j].Address)
	})
	return sorted
}
