// Quantaureum Node source, version 1.0.0.
package consensus

import "sync/atomic"

// R9-GHSA-cgm6-j7c3-fvjc: epoch-gated guard against unverified header finality
// checkpoint claims.
//
// HeaderFinalityCheckpointsValid historically only bounded justified/finalized
// by the header's own epoch, which let a single proposer stamp the current
// epoch as both justified and finalized. From the activation epoch onward:
//   - header checkpoint epochs must be strictly in the past
//     (justifiedEpoch < headerEpoch),
//   - finalizedEpoch <= justifiedEpoch,
//   - the claimed epochs may not jump more than one epoch per elapsed epoch
//     plus one within-epoch step relative to the parent header.
//
// Nodes additionally stop adopting header-supplied finality altogether once
// active (see node/r30_header_finality_bounds.go): local finality advances only
// through quorum-verified attestations (QPOS.tryUpdateFinality).
var finalityHeaderEvidenceActivationEpoch atomic.Uint64

// SetFinalityHeaderEvidenceActivation sets the first epoch at which the
// strict header finality checkpoint rules apply. 0 disables strict mode.
func SetFinalityHeaderEvidenceActivation(epoch uint64) {
	finalityHeaderEvidenceActivationEpoch.Store(epoch)
}

// FinalityHeaderEvidenceActivation returns the configured activation epoch.
func FinalityHeaderEvidenceActivation() uint64 {
	return finalityHeaderEvidenceActivationEpoch.Load()
}

// FinalityHeaderEvidenceActive reports whether strict header finality rules
// apply to the given epoch.
func FinalityHeaderEvidenceActive(epoch uint64) bool {
	a := finalityHeaderEvidenceActivationEpoch.Load()
	return a != 0 && epoch >= a
}

// HeaderFinalityCheckpointsValidForHeader applies the R9 header finality
// bounds using the parent header's finality fields. Before activation it
// preserves the legacy HeaderFinalityCheckpointsValid behavior byte-for-byte.
func HeaderFinalityCheckpointsValidForHeader(justifiedEpoch, finalizedEpoch, headerEpoch, parentEpoch, parentJustifiedEpoch, parentFinalizedEpoch uint64) bool {
	if !FinalityHeaderEvidenceActive(headerEpoch) {
		return HeaderFinalityCheckpointsValid(justifiedEpoch, finalizedEpoch, headerEpoch)
	}
	// Checkpoints reference already-completed epochs, never the header's own.
	if justifiedEpoch >= headerEpoch || finalizedEpoch > justifiedEpoch {
		return false
	}
	if parentEpoch > headerEpoch {
		return false
	}
	// Parent bound: finality may advance or retreat at most one epoch per
	// elapsed epoch plus one within-epoch step. Audit run-2 originally
	// rejected *any* decrease relative to the parent, but honest QPOS
	// justified/finalized values can legitimately lag a parent header by one
	// epoch (post-activation adoption is disabled and local quorum
	// attestations can arrive at slightly different times per node), which
	// would reject honest blocks and halt the chain. Bounding the absolute
	// change in either direction still rejects a proposer dropping
	// checkpoints to zero/1 (the wedge described by the audit) while
	// tolerating honest one-step lag.
	allowance := headerEpoch - parentEpoch + 1
	if justifiedEpoch > parentJustifiedEpoch && justifiedEpoch-parentJustifiedEpoch > allowance {
		return false
	}
	if parentJustifiedEpoch > justifiedEpoch && parentJustifiedEpoch-justifiedEpoch > allowance {
		return false
	}
	if finalizedEpoch > parentFinalizedEpoch && finalizedEpoch-parentFinalizedEpoch > allowance {
		return false
	}
	if parentFinalizedEpoch > finalizedEpoch && parentFinalizedEpoch-finalizedEpoch > allowance {
		return false
	}
	return true
}
