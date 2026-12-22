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
	// Audit run-2: checkpoints are a monotonic ratchet. A proposer must not be
	// able to lower them below the parent: a lowered value would pass the
	// upward-only bound below while making the next honest header (which
	// carries the real, higher QPOS checkpoints) look like an oversized jump
	// and be rejected by every peer.
	if justifiedEpoch < parentJustifiedEpoch || finalizedEpoch < parentFinalizedEpoch {
		return false
	}
	// Parent bound: finality may advance at most one epoch per elapsed epoch
	// plus one within-epoch quorum step.
	allowance := headerEpoch - parentEpoch + 1
	if justifiedEpoch > parentJustifiedEpoch && justifiedEpoch-parentJustifiedEpoch > allowance {
		return false
	}
	if finalizedEpoch > parentFinalizedEpoch && finalizedEpoch-parentFinalizedEpoch > allowance {
		return false
	}
	return true
}
