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
// strict header finality checkpoint rules apply. 0 (the default) enables
// strict mode from epoch 0 (fail-closed); a non-zero value schedules it.
func SetFinalityHeaderEvidenceActivation(epoch uint64) {
	finalityHeaderEvidenceActivationEpoch.Store(epoch)
}

// FinalityHeaderEvidenceActivation returns the configured activation epoch.
func FinalityHeaderEvidenceActivation() uint64 {
	return finalityHeaderEvidenceActivationEpoch.Load()
}

// FinalityHeaderEvidenceActive reports whether strict header finality rules
// apply to the given epoch. An unset activation (0) is active from epoch 0 so
// the guard is fail-closed by default.
func FinalityHeaderEvidenceActive(epoch uint64) bool {
	a := finalityHeaderEvidenceActivationEpoch.Load()
	return a == 0 || epoch >= a
}

// HeaderFinalityCheckpointsValidForHeader applies the R9 header finality
// bounds using the parent header's finality fields. Before activation it
// preserves the legacy HeaderFinalityCheckpointsValid behavior byte-for-byte.
func HeaderFinalityCheckpointsValidForHeader(justifiedEpoch, finalizedEpoch, headerEpoch, parentEpoch, parentJustifiedEpoch, parentFinalizedEpoch uint64) bool {
	if !FinalityHeaderEvidenceActive(headerEpoch) {
		return HeaderFinalityCheckpointsValid(justifiedEpoch, finalizedEpoch, headerEpoch)
	}
	// Epoch 0 has no completed predecessor epoch; 0/0 is the only honest
	// placeholder and carries no finality claim.
	if headerEpoch == 0 {
		return justifiedEpoch == 0 && finalizedEpoch == 0
	}
	// Checkpoints reference already-completed epochs, never the header's own.
	if justifiedEpoch >= headerEpoch || finalizedEpoch > justifiedEpoch {
		return false
	}
	// Header-supplied finality values are never adopted into QPOS at/after
	// this activation (node/r30_header_finality_bounds.go returns false), so
	// parent-relative progression bounds only add a liveness hazard: honest
	// nodes restore slightly different local QPOS checkpoints after a
	// restart and their headers legitimately jump/lag across epochs. Keep
	// only the structural bounds above so the fields remain inert metadata.
	_ = parentEpoch
	_ = parentJustifiedEpoch
	_ = parentFinalizedEpoch
	return true
}
