// Quantaureum Node source, version 1.0.0.
package consensus

import "testing"

func TestAuditRun2FinalityCheckpointsCannotDecrease(t *testing.T) {
	prev := FinalityHeaderEvidenceActivation()
	SetFinalityHeaderEvidenceActivation(10)
	t.Cleanup(func() { SetFinalityHeaderEvidenceActivation(prev) })

	// Structural bounds remain active: checkpoints must reference past epochs
	// and finalized must not exceed justified. Values are inert because
	// adoption is disabled, so parent-relative jumps from differing per-node
	// restored checkpoints are allowed (rejecting them stalled the chain).
	if HeaderFinalityCheckpointsValidForHeader(12, 10, 12, 12, 10, 9) {
		t.Fatal("current-epoch justified checkpoint was accepted")
	}
	if HeaderFinalityCheckpointsValidForHeader(10, 11, 12, 12, 10, 9) {
		t.Fatal("finalized > justified was accepted")
	}
	if !HeaderFinalityCheckpointsValidForHeader(10, 9, 12, 12, 10, 9) {
		t.Fatal("valid structural checkpoints were rejected")
	}
	if !HeaderFinalityCheckpointsValidForHeader(0, 0, 12, 12, 10, 9) {
		t.Fatal("inert lowered header checkpoints should pass structural validation")
	}
	if !HeaderFinalityCheckpointsValidForHeader(11, 10, 12, 12, 10, 9) {
		t.Fatal("per-node checkpoint jump across the parent should pass structural validation")
	}
}
