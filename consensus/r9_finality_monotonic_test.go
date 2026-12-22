// Quantaureum Node source, version 1.0.0.
package consensus

import "testing"

func TestAuditRun2FinalityCheckpointsCannotDecrease(t *testing.T) {
	prev := FinalityHeaderEvidenceActivation()
	SetFinalityHeaderEvidenceActivation(10)
	t.Cleanup(func() { SetFinalityHeaderEvidenceActivation(prev) })

	// A proposer in epoch 12 tries to lower both checkpoints to zero. The
	// parent carried legitimate checkpoints (10, 9); lowering them would make
	// the next honest header with the real QPOS values look like an oversized
	// jump. The monotonic guard must reject the lowered header.
	if HeaderFinalityCheckpointsValidForHeader(0, 0, 12, 12, 10, 9) {
		t.Fatal("lowered finality checkpoints were accepted")
	}
	if HeaderFinalityCheckpointsValidForHeader(10, 0, 12, 12, 10, 9) {
		t.Fatal("lowered finalized checkpoint was accepted")
	}
	if !HeaderFinalityCheckpointsValidForHeader(10, 9, 12, 12, 10, 9) {
		t.Fatal("valid monotonic checkpoints were rejected")
	}
}
