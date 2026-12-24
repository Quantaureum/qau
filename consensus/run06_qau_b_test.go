// Quantaureum Node source, version 1.0.0.
package consensus

import (
	"bytes"
	"testing"

	"github.com/quantaureum/qau/types"
)

// R06-QAU-B regression tests: the header finality guard and the QTD sealer
// binding must be fail-closed when their activation epoch is left unset (0).

func TestRun06QauB_HeaderFinalityFailClosedByDefault(t *testing.T) {
	old := FinalityHeaderEvidenceActivation()
	SetFinalityHeaderEvidenceActivation(0)
	t.Cleanup(func() { SetFinalityHeaderEvidenceActivation(old) })

	if !FinalityHeaderEvidenceActive(0) || !FinalityHeaderEvidenceActive(100) {
		t.Fatal("unset activation must enable the header finality guard for every epoch")
	}
	if HeaderFinalityCheckpointsValidForHeader(9, 9, 9, 8, 8, 8) {
		t.Fatal("current-epoch finality claims must be rejected with default configuration")
	}
	if !HeaderFinalityCheckpointsValidForHeader(8, 7, 9, 8, 7, 6) {
		t.Fatal("past-epoch checkpoints must remain valid")
	}
	if !HeaderFinalityCheckpointsValidForHeader(0, 0, 0, 0, 0, 0) {
		t.Fatal("genesis-epoch 0/0 placeholder must remain valid")
	}
	if HeaderFinalityCheckpointsValidForHeader(1, 0, 0, 0, 0, 0) {
		t.Fatal("genesis-epoch non-zero checkpoints must be rejected")
	}
}

func TestRun06QauB_SealerBindingFailClosedByDefault(t *testing.T) {
	old := QTDSealerBindingActivation()
	SetQTDSealerBindingActivation(0)
	t.Cleanup(func() { SetQTDSealerBindingActivation(old) })

	var bh types.Hash
	for i := range bh {
		bh[i] = byte(i + 1)
	}
	const chainID, epoch, slot = uint64(1668), uint64(5), uint64(160)

	if !qtdSealerBindingActive(epoch) {
		t.Fatal("unset activation must enable sealer-list binding for every epoch")
	}
	if bytes.Equal(qtdSignedMessageFor(chainID, epoch, slot, bh, []int{9}),
		qtdSignedMessage(chainID, epoch, slot, bh)) {
		t.Fatal("seal message must bind the sealer list with default configuration")
	}
}
