// Quantaureum Node source, version 1.0.0.
package node

import (
	"math/big"
	"testing"

	"github.com/quantaureum/qau/consensus"
	"github.com/quantaureum/qau/encoding"
	"github.com/quantaureum/qau/types"
)

// R9-GHSA-cgm6-j7c3-fvjc: once active, header-supplied finality epochs are
// never adopted into QPOS.
func TestR9_HeaderFinalityAdoptionDisabledWhenActive(t *testing.T) {
	old := consensus.FinalityHeaderEvidenceActivation()
	SetFinalityHeaderEvidenceActivation := consensus.SetFinalityHeaderEvidenceActivation
	SetFinalityHeaderEvidenceActivation(10)
	t.Cleanup(func() { SetFinalityHeaderEvidenceActivation(old) })

	vs, err := consensus.NewValidatorSet([]*consensus.Validator{{
		Address: types.Address{0x11}, Stake: big.NewInt(1000), Active: true,
	}})
	if err != nil {
		t.Fatal(err)
	}
	q, err := consensus.NewQPOS(vs)
	if err != nil {
		t.Fatal(err)
	}
	n := &Node{}
	h := &encoding.BlockHeader{Slot: 10 * consensus.SlotsPerEpoch, Epoch: 10, JustifiedEpoch: 9, FinalizedEpoch: 8}
	if n.adoptHeaderFinality(q, h, types.Hash{0x01}) {
		t.Fatal("active epoch must not adopt unverified header finality")
	}
	if q.GetJustifiedEpoch() != 0 || q.GetFinalizedEpoch() != 0 {
		t.Fatalf("QPOS finality mutated by header claim: just=%d fin=%d", q.GetJustifiedEpoch(), q.GetFinalizedEpoch())
	}

	// Unset activation (0) is fail-closed: header finality is still never adopted.
	SetFinalityHeaderEvidenceActivation(0)
	q2, _ := consensus.NewQPOS(vs)
	if n.adoptHeaderFinality(q2, h, types.Hash{0x01}) {
		t.Fatal("unset activation must not adopt unverified header finality")
	}
	if q2.GetJustifiedEpoch() != 0 || q2.GetFinalizedEpoch() != 0 {
		t.Fatalf("QPOS finality mutated by header claim: just=%d fin=%d", q2.GetJustifiedEpoch(), q2.GetFinalizedEpoch())
	}
}
