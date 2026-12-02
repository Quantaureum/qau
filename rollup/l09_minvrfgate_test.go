package rollup

import (
	"errors"
	"testing"

	"github.com/quantaureum/qau/types"
)

// l09Provider is a minimal ValidatorSetProvider whose epoch seed is always the
// zero hash, i.e. the bootstrap state the P3-RL-05 gate is about.
type l09Provider struct {
	validators []types.Address
	epoch      uint64
}

func (p *l09Provider) GetValidators() []types.Address { return p.validators }
func (p *l09Provider) GetCurrentEpoch() uint64        { return p.epoch }
func (p *l09Provider) GetEpochSeed(uint64) types.Hash { return types.Hash{} }

func newL09Provider() *l09Provider {
	return &l09Provider{
		validators: []types.Address{{0x01}, {0x02}, {0x03}},
		epoch:      7,
	}
}

// AUDIT FIX (node/rollup-minvrfepoch-zero): the zero value is no longer an
// implicit "gate off". A default-constructed elector (minVRFEpoch == 0) must
// FAIL CLOSED on a zero seed for every epoch instead of falling back to the
// publicly predictable keccak256(epoch) % n index.
func TestL09_DefaultFailsClosedOnZeroSeed(t *testing.T) {
	e := NewQPOSSequencerElector(newL09Provider())

	for _, epoch := range []uint64{0, 1, 7, 1000000} {
		if _, err := e.GetCurrentSequencer(epoch); !errors.Is(err, ErrVRFSeedNotAvailable) {
			t.Fatalf("epoch %d: default (0 = from genesis) must defer election on a zero seed, got %v", epoch, err)
		}
		if _, err := e.GetNextSequencer(epoch); !errors.Is(err, ErrVRFSeedNotAvailable) {
			t.Fatalf("next epoch %d: default (0 = from genesis) must defer election on a zero seed, got %v", epoch, err)
		}
	}
}

// AUDIT FIX: the legacy unbounded fallback is available only through the
// explicit MinVRFEpochDisabled sentinel, and it elects exactly the pre-audit
// keccak256(epoch) index.
func TestL09_MinVRFEpochDisabledRestoresLegacyFallback(t *testing.T) {
	e := NewQPOSSequencerElector(newL09Provider())
	e.SetMinVRFEpoch(MinVRFEpochDisabled)

	addrs := e.getValidators()
	for _, epoch := range []uint64{0, 1, 7, 1000000} {
		got, err := e.GetCurrentSequencer(epoch)
		if err != nil {
			t.Fatalf("epoch %d: disabled sentinel must elect via the legacy fallback, got %v", epoch, err)
		}
		want := addrs[computeSequencerIndex(epoch, types.Hash{}, len(addrs))]
		if got != want {
			t.Fatalf("epoch %d: legacy fallback sequencer = %x, want %x", epoch, got, want)
		}
	}
}

// AUDIT L-09: with a positive activation the gate fires at/above the
// threshold, while epochs below it keep the bootstrap fallback.
func TestL09_MinVRFEpochPositiveDefersElection(t *testing.T) {
	e := NewQPOSSequencerElector(newL09Provider())
	e.SetMinVRFEpoch(1)

	if _, err := e.GetCurrentSequencer(100); !errors.Is(err, ErrVRFSeedNotAvailable) {
		t.Fatalf("expected ErrVRFSeedNotAvailable, got %v", err)
	}
	if _, err := e.GetNextSequencer(0); !errors.Is(err, ErrVRFSeedNotAvailable) {
		t.Fatalf("expected ErrVRFSeedNotAvailable from GetNextSequencer, got %v", err)
	}

	// Epoch 0 is below the threshold: bootstrap fallback stays legal.
	if _, err := e.GetCurrentSequencer(0); err != nil {
		t.Fatalf("epoch 0 must keep the bootstrap fallback: %v", err)
	}
}
