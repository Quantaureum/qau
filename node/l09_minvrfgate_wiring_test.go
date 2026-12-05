package node

import (
	"errors"
	"testing"

	"github.com/quantaureum/qau/rollup"
	"github.com/quantaureum/qau/types"
)

// l09ZeroSeedProvider always returns the zero epoch seed (bootstrap state).
type l09ZeroSeedProvider struct {
	validators []types.Address
}

func (p *l09ZeroSeedProvider) GetValidators() []types.Address       { return p.validators }
func (p *l09ZeroSeedProvider) GetCurrentEpoch() uint64              { return 1 }
func (p *l09ZeroSeedProvider) GetEpochSeed(epoch uint64) types.Hash { return types.Hash{} }

// AUDIT FIX (node/rollup-minvrfepoch-zero): the node wiring applies
// RollupMinVRFEpochActivation unconditionally. The zero value means "gate
// from genesis" (fail closed on a zero seed), NOT "gate off": the shipped
// default no longer leaves the predictable keccak256(epoch) fallback
// unbounded. The legacy behavior requires the explicit
// rollup.MinVRFEpochDisabled sentinel.
func TestL09_MinVRFEpochGateDefaultFailsClosed(t *testing.T) {
	if got := rollup.DefaultRollupConfig().MinVRFEpochActivation; got != 0 {
		t.Fatalf("default minVRFEpoch activation is %d, want 0 (= gate from genesis)", got)
	}
	var cfg Config
	if cfg.RollupMinVRFEpochActivation != 0 {
		t.Fatalf("zero-value node config must mean gate-from-genesis, got %d", cfg.RollupMinVRFEpochActivation)
	}

	provider := &l09ZeroSeedProvider{validators: []types.Address{{0x01}, {0x02}, {0x03}}}
	wired := rollup.NewQPOSSequencerElector(provider)
	wired.SetMinVRFEpoch(cfg.RollupMinVRFEpochActivation)

	for _, epoch := range []uint64{0, 1, 7, 1000000} {
		if _, err := wired.GetCurrentSequencer(epoch); !errors.Is(err, rollup.ErrVRFSeedNotAvailable) {
			t.Fatalf("epoch %d: the default config must defer election on a zero seed, got %v", epoch, err)
		}
	}
}

// AUDIT FIX: the explicit sentinel is the only way to restore the legacy
// unbounded fallback, and it elects exactly the legacy index.
func TestL09_MinVRFEpochDisabledSentinelRestoresLegacy(t *testing.T) {
	provider := &l09ZeroSeedProvider{validators: []types.Address{{0x01}, {0x02}, {0x03}}}

	bare := rollup.NewQPOSSequencerElector(provider)
	bare.SetMinVRFEpoch(rollup.MinVRFEpochDisabled)

	wired := rollup.NewQPOSSequencerElector(provider)
	var cfg Config
	cfg.RollupMinVRFEpochActivation = rollup.MinVRFEpochDisabled
	wired.SetMinVRFEpoch(cfg.RollupMinVRFEpochActivation)

	for _, epoch := range []uint64{0, 1, 7, 1000000} {
		want, err := bare.GetCurrentSequencer(epoch)
		if err != nil {
			t.Fatalf("sentinel elector failed for epoch %d: %v", epoch, err)
		}
		got, err := wired.GetCurrentSequencer(epoch)
		if err != nil {
			t.Fatalf("epoch %d: disabled sentinel must not defer election: %v", epoch, err)
		}
		if got != want {
			t.Fatalf("epoch %d: sentinel changed the elected sequencer: got %x want %x", epoch, got, want)
		}
	}
}
