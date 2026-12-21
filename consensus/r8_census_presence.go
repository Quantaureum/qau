// Quantaureum Node source, version 1.0.0.
package consensus

import "sync/atomic"

// R8-GHSA-mf75-3m76-43c8: epoch-boundary attestation census presence gate.
//
// Before activation, a boundary block with no census (or an empty census
// producing zero TotalRewards) skipped ApplyEpochRewards entirely, including
// inactivity penalties and the EpochRewardApplied marker. From the activation
// epoch onward boundary blocks must carry a well-formed non-empty census, and
// zero-reward epochs still settle penalties. 0 disables the strict mode for
// all epochs (historical replay stays byte-identical).
var epochRewardsCensusPresenceActivationEpoch atomic.Uint64

// SetEpochRewardsCensusPresenceActivation sets the first epoch for strict
// census presence/settlement. 0 disables strict mode.
func SetEpochRewardsCensusPresenceActivation(epoch uint64) {
	epochRewardsCensusPresenceActivationEpoch.Store(epoch)
}

// EpochRewardsCensusPresenceActivation returns the configured activation
// epoch (0 = disabled).
func EpochRewardsCensusPresenceActivation() uint64 {
	return epochRewardsCensusPresenceActivationEpoch.Load()
}

// EpochRewardsCensusPresenceActive reports whether strict census presence and
// settlement rules apply to the given epoch.
func EpochRewardsCensusPresenceActive(epoch uint64) bool {
	a := epochRewardsCensusPresenceActivationEpoch.Load()
	return a != 0 && epoch >= a
}
