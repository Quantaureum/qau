// Quantaureum Node source, version 1.0.0.
// Package node provides the main node implementation for Quantaureum.
package node

import "sync/atomic"

// R136-PROPOSER-ROOT-SELF-CHECK: activation gate for the producer-side
// empty-block state-root self-check in buildBlock.
//
// Background: an empty non-boundary block (len(txs)==0 and
// slot%SlotsPerEpoch!=0) has an identity state transition — its header state
// root must equal the parent header's state root. A producer whose local
// state has diverged from the chain lineage (lost epoch-boundary rewards,
// order-skewed reward crediting, replay/restoration gaps, ...) stamps its own
// divergent root into every block it proposes, and no local mechanism ever
// notices. That is exactly the 2026-10-09 epoch-7110 proposer divergence
// (validator 607c2d...): ~48k empty proposals carried an unreproducible root
// into the immutable chain, wedging every strict replayer at the first such
// header. The operational evidence lives in the internal incident records
// (not part of this repository).
//
// The check is a consensus-semantics change on the producing path (it stops
// block production where the legacy code stamped and signed), so it is gated
// the same way as M4-F4 and CENSUS-PROP-STRICT:
//
//	0 (the default) disables the check entirely — the legacy stamp-and-sign
//	behavior runs byte-for-byte as before.
//
// Arm it only at a coordinated network upgrade: set a FUTURE epoch (above the
// current tip) and use the SAME value on every validator. A divergent value
// changes which blocks a producer is willing to sign, so a lone armed node
// skips slots the others fill (liveness loss, not a fork — the check never
// stamps a different root; it only refuses to stamp).
var proposerRootSelfCheckActivation atomic.Uint64

// SetProposerRootSelfCheckActivation installs the activation epoch for the
// producer's empty-block root self-check. 0 (the default) keeps the legacy
// stamp-and-sign behavior for every epoch. It must be set from node startup
// config, before any block is produced.
func SetProposerRootSelfCheckActivation(epoch uint64) {
	proposerRootSelfCheckActivation.Store(epoch)
}

// ProposerRootSelfCheckActivation returns the configured activation epoch
// (0 = disabled).
func ProposerRootSelfCheckActivation() uint64 {
	return proposerRootSelfCheckActivation.Load()
}

// ProposerRootSelfCheckActive reports whether the producer-side empty-block
// root self-check applies to blocks of the given epoch.
func ProposerRootSelfCheckActive(epoch uint64) bool {
	activation := proposerRootSelfCheckActivation.Load()
	return activation != 0 && epoch >= activation
}
