package consensus

import (
	"testing"

	"github.com/quantaureum/qau/types"
)

// R25: a reorg that rewrites the attestation census must drop the cached
// weighted proposer tables (which fold the liveness exclusion set).
func TestR25_ReorgClearsWeightedProposerCache(t *testing.T) {
	qpos, _, _ := setupStardustWithQTD(t, 3)
	qpos.mu.Lock()
	qpos.weightedCumCache = map[uint64]*weightedEpochTable{1: {}, 2: {}}
	qpos.mu.Unlock()

	qpos.ReanchorSlotRoots(map[uint64]types.Hash{39: {0x39}, 41: {0x41}}, nil)

	qpos.mu.RLock()
	n := len(qpos.weightedCumCache)
	qpos.mu.RUnlock()
	if n != 0 {
		t.Fatalf("weightedCumCache still has %d entries after reorg", n)
	}
}
