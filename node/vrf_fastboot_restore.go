// Quantaureum Node source, version 1.0.0.
package node

import (
	"github.com/quantaureum/qau/consensus"
	"github.com/quantaureum/qau/types"
)

// restoreFastbootVRFAccumulators installs the R111 fastboot checkpoint into
// QPOS, recording the producing header height alongside each accumulator.
//
// Run-14 audit: restoring through SetEpochVRFAccumulator left every restored
// epoch at height 0, so after a restart mid-epoch parents compared against
// the restored tip value looked "recorded at or below the parent height" and
// re-enabled the 8-reject heal gate. The checkpoint validated against the tip
// block carries its producing height; entries persisted with a height restore
// that height; legacy entries without a height stay unknown (0), which the
// heal gate treats as fail-closed.
func restoreFastbootVRFAccumulators(qpos *consensus.QPOS, accs map[uint64]types.Hash, heights map[uint64]uint64, tipEpoch, tipHeight uint64) int {
	if qpos == nil {
		return 0
	}
	restored := 0
	for e, acc := range accs {
		if e > tipEpoch {
			continue
		}
		h := heights[e]
		if e == tipEpoch {
			h = tipHeight
		}
		qpos.SetEpochVRFAccumulatorAtHeight(e, acc, h)
		restored++
	}
	return restored
}
