// Quantaureum Node source, version 1.0.0.
package parallel

import (
	"testing"

	"github.com/quantaureum/qau/qvm"
)

// Regression test for
// qau.qvm.parallel.adapter-snapshot-revert-omits-accesslist-and-selfdestruct-rollback
// (fresh-2026-12-16 run-27): reverting a nested frame must restore the
// adapter-local EIP-2929 access-list and SELFDESTRUCT state.
func TestRun27AdapterSnapshotRestoresAccessListAndSelfDestruct(t *testing.T) {
	base := newMinimalMockState()
	adapter := newQVMStateDBAdapter(base)

	warmAddr := qvm.Address{0x01}
	warmSlot := qvm.Hash{0xAA}
	adapter.AddAddressToAccessList(warmAddr)
	adapter.AddSlotToAccessList(warmAddr, warmSlot)
	adapter.SelfDestruct(warmAddr)

	snap := adapter.Snapshot()
	if snap < 0 {
		t.Fatalf("Snapshot returned negative id %d", snap)
	}

	revertedAddr := qvm.Address{0x02}
	revertedSlot := qvm.Hash{0xBB}
	adapter.AddAddressToAccessList(revertedAddr)
	adapter.AddSlotToAccessList(revertedAddr, revertedSlot)
	adapter.SelfDestruct(revertedAddr)

	adapter.RevertToSnapshot(snap)

	if !adapter.AddressInAccessList(warmAddr) {
		t.Fatal("pre-snapshot warm address lost on revert")
	}
	if in, warm := adapter.SlotInAccessList(warmAddr, warmSlot); !in || !warm {
		t.Fatalf("pre-snapshot warm slot lost on revert: in=%v warm=%v", in, warm)
	}
	if !adapter.HasSelfDestructed(warmAddr) {
		t.Fatal("pre-snapshot selfdestruct flag lost on revert")
	}

	if adapter.AddressInAccessList(revertedAddr) {
		t.Fatal("reverted frame's warmed address survived RevertToSnapshot")
	}
	if in, warm := adapter.SlotInAccessList(revertedAddr, revertedSlot); in || warm {
		t.Fatalf("reverted frame's warmed slot survived RevertToSnapshot: in=%v warm=%v", in, warm)
	}
	if adapter.HasSelfDestructed(revertedAddr) {
		t.Fatal("reverted frame's SELFDESTRUCT flag survived RevertToSnapshot")
	}
}
