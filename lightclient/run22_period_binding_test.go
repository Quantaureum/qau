// Quantaureum Node source, version 1.0.0.
package lightclient

import (
	"errors"
	"testing"

	"github.com/quantaureum/qau/consensus"
)

// Regression test for
// qau/lightclient/sync-committee-header-period-unbound
// (fresh-2026-12-16 run-22): a sync committee loaded for one period must not
// verify headers whose epoch belongs to another period.
func TestRun22SyncCommitteeHeaderPeriodBound(t *testing.T) {
	_, members := newTestCommittee(t, 3)
	pubKeys := make([][]byte, 0, len(members))
	for _, kp := range members {
		pubKeys = append(pubKeys, kp.Public.Bytes())
	}

	const headerPeriod = uint64(2)
	headerEpoch := headerPeriod*consensus.SyncCommitteePeriod + 17

	v := NewSyncCommitteeVerifier()
	v.UpdateCurrentCommittee(&SyncCommitteeInfo{
		Period:           headerPeriod,
		ValidatorPubKeys: pubKeys,
	})
	h := testHeader()
	h.ChainID = 1668
	h.Epoch = headerEpoch
	h.Slot = 99
	signedHeader(t, h, []int{0, 1, 2}, members)
	if err := v.VerifyBlockHeader(h); err != nil {
		t.Fatalf("honest header in matching period rejected: %v", err)
	}

	// The same (validly signed) header must be rejected when the loaded
	// committee belongs to a different period.
	v.UpdateCurrentCommittee(&SyncCommitteeInfo{
		Period:           headerPeriod - 1,
		ValidatorPubKeys: pubKeys,
	})
	err := v.VerifyBlockHeader(h)
	if !errors.Is(err, ErrSyncCommitteePeriodMismatch) {
		t.Fatalf("header verified against wrong-period committee: err=%v, want ErrSyncCommitteePeriodMismatch", err)
	}
}
