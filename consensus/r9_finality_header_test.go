// Quantaureum Node source, version 1.0.0.
package consensus

import "testing"

// R9-GHSA-cgm6-j7c3-fvjc: header finality checkpoint bounds at activation.
func TestR9_HeaderFinalityCheckpointsForHeader(t *testing.T) {
	old := FinalityHeaderEvidenceActivation()
	SetFinalityHeaderEvidenceActivation(0)
	t.Cleanup(func() { SetFinalityHeaderEvidenceActivation(old) })

	// Before activation legacy bounds apply (current-epoch claims allowed by old rule).
	if !HeaderFinalityCheckpointsValidForHeader(9, 9, 9, 8, 8, 8) {
		t.Fatal("legacy epoch below activation must keep legacy behavior")
	}

	SetFinalityHeaderEvidenceActivation(10)
	cases := []struct {
		name                      string
		just, fin, he, pe, pj, pf uint64
		want                      bool
	}{
		{"valid-past-checkpoints", 9, 8, 10, 9, 8, 7, true},
		{"current-epoch-justified-rejected", 10, 10, 10, 9, 8, 7, false},
		{"current-epoch-justified-equal-header", 10, 9, 10, 9, 8, 7, false},
		{"finalized-gt-justified-rejected", 9, 10, 10, 9, 8, 7, false},
		{"parent-bound-justified-jump-rejected", 9, 8, 10, 10, 7, 6, false},
		{"parent-bound-huge-jump-rejected", 9, 8, 10, 9, 0, 0, false},
		{"inactive-below-activation", 9, 8, 9, 8, 7, 6, true},
	}
	for _, tc := range cases {
		if got := HeaderFinalityCheckpointsValidForHeader(tc.just, tc.fin, tc.he, tc.pe, tc.pj, tc.pf); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}
