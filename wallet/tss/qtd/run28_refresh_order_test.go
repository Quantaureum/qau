package qtd

import "testing"

// R28: the refresh commitment must be independent of the caller's participant
// list order and must match ComputeRefreshCommitment's sorted-map digest.
func TestR28_RefreshCommitmentSortedParticipantOrder(t *testing.T) {
	ids := []int{3, 1, 2}
	d, err := GenerateRefreshDeltasWithThreshold(1, ids, 2, 1, 1, 1)
	if err != nil {
		t.Fatalf("GenerateRefreshDeltasWithThreshold: %v", err)
	}
	if !VerifyRefreshCommitment(d) {
		t.Fatal("refresh commitment does not verify (participant order mismatch)")
	}
	if got, want := string(d.Commitment), string(ComputeRefreshCommitment(d)); got != want {
		t.Fatalf("commitment mismatch: got %x want %x", d.Commitment, ComputeRefreshCommitment(d))
	}
}
