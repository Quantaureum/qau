package node

import "testing"

func TestGHSAXwvpExecutionChainIDActivation(t *testing.T) {
	if got := executionChainID(0, 100, 1668); got != 0 {
		t.Fatalf("unarmed activation returned %d, want 0", got)
	}
	if got := executionChainID(50, 49, 1668); got != 0 {
		t.Fatalf("pre-activation returned %d, want 0", got)
	}
	if got := executionChainID(50, 50, 1668); got != 1668 {
		t.Fatalf("post-activation returned %d, want 1668", got)
	}
}
