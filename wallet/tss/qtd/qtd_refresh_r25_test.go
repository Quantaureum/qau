// Quantaureum Node source, version 1.0.0.
package qtd

import (
	"errors"
	"testing"
)

func TestR25_QTDRefreshDeltasAreDegreeBounded(t *testing.T) {
	const threshold, total = 3, 5
	ids := []int{1, 2, 3, 4, 5}
	d, err := GenerateRefreshDeltasWithThreshold(1, ids, threshold, Dilithium3L, Dilithium3K, Dilithium3K)
	if err != nil {
		t.Fatalf("GenerateRefreshDeltasWithThreshold failed: %v", err)
	}
	if err := verifyDegreeBoundedZeroSharing(d.S1Deltas, threshold); err != nil {
		t.Fatalf("s1 deltas are not degree bounded: %v", err)
	}
	if err := verifyDegreeBoundedZeroSharing(d.S2Deltas, threshold); err != nil {
		t.Fatalf("s2 deltas are not degree bounded: %v", err)
	}
	if err := verifyDegreeBoundedZeroSharing(d.T0Deltas, threshold); err != nil {
		t.Fatalf("t0 deltas are not degree bounded: %v", err)
	}
	for _, subset := range [][]int{{1, 2, 3}, {2, 4, 5}, {1, 3, 5}} {
		zero := make(PolyVec, Dilithium3L)
		for _, id := range subset {
			zero = VecAdd(zero, VecScalarMul(d.S1Deltas[id], lagrangeCoeff(id, subset)))
		}
		if !isPolyVecZero(zero) {
			t.Fatalf("threshold subset %v does not interpolate to a zero s1 delta", subset)
		}
	}
}

func TestR25_QTDRefreshRejectsNonDegreeBoundedDeltas(t *testing.T) {
	const threshold, total = 3, 5
	_, shares, err := GenerateDKGSharesShamir(threshold, total)
	if err != nil {
		t.Fatalf("Shamir DKG failed: %v", err)
	}
	ids := []int{1, 2, 3, 4, 5}
	allDeltas := make([]*RefreshDeltas, 0, total)
	for _, id := range ids {
		d, err := GenerateRefreshDeltas(id, ids, Dilithium3L, Dilithium3K, Dilithium3K)
		if err != nil {
			t.Fatalf("GenerateRefreshDeltas failed: %v", err)
		}
		allDeltas = append(allDeltas, d)
	}
	if _, err := ApplyRefreshDeltasWithThreshold(shares, allDeltas, threshold); !errors.Is(err, ErrRefreshFailed) {
		t.Fatalf("ApplyRefreshDeltasWithThreshold must reject degree-(n-1) deltas, got %v", err)
	}
}

func TestR25_QTDRefreshThresholdSecretPreserved(t *testing.T) {
	const threshold, total = 3, 5
	_, shares, err := GenerateDKGSharesShamir(threshold, total)
	if err != nil {
		t.Fatalf("Shamir DKG failed: %v", err)
	}
	ids := []int{1, 2, 3, 4, 5}
	allDeltas := make([]*RefreshDeltas, 0, total)
	for _, id := range ids {
		d, err := GenerateRefreshDeltasWithThreshold(id, ids, threshold, Dilithium3L, Dilithium3K, Dilithium3K)
		if err != nil {
			t.Fatalf("GenerateRefreshDeltasWithThreshold failed: %v", err)
		}
		allDeltas = append(allDeltas, d)
	}
	updated, err := ApplyRefreshDeltasWithThreshold(shares, allDeltas, threshold)
	if err != nil {
		t.Fatalf("ApplyRefreshDeltasWithThreshold failed: %v", err)
	}
	oldSubset := []*QTDShare{shares[0], shares[2], shares[4]}
	newSubset := []*QTDShare{updated[0], updated[2], updated[4]}
	oldS1, _, _, err := shamirSecretAtZero(oldSubset)
	if err != nil {
		t.Fatalf("old subset interpolation failed: %v", err)
	}
	newS1, _, _, err := shamirSecretAtZero(newSubset)
	if err != nil {
		t.Fatalf("new subset interpolation failed: %v", err)
	}
	if !polyVecEqual(oldS1, newS1) {
		t.Fatal("threshold subset reconstructed a different secret after refresh")
	}
}
