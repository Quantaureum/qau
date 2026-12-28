// Quantaureum Node source, version 1.0.0.
package qtd

import (
	"errors"
	"testing"
)

// R06-QAU-B regression tests: refresh deltas must be a Lagrange-weighted
// zero-sharing in Shamir mode, and secret preservation must compare the
// interpolated secret rather than the plain share sum.

func plainZeroSumMaliciousDeltas(t *testing.T, senderID int, ids []int) *RefreshDeltas {
	t.Helper()
	d, err := GenerateRefreshDeltas(senderID, ids, Dilithium3L, Dilithium3K, Dilithium3K)
	if err != nil {
		t.Fatalf("GenerateRefreshDeltas failed: %v", err)
	}
	// Shift +1 to recipient ids[0] and -1 to recipient ids[1]: the plain sum
	// stays zero while the Lagrange-weighted sum becomes lambda0 - lambda1.
	plus, minus := ids[0], ids[1]
	d.S1Deltas[plus][0][0] = (d.S1Deltas[plus][0][0] + 1) % Q
	d.S1Deltas[minus][0][0] = (d.S1Deltas[minus][0][0] + Q - 1) % Q
	d.S2Deltas[plus][0][0] = (d.S2Deltas[plus][0][0] + 1) % Q
	d.S2Deltas[minus][0][0] = (d.S2Deltas[minus][0][0] + Q - 1) % Q
	d.T0Deltas[plus][0][0] = (d.T0Deltas[plus][0][0] + 1) % Q
	d.T0Deltas[minus][0][0] = (d.T0Deltas[minus][0][0] + Q - 1) % Q
	d.Commitment = ComputeRefreshCommitment(d)
	return d
}

func TestRun06QauB_RefreshRejectsPlainZeroSumDeltas(t *testing.T) {
	_, shares, err := GenerateDKGSharesShamir(2, 3)
	if err != nil {
		t.Fatalf("Shamir DKG failed: %v", err)
	}
	ids := []int{1, 2, 3}
	allDeltas := make([]*RefreshDeltas, 0, len(ids))
	for _, id := range ids {
		allDeltas = append(allDeltas, plainZeroSumMaliciousDeltas(t, id, ids))
	}

	if _, err := ApplyRefreshDeltas(shares, allDeltas); !errors.Is(err, ErrRefreshFailed) {
		t.Fatalf("ApplyRefreshDeltas must reject plain zero-sum deltas that shift the Shamir secret, got %v", err)
	}
}

func TestRun06QauB_VerifySecretPreservationCatchesShamirShift(t *testing.T) {
	_, shares, err := GenerateDKGSharesShamir(2, 3)
	if err != nil {
		t.Fatalf("Shamir DKG failed: %v", err)
	}
	ids := []int{1, 2, 3}
	d := plainZeroSumMaliciousDeltas(t, ids[0], ids)

	shifted := make([]*QTDShare, len(shares))
	for i, share := range shares {
		s1, err := VecFromBytes(share.S1ShareBytes, Dilithium3L)
		if err != nil {
			t.Fatalf("deserialize s1: %v", err)
		}
		s2, err := VecFromBytes(share.S2ShareBytes, Dilithium3K)
		if err != nil {
			t.Fatalf("deserialize s2: %v", err)
		}
		t0, err := VecFromBytes(share.T0ShareBytes, Dilithium3K)
		if err != nil {
			t.Fatalf("deserialize t0: %v", err)
		}
		s1 = VecAdd(s1, d.S1Deltas[share.ParticipantID])
		s2 = VecAdd(s2, d.S2Deltas[share.ParticipantID])
		t0 = VecAdd(t0, d.T0Deltas[share.ParticipantID])
		shifted[i] = &QTDShare{
			ParticipantID: share.ParticipantID,
			Rho:           append([]byte(nil), share.Rho...),
			S1ShareBytes:  VecToBytes(s1),
			S2ShareBytes:  VecToBytes(s2),
			T0ShareBytes:  VecToBytes(t0),
			T1Bytes:       append([]byte(nil), share.T1Bytes...),
		}
	}

	if err := VerifySecretPreservation(shares, shifted); !errors.Is(err, ErrRefreshFailed) {
		t.Fatalf("VerifySecretPreservation must reject a shifted Shamir secret, got %v", err)
	}
}

func TestRun06QauB_HonestRefreshPreservesShamirSecret(t *testing.T) {
	_, shares, err := GenerateDKGSharesShamir(2, 3)
	if err != nil {
		t.Fatalf("Shamir DKG failed: %v", err)
	}
	ids := []int{1, 2, 3}
	allDeltas := make([]*RefreshDeltas, 0, len(ids))
	for _, id := range ids {
		d, err := GenerateRefreshDeltas(id, ids, Dilithium3L, Dilithium3K, Dilithium3K)
		if err != nil {
			t.Fatalf("GenerateRefreshDeltas failed: %v", err)
		}
		allDeltas = append(allDeltas, d)
	}
	updated, err := ApplyRefreshDeltas(shares, allDeltas)
	if err != nil {
		t.Fatalf("ApplyRefreshDeltas rejected honest deltas: %v", err)
	}
	if err := VerifySecretPreservation(shares, updated); err != nil {
		t.Fatalf("honest refresh must preserve the Shamir secret: %v", err)
	}
}
