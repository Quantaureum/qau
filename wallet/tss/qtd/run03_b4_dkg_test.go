// Quantaureum Node source, version 1.0.0.
package qtd

import (
	"bytes"
	"testing"
)

// Regression tests for fresh-2026-12-16 run-03 batch b4-qau-qvm-tss finding
// qau.tss.dkg-pubcontrib-unbound-to-vss: PubContribution must be bound to the
// Pedersen VSS commitment set, and the group public key must match the key
// derived from the VSS-verified shares.

// TestRun03B4_DKGShiftedPubContributionRejected: a participant that shifts its
// published PubContribution without a consistent opening must be rejected at
// Round 1.
func TestRun03B4_DKGShiftedPubContributionRejected(t *testing.T) {
	const sessionID = "dkg-session-run03-shift"
	nodes := newBusNodes(t, sessionID, 2)

	msg0, err := nodes[0].runner.InitiateRound1(1, 2, 2)
	if err != nil {
		t.Fatalf("pid 1 InitiateRound1: %v", err)
	}
	if _, err := nodes[1].runner.InitiateRound1(2, 2, 2); err != nil {
		t.Fatalf("pid 2 InitiateRound1: %v", err)
	}

	vec, err := VecFromBytes(msg0.PubContribution, Dilithium3K)
	if err != nil {
		t.Fatalf("decode PubContribution: %v", err)
	}
	vec[0][0] = (vec[0][0] + 1) % Q
	shifted := *msg0
	shifted.PubContribution = VecToBytes(vec)

	if err := nodes[1].runner.SubmitCommitment(&shifted); err == nil {
		t.Fatal("SubmitCommitment accepted a PubContribution that is not bound to the commitment set")
	}
}

// TestRun03B4_DKGCoherentlyShiftedContributionRejectedAtShareTime: even when
// the attacker also shifts all published evaluations so the polynomial is
// self-consistent, the VSS-verified shares recomputed by the recipient do not
// match the shifted evaluation, so the round aborts.
func TestRun03B4_DKGCoherentlyShiftedContributionRejectedAtShareTime(t *testing.T) {
	const sessionID = "dkg-session-run03-coherent-shift"
	nodes := newBusNodes(t, sessionID, 2)

	msg0, err := nodes[0].runner.InitiateRound1(1, 2, 2)
	if err != nil {
		t.Fatalf("pid 1 InitiateRound1: %v", err)
	}
	msg1, err := nodes[1].runner.InitiateRound1(2, 2, 2)
	if err != nil {
		t.Fatalf("pid 2 InitiateRound1: %v", err)
	}

	shiftVec := func(b []byte, numPolys int) []byte {
		v, verr := VecFromBytes(b, numPolys)
		if verr != nil {
			t.Fatalf("decode vector: %v", verr)
		}
		v[0][0] = (v[0][0] + 1) % Q
		return VecToBytes(v)
	}
	shifted := *msg0
	shifted.PubContribution = shiftVec(msg0.PubContribution, Dilithium3K)
	shifted.PubContributionEvaluations = make([][]byte, len(msg0.PubContributionEvaluations))
	for i, ev := range msg0.PubContributionEvaluations {
		shifted.PubContributionEvaluations[i] = shiftVec(ev, Dilithium3K)
	}

	// The shifted contribution is internally consistent, so Round 1 accepts it.
	if err := nodes[1].runner.SubmitCommitment(msg1); err != nil {
		t.Fatalf("pid 2 submit own commitment: %v", err)
	}
	if err := nodes[1].runner.SubmitCommitment(&shifted); err != nil {
		t.Fatalf("mutually consistent shifted contribution should reach the share check, got %v", err)
	}
	if err := nodes[0].runner.SubmitCommitment(msg0); err != nil {
		t.Fatalf("pid 1 submit own commitment: %v", err)
	}
	if err := nodes[0].runner.SubmitCommitment(msg1); err != nil {
		t.Fatalf("pid 1 submit pid 2 commitment: %v", err)
	}
	opens, err := nodes[0].runner.InitiateRound2()
	if err != nil {
		t.Fatalf("pid 1 InitiateRound2: %v", err)
	}
	if err := nodes[1].runner.SubmitShare(opens[2]); err == nil {
		t.Fatal("SubmitShare accepted shares whose derived evaluation matches the VSS commitments but not the published contribution evaluation")
	}
}

// TestRun03B4_DKGGroupKeyDerivedFromShares: the finalized group public key
// must equal the key reconstructed from the VSS-verified threshold shares.
func TestRun03B4_DKGGroupKeyDerivedFromShares(t *testing.T) {
	const sessionID = "dkg-session-run03-keybind"
	nodes := newBusNodes(t, sessionID, 3)
	runFullRound1(t, nodes, 2, 3)
	runFullRound2(t, nodes)

	results := make([]*DKGResult, 3)
	for i, n := range nodes {
		res, err := n.runner.Finalize()
		if err != nil {
			t.Fatalf("pid %d Finalize: %v", i+1, err)
		}
		results[i] = res
	}

	participants := []int{1, 2}
	s1 := make(PolyVec, Dilithium3L)
	s2 := make(PolyVec, Dilithium3K)
	for _, pid := range participants {
		share := results[pid-1].MyShare
		v1, err := VecFromBytes(share.S1ShareBytes, Dilithium3L)
		if err != nil {
			t.Fatalf("decode s1 share %d: %v", pid, err)
		}
		v2, err := VecFromBytes(share.S2ShareBytes, Dilithium3K)
		if err != nil {
			t.Fatalf("decode s2 share %d: %v", pid, err)
		}
		coeff := lagrangeCoeff(pid, participants)
		for p := range s1 {
			for c := 0; c < N; c++ {
				s1[p][c] = int32((int64(s1[p][c]) + int64(v1[p][c])*coeff) % Q)
			}
		}
		for p := range s2 {
			for c := 0; c < N; c++ {
				s2[p][c] = int32((int64(s2[p][c]) + int64(v2[p][c])*coeff) % Q)
			}
		}
	}

	aMat, err := ComputeA(testDKGRho[:], Dilithium3K, Dilithium3L)
	if err != nil {
		t.Fatalf("ComputeA: %v", err)
	}
	tVec := contributionAtPoint(aMat, s1, s2)
	t1 := make(PolyVec, Dilithium3K)
	t0 := make(PolyVec, Dilithium3K)
	for i := range tVec {
		tVec[i].Reduce()
		Power2RoundPoly(&t0[i], &t1[i], &tVec[i])
	}
	derived := PackT1Vec(t1)
	if !bytes.Equal(derived, results[0].GroupPublicKey.T1) {
		t.Fatal("group public key T1 does not match the key derived from the VSS-verified shares")
	}
}
