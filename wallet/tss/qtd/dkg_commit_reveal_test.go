// Quantaureum Node source, version 1.0.0.
package qtd

import (
	"bytes"
	"errors"
	"testing"
)

func TestRealDistributedDKG_CommitRevealHappyPath(t *testing.T) {
	const sessionID = "dkg-session-commit-reveal-001"
	nodes := newBusNodes(t, sessionID, 3)

	digests := make([]*Round1CommitmentMessage, 0, len(nodes))
	for _, n := range nodes {
		cr, ok := n.runner.(*realDistributedDKGRunner)
		if !ok {
			t.Fatalf("pid %d: unexpected runner type", n.pid)
		}
		msg, err := cr.InitiateRound1Commit(n.pid, 2, 3)
		if err != nil {
			t.Fatalf("pid %d InitiateRound1Commit: %v", n.pid, err)
		}
		if !msg.DigestOnly || msg.CommitDigest == ([32]byte{}) || len(msg.Commitment) != 0 {
			t.Fatalf("pid %d: malformed commit digest message", n.pid)
		}
		digests = append(digests, msg)
	}

	// Revealing before every digest is collected must fail.
	first := nodes[0].runner.(*realDistributedDKGRunner)
	if _, err := first.RevealRound1(); err == nil {
		t.Fatal("RevealRound1 succeeded before all commit digests arrived")
	}

	for _, n := range nodes {
		cr := n.runner.(*realDistributedDKGRunner)
		for _, d := range digests {
			if err := cr.SubmitCommitDigest(d); err != nil {
				t.Fatalf("pid %d SubmitCommitDigest from %d: %v", n.pid, d.ParticipantID, err)
			}
		}
	}
	// Duplicate digest must be rejected.
	if err := first.SubmitCommitDigest(digests[0]); err == nil {
		t.Fatal("duplicate commit digest accepted")
	}
	// Reveal and verify digests match; tampering with a reveal must fail.
	reveals := make([]*Round1CommitmentMessage, 0, len(nodes))
	for _, n := range nodes {
		cr := n.runner.(*realDistributedDKGRunner)
		msg, err := cr.RevealRound1()
		if err != nil {
			t.Fatalf("pid %d RevealRound1: %v", n.pid, err)
		}
		reveals = append(reveals, msg)
	}
	tampered := *reveals[0]
	tampered.PubContribution = append([]byte(nil), reveals[0].PubContribution...)
	tampered.PubContribution[0] ^= 0xff
	if err := first.SubmitCommitment(&tampered); !errors.Is(err, ErrDKGDigestMismatch) {
		t.Fatalf("tampered reveal error = %v, want ErrDKGDigestMismatch", err)
	}
	for _, n := range nodes {
		for _, m := range reveals {
			if err := n.runner.SubmitCommitment(m); err != nil {
				t.Fatalf("pid %d SubmitCommitment from %d: %v", n.pid, m.ParticipantID, err)
			}
		}
	}
	runFullRound2(t, nodes)
	results := make([]*DKGResult, len(nodes))
	for i, n := range nodes {
		res, err := n.runner.Finalize()
		if err != nil {
			t.Fatalf("pid %d Finalize: %v", n.pid, err)
		}
		results[i] = res
	}
	for i := 1; i < len(results); i++ {
		if !bytes.Equal(results[0].GroupPublicKey.PubKey, results[i].GroupPublicKey.PubKey) {
			t.Fatalf("participant %d PubKey mismatch", i+1)
		}
	}
}
