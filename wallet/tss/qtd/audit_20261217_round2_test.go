// Quantaureum Node source, version 1.0.0.
package qtd

import (
	"errors"
	"testing"
)

// newRound2AuditSession builds a role-separated-capable session with valid
// round-1 commitments for every participant and returns the revealed shares.
func newRound2AuditSession(t *testing.T) (*QTDSession, []*Round2Reveal) {
	t.Helper()
	const threshold = 2
	participants := []int{1, 2, 3}

	m, err := NewQTDManager(threshold, len(participants))
	if err != nil {
		t.Fatalf("NewQTDManager: %v", err)
	}
	shares := make(map[int]*QTDShare, len(participants))
	for _, pid := range participants {
		share := &QTDShare{
			ParticipantID: pid,
			Rho:           make([]byte, 32),
			S1ShareBytes:  make([]byte, Dilithium3L*N*3),
			S2ShareBytes:  make([]byte, Dilithium3K*N*3),
			T0ShareBytes:  make([]byte, Dilithium3K*N*3),
			T1Bytes:       make([]byte, Dilithium3K*N*3),
		}
		if err := m.AddShare(share); err != nil {
			t.Fatalf("AddShare(%d): %v", pid, err)
		}
		s, _ := m.GetShare(pid)
		shares[pid] = s
	}

	session, err := NewGMQTDSession([]byte("round2 validation audit"), participants, threshold, shares)
	if err != nil {
		t.Fatalf("NewGMQTDSession: %v", err)
	}
	session.SetRoleAssignment(RoleAssignment{})
	t.Cleanup(session.Cleanup)

	commitments := make([]*Round1Commitment, 0, len(participants))
	for _, pid := range participants {
		c, err := session.Round1Commitment(pid)
		if err != nil {
			t.Fatalf("Round1Commitment(%d): %v", pid, err)
		}
		commitments = append(commitments, c)
	}
	if err := session.Round1Verify(commitments); err != nil {
		t.Fatalf("Round1Verify: %v", err)
	}

	reveals := make([]*Round2Reveal, 0, threshold)
	for i := 0; i < threshold; i++ {
		r, err := session.Round2Reveal(participants[i])
		if err != nil {
			t.Fatalf("Round2Reveal(%d): %v", participants[i], err)
		}
		reveals = append(reveals, r)
	}
	return session, reveals
}

func TestRound2AggregatorsRejectDuplicateReveals(t *testing.T) {
	session, reveals := newRound2AuditSession(t)
	duplicated := []*Round2Reveal{reveals[0], reveals[0]}

	if _, err := session.Round2Aggregate(duplicated); !errors.Is(err, ErrDuplicateReveal) {
		t.Fatalf("Round2Aggregate duplicate: got %v, want ErrDuplicateReveal", err)
	}
	if _, err := session.AggregateW(duplicated); !errors.Is(err, ErrDuplicateReveal) {
		t.Fatalf("AggregateW duplicate: got %v, want ErrDuplicateReveal", err)
	}
	if _, err := session.AggregateZ(duplicated); !errors.Is(err, ErrDuplicateReveal) {
		t.Fatalf("AggregateZ duplicate: got %v, want ErrDuplicateReveal", err)
	}
	if _, err := session.AggregateHint(duplicated, make([]byte, Dilithium3K*N*4), make([]byte, 32)); !errors.Is(err, ErrDuplicateReveal) {
		t.Fatalf("AggregateHint duplicate: got %v, want ErrDuplicateReveal", err)
	}
}

func TestRound2AggregatorsRejectUnknownAndUncommittedReveals(t *testing.T) {
	session, reveals := newRound2AuditSession(t)
	unknown := &Round2Reveal{ParticipantID: 99, WShare: reveals[0].WShare, Nonce: reveals[0].Nonce, ZShare: reveals[0].ZShare, Z0Share: reveals[0].Z0Share}
	batch := []*Round2Reveal{reveals[0], unknown}

	if _, err := session.Round2Aggregate(batch); !errors.Is(err, ErrParticipantNotFound) {
		t.Fatalf("Round2Aggregate unknown participant: got %v, want ErrParticipantNotFound", err)
	}
	if _, err := session.AggregateW(batch); !errors.Is(err, ErrParticipantNotFound) {
		t.Fatalf("AggregateW unknown participant: got %v, want ErrParticipantNotFound", err)
	}
	if _, err := session.AggregateZ(batch); !errors.Is(err, ErrParticipantNotFound) {
		t.Fatalf("AggregateZ unknown participant: got %v, want ErrParticipantNotFound", err)
	}

	tampered := &Round2Reveal{
		ParticipantID: reveals[1].ParticipantID,
		WShare:        append([]byte(nil), reveals[1].WShare...),
		Nonce:         reveals[1].Nonce,
		ZShare:        reveals[1].ZShare,
		Z0Share:       reveals[1].Z0Share,
	}
	if len(tampered.WShare) > 0 {
		tampered.WShare[0] ^= 0x01
	}
	tamperedBatch := []*Round2Reveal{reveals[0], tampered}
	if _, err := session.AggregateW(tamperedBatch); !errors.Is(err, ErrCommitmentMismatch) {
		t.Fatalf("AggregateW tampered reveal: got %v, want ErrCommitmentMismatch", err)
	}
	if _, err := session.AggregateZ(tamperedBatch); !errors.Is(err, ErrCommitmentMismatch) {
		t.Fatalf("AggregateZ tampered reveal: got %v, want ErrCommitmentMismatch", err)
	}
}
