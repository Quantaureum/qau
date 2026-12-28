// Quantaureum Node source, version 1.0.0.
package tss

import (
	"testing"

	"github.com/quantaureum/qau/wallet/tss/qtd"
)

// Regression test for fresh-2026-12-16 run-07 batch r7-qau-c
// (qtd-role-assignment-derived-from-public-session-id):
// initiator and participants must install the same W/Z/H rotation derived
// from the randomized session ID carried in SessionInit, not from the
// public message and participant list.
func TestRun07Qtd_DistributedRoleRotationMatchesSessionID(t *testing.T) {
	participants := []int{1, 2, 3}
	message := []byte("same public message")

	cfg := DefaultTSSConfig()
	cfg.Threshold = 2
	cfg.TotalShares = 3

	signers := make([]*DistributedSigner, 0, len(participants))
	for _, pid := range participants {
		manager, err := NewTSSManager(cfg)
		if err != nil {
			t.Fatalf("NewTSSManager: %v", err)
		}
		manager.qtdShares[pid] = &qtd.QTDShare{ParticipantID: pid}
		signers = append(signers, NewDistributedSigner(manager))
	}

	for attempt := 0; attempt < 8; attempt++ {
		sessionID, err := signers[0].InitiateSession(message, participants, participants[0])
		if err != nil {
			t.Fatalf("InitiateSession: %v", err)
		}
		want, err := qtd.DeriveRoleAssignment(sessionID[:], participants)
		if err != nil {
			t.Fatalf("DeriveRoleAssignment: %v", err)
		}
		for i := 1; i < len(participants); i++ {
			if err := signers[i].InitiateParticipantSession(
				sessionID, message, participants, participants[i], 0,
			); err != nil {
				t.Fatalf("InitiateParticipantSession: %v", err)
			}
		}
		for i, pid := range participants {
			session, ok := signers[i].GetSession(sessionID)
			if !ok || session.qtdSession == nil {
				t.Fatalf("participant %d: session missing qtd session", pid)
			}
			if got := session.qtdSession.GetRoleAssignment(); got != want {
				t.Fatalf("participant %d role assignment = %+v, want %+v", pid, got, want)
			}
		}
	}
}
