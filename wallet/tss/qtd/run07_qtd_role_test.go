// Quantaureum Node source, version 1.0.0.
package qtd

import (
	"crypto/rand"
	"testing"
)

// Regression test for fresh-2026-12-16 run-07 batch r7-qau-c
// (qtd-role-assignment-derived-from-public-session-id):
// session constructors must not derive the W/Z/H aggregator rotation from
// the public message and participant list. The rotation comes from an
// unpredictable per-session ID installed via SetRoleAssignmentFromSessionID.
func TestRun07Qtd_RoleRotationUsesUnpredictableSessionID(t *testing.T) {
	participants := []int{1, 2, 3, 4, 5}
	session, err := NewGMQTDSession([]byte("public message"), participants, 3, nil)
	if err != nil {
		t.Fatalf("NewGMQTDSession: %v", err)
	}
	defer session.Cleanup()

	if !session.IsRoleSeparationEnforced() {
		t.Fatal("role separation enforcement should be on by default for n >= 3")
	}
	if got := session.GetRoleAssignment(); got != (RoleAssignment{}) {
		t.Fatalf("constructor derived role assignment from public inputs: %+v", got)
	}

	var sessionID [32]byte
	if _, err := rand.Read(sessionID[:]); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	if err := session.SetRoleAssignmentFromSessionID(sessionID[:]); err != nil {
		t.Fatalf("SetRoleAssignmentFromSessionID: %v", err)
	}
	want, err := DeriveRoleAssignment(sessionID[:], participants)
	if err != nil {
		t.Fatalf("DeriveRoleAssignment: %v", err)
	}
	if got := session.GetRoleAssignment(); got != want {
		t.Fatalf("role assignment = %+v, want %+v", got, want)
	}

	// Mutating the session ID changes the derived rotation: the public
	// message and participants alone do not determine the assignment.
	changed := false
	for i := byte(1); i <= 32; i++ {
		otherID := sessionID
		otherID[0] ^= i
		other, err := DeriveRoleAssignment(otherID[:], participants)
		if err != nil {
			t.Fatalf("DeriveRoleAssignment(other): %v", err)
		}
		if other != want {
			changed = true
			break
		}
	}
	if !changed {
		t.Fatalf("changing the unpredictable session ID did not change the rotation: %+v", want)
	}
}
