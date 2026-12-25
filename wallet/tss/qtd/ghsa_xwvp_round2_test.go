package qtd

import "testing"

func TestGHSAXwvpRound2RevealIsOneTime(t *testing.T) {
	session, _ := newRound2AuditSession(t)
	if _, err := session.Round2Reveal(1); err == nil {
		t.Fatal("second Round2Reveal for participant 1 succeeded (nonce reuse)")
	}
	session.mu.Lock()
	_, exists := session.wShares[1]
	consumed := session.round2Revealed[1]
	session.mu.Unlock()
	if exists {
		t.Fatal("wShares[1] retained after reveal")
	}
	if !consumed {
		t.Fatal("round2Revealed[1] not recorded")
	}
}
