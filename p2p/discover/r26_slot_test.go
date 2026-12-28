// Quantaureum Node source, version 1.0.0.
package discover

import (
	"fmt"
	"testing"
	"time"
)

func TestR26_VerificationSlotsExpireForSpoofedSources(t *testing.T) {
	tr := &UDPTransport{
		verificationInFlight:   make(map[string]int),
		verificationInFlightAt: make(map[string]time.Time),
	}
	for i := 0; i < maxConcurrentVerificationPINGs/4; i++ {
		ip := fmt.Sprintf("10.0.%d.%d", i/250, i%250+1)
		for j := 0; j < maxConcurrentVerificationPINGsPerIP; j++ {
			if !tr.tryAcquireVerificationSlot(ip) {
				t.Fatalf("slot %d/%d for %s unexpectedly refused", i, j, ip)
			}
		}
	}
	if tr.tryAcquireVerificationSlot("192.0.2.10") {
		t.Fatal("global verification pool accepted a fresh source while spoofed slots were live")
	}

	// Simulate the verification PINGs going unanswered for longer than the
	// slot lifetime (the pending sweep runs only every 30s).
	expired := time.Now().Add(-verificationSlotTTL - time.Second)
	tr.rateLimiterMu.Lock()
	for ip := range tr.verificationInFlightAt {
		tr.verificationInFlightAt[ip] = expired
	}
	tr.rateLimiterMu.Unlock()

	if !tr.tryAcquireVerificationSlot("192.0.2.10") {
		t.Fatal("expired verification slots were not reclaimed; spoofed PINGs can pin the global pool")
	}
	tr.rateLimiterMu.Lock()
	total := tr.verificationInFlightTotal
	tr.rateLimiterMu.Unlock()
	if total != 1 {
		t.Fatalf("verification slot total after reclaim = %d, want 1", total)
	}
}
