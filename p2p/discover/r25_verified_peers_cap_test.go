package discover

import (
	"fmt"
	"testing"
)

// R25: verifiedPeers must be bounded like its sibling rate-limiter maps.
func TestR25_VerifiedPeersCapped(t *testing.T) {
	tr := &UDPTransport{}
	for i := 0; i < rateLimiterMaxEntries+200; i++ {
		tr.markVerified(fmt.Sprintf("10.0.%d.%d", i/256, i%256))
	}
	tr.rateLimiterMu.Lock()
	n := len(tr.verifiedPeers)
	tr.rateLimiterMu.Unlock()
	if n > rateLimiterMaxEntries {
		t.Fatalf("verifiedPeers grew unbounded: %d > %d", n, rateLimiterMaxEntries)
	}
}
