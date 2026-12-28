// Quantaureum Node source, version 1.0.0.
package p2p

import "testing"

// TestRun18_LargeBytesSymmetricAndClamped verifies that charge/release keep the
// per-peer large-send counter symmetric and never go negative.
func TestRun18_LargeBytesSymmetricAndClamped(t *testing.T) {
	p := &Peer{}
	large := make([]byte, (1<<20)+16)
	p.chargeLargeBytes(large)
	if got := p.queuedLargeBytes.Load(); got != int64(len(large)) {
		t.Fatalf("after charge: queuedLargeBytes = %d, want %d", got, len(large))
	}
	p.releaseLargeBytes(large)
	if got := p.queuedLargeBytes.Load(); got != 0 {
		t.Fatalf("after release: queuedLargeBytes = %d, want 0", got)
	}
	// An uncharged broadcast drain must not drive the counter negative.
	p.releaseLargeBytes(large)
	if got := p.queuedLargeBytes.Load(); got != 0 {
		t.Fatalf("release clamp failed: queuedLargeBytes = %d, want 0", got)
	}
	// Small messages are not counted.
	small := make([]byte, 1024)
	p.chargeLargeBytes(small)
	if got := p.queuedLargeBytes.Load(); got != 0 {
		t.Fatalf("small message charged: queuedLargeBytes = %d, want 0", got)
	}
}
