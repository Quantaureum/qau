// Quantaureum Node source, version 1.0.0.
package p2p

import (
	"fmt"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
)

// Finding: qau.broadcast.seenmap-cleanup-amplification.
// Once seen maps exceed maxSeenEntries, each trackSeenEntry call must NOT spawn
// its own uncoalesced cleanupSeenMaps goroutine.
func TestRun03SeenMapCleanupCoalesced(t *testing.T) {
	b := &Broadcaster{cacheExpiry: 5 * time.Minute}

	const initial = maxSeenEntries + 20000
	for i := 0; i < initial; i++ {
		b.seenTxs.Store(fmt.Sprintf("k%08d", i), time.Now())
	}
	b.seenCount.Store(initial)

	runtime.GC()
	baseGoroutines := runtime.NumGoroutine()
	var peakExtra atomic.Int64
	stopMon := make(chan struct{})
	monDone := make(chan struct{})
	go func() {
		defer close(monDone)
		for {
			select {
			case <-stopMon:
				return
			default:
			}
			extra := int64(runtime.NumGoroutine() - baseGoroutines)
			for {
				old := peakExtra.Load()
				if extra <= old || peakExtra.CompareAndSwap(old, extra) {
					break
				}
			}
			runtime.Gosched()
		}
	}()

	// Simulate a burst of unique junk tx payloads arriving while saturated.
	const burst = 200
	for i := 0; i < burst; i++ {
		b.trackSeenEntry()
	}

	close(stopMon)
	<-monDone

	// Wait for cleanup to drain and converge back to <= maxSeenEntries.
	deadline := time.Now().Add(15 * time.Second)
	for b.seenCount.Load() > maxSeenEntries && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if got := b.seenCount.Load(); got > maxSeenEntries {
		t.Fatalf("cleanup did not bring seenCount back under cap: got %d, want <= %d", got, maxSeenEntries)
	}
	// Allow any in-flight cleanup goroutine epilogue to finish before asserting idle.
	time.Sleep(50 * time.Millisecond)

	// If cleanups were not coalesced, ~200 concurrent full-map walkers were spawned.
	// With coalescing, at most a tiny number (1 forced cleanup plus monitor slack)
	// of background goroutines may exist above baseline at peak.
	if peak := peakExtra.Load(); peak > 16 {
		t.Fatalf("uncoalesced cleanup goroutines observed: peak extra goroutines = %d, want <= 16 (at most one forced cleanup in flight)", peak)
	}

	// After the cooldown window, a later trigger must still be able to start a
	// cleanup (guard must reset rather than latching permanently off). Insert a
	// single entry on top of the settled maxSeenEntries so an isolated cleanup
	// deterministically brings the total back to exactly maxSeenEntries.
	time.Sleep(1100 * time.Millisecond)
	b.MarkTxSeen([]byte("second-wave-probe"))
	deadline = time.Now().Add(15 * time.Second)
	for b.seenCount.Load() != maxSeenEntries && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if got := b.seenCount.Load(); got != maxSeenEntries {
		t.Fatalf("subsequent cleanup never ran after cooldown: seenCount = %d, want %d", got, maxSeenEntries)
	}
}
