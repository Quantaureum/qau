package discover

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/quantaureum/qau/p2p/enode"
)

// TestRun12LookupShutdownDoesNotDeadlockAfterCancel verifies that shutdown
// returns after the lookup context is cancelled even when an in-flight query
// goroutine loses the select race. Before the run-12 fix the query goroutine
// could exit through ctx.Done without sending on reply, leaving shutdown
// blocked forever on <-it.reply and stalling the discovery refresh loop.
func TestRun12LookupShutdownDoesNotDeadlockAfterCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	it := &lookup{
		target: enode.ID{0xAA},
		asked:  make(map[enode.ID]bool),
		seen:   make(map[enode.ID]bool),
		result: nodesByDistance{target: enode.ID{0xAA}},
		// Unbuffered so the pre-fix ctx.Done select arm wins deterministically
		// when the query goroutine finishes after cancellation.
		reply: make(chan []*enode.Node),
		ctx:   ctx,
	}
	entered := make(chan struct{})
	it.queryFunc = func(*enode.Node) ([]*enode.Node, error) {
		close(entered)
		<-ctx.Done()
		return nil, nil
	}

	node := enode.NewNode(enode.ID{0x01}, net.IPv4(203, 0, 113, 5), 30303, 30303)
	it.result.push(node, bucketSize)
	if !it.startQueries() {
		t.Fatal("expected lookup query to start")
	}
	<-entered
	cancel()

	done := make(chan struct{})
	go func() {
		it.shutdown()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("lookup.shutdown deadlocked after context cancellation")
	}
}
