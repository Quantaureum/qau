// Quantaureum Node source, version 1.0.0.
package p2p

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// TestR4QauB_PeerConnPoolGetRetriesAfterPut verifies that a Get blocked on
// MaxConnsPerPeer resumes when a checked-out connection is returned via Put.
func TestR4QauB_PeerConnPoolGetRetriesAfterPut(t *testing.T) {
	pool := NewPeerConnPool("test-peer", "198.51.100.10:9000", &ConnPoolConfig{
		MaxConnsPerPeer: 1,
		MaxIdleConns:    1,
		MaxIdleTime:     time.Minute,
		DialTimeout:     time.Second,
	})
	defer pool.Close()

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	pc := &PooledConn{
		conn:      c1,
		peerID:    "test-peer",
		createdAt: time.Now(),
		lastUsed:  time.Now(),
		inUse:     true,
	}
	atomic.StoreInt32(&pool.numOpen, 1)
	pool.Put(pc)

	first, err := pool.Get(context.Background())
	if err != nil {
		t.Fatalf("first Get failed: %v", err)
	}
	if pnc, ok := first.(*pooledNetConn); ok {
		pc = pnc.pc
	} else {
		t.Fatalf("unexpected conn type %T", first)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	gotCh := make(chan net.Conn, 1)
	errCh := make(chan error, 1)
	go func() {
		c, err := pool.Get(ctx)
		if err != nil {
			errCh <- err
			return
		}
		gotCh <- c
	}()

	time.Sleep(100 * time.Millisecond)
	pool.Put(pc)

	select {
	case c := <-gotCh:
		if c == nil {
			t.Fatal("Get returned nil connection after Put")
		}
	case err := <-errCh:
		t.Fatalf("Get failed after Put released a slot: %v", err)
	case <-time.After(1 * time.Second):
		t.Fatal("Get hung after Put released a slot: waiter never retried")
	}
}
