// Quantaureum Node source, version 1.0.0.
package node

import (
	"context"
	"runtime"
	"strings"
	"testing"
	"time"
)

func contextWithCancel() (ctx context.Context, cancel context.CancelFunc) {
	return context.WithCancel(context.Background())
}

// R114 (mainnet postmortem): two lock-order inversions around the
// block producer shutdown froze a failing Start() forever on mainnet.
//
// 1. cleanupPartialInit() runs from Start()'s failure/panic defer with n.mu
//    still held and called blockProducer.Stop(), which waits for produceLoop.
//    produceLoop's commit path needs n.mu, so neither could make progress:
//    Start() never returned and n.mu was never released.
// 2. Stop() itself held bp.mu across wg.Wait() while produceLoop goroutines
//    (tryAttest, buildBlock, ...) take bp.mu while running.
//
// The fix: cleanupPartialInit() uses StopAsync() (cancel only, never waits),
// and Stop() waits for the goroutines outside bp.mu.

// TestR114_CleanupPartialInitDoesNotWaitForTheProducer pins the teardown order
// at the source level: the failure path must not wait for produceLoop.
func TestR114_CleanupPartialInitDoesNotWaitForTheProducer(t *testing.T) {
	partial := nodeFuncBody(t, "node.go", "cleanupPartialInit")

	if !strings.Contains(partial, "StopAsync()") {
		t.Fatal("cleanupPartialInit() does not call blockProducer.StopAsync() — a failed Start() waits for produceLoop while holding n.mu, which deadlocked startup on mainnet (R114)")
	}
	if strings.Contains(partial, "blockProducer.Stop()") {
		t.Error("cleanupPartialInit() still calls the synchronous blockProducer.Stop() — that wait cannot complete while n.mu is held by the failing Start()")
	}
}

// TestR114_StopWaitsOutsideTheProducerLock pins Stop()'s lock discipline: the
// wg.Wait() must not sit inside the bp.mu critical section.
func TestR114_StopWaitsOutsideTheProducerLock(t *testing.T) {
	stop := nodeFuncBody(t, "block_producer.go", "Stop")

	lock := strings.Index(stop, "bp.mu.Lock()")
	if lock < 0 {
		t.Fatal("Stop() no longer takes bp.mu — the guard is meaningless")
	}
	unlock := strings.LastIndex(stop, "bp.mu.Unlock()")
	wait := strings.Index(stop, "bp.wg.Wait()")
	if unlock < 0 || wait < 0 {
		t.Fatal("Stop() lost its unlock or its wait — the guard is meaningless")
	}
	if wait < unlock {
		t.Errorf("Stop() waits for produceLoop while holding bp.mu — produceLoop goroutines take bp.mu while running, so this is an AB-BA deadlock")
	}
}

// TestR114_StopReturnsWhileAWorkerHoldsTheProducerLock exercises the real
// ordering: a worker goroutine holding bp.mu must not block Stop().
func TestR114_StopReturnsWhileAWorkerHoldsTheProducerLock(t *testing.T) {
	bp := &BlockProducer{}
	var ctxDone chan struct{}
	bp.ctx, bp.cancel = contextWithCancel()
	ctxDone = make(chan struct{})
	go func() {
		<-bp.ctx.Done()
		close(ctxDone)
	}()
	bp.running = true

	// Simulate produceLoop: registered on the wait group and holding bp.mu
	// while it runs (as tryAttest/buildBlock do), until the context is
	// cancelled.
	bp.wg.Add(1)
	release := make(chan struct{})
	workerDone := make(chan struct{})
	go func() {
		defer bp.wg.Done()
		bp.mu.Lock()
		close(release) // worker now inside its critical section
		<-bp.ctx.Done()
		bp.mu.Unlock()
		close(workerDone)
	}()

	<-release // the worker holds bp.mu from here on

	stopped := make(chan struct{})
	go func() {
		bp.Stop()
		close(stopped)
	}()

	select {
	case <-stopped:
		// Stop() cancelled the context and returned without deadlocking on
		// bp.mu or on the worker that holds it.
	case <-time.After(10 * time.Second):
		buf := make([]byte, 1<<16)
		n := runtime.Stack(buf, true)
		t.Fatalf("Stop() blocked while a worker held bp.mu — the AB-BA is back\nstacks:\n%s", buf[:n])
	}

	select {
	case <-workerDone:
	case <-time.After(10 * time.Second):
		t.Fatal("the simulated worker never observed the cancellation")
	}
}

// TestR114_StopAsyncCancelsWithoutWaiting covers the failure-path helper: it
// must cancel promptly even if a worker never exits.
func TestR114_StopAsyncCancelsWithoutWaiting(t *testing.T) {
	bp := &BlockProducer{}
	bp.ctx, bp.cancel = contextWithCancel()
	bp.running = true

	bp.wg.Add(1)
	go func() {
		defer bp.wg.Done()
		// Never exits: stands in for a produceLoop stuck on a lock the caller
		// holds (the exact mainnet shape). The goroutine leaks by design —
		// StopAsync must not wait for it.
		<-make(chan struct{})
	}()

	asyncDone := make(chan struct{})
	go func() {
		bp.StopAsync()
		close(asyncDone)
	}()

	select {
	case <-asyncDone:
	case <-time.After(5 * time.Second):
		t.Fatal("StopAsync() waited for a worker — the failure path must only cancel")
	}

	select {
	case <-bp.ctx.Done():
	default:
		t.Fatal("StopAsync() did not cancel the producer context")
	}

	bp.running = true // allow a second call to be a no-op on the wait group
	bp.StopAsync()    // must not panic or double-cancel in a harmful way
}
