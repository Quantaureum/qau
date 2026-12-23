// Quantaureum Node source, version 1.0.0.
package qvm

// sstoreSlotKey identifies a contract storage slot for refund tracking.
type sstoreSlotKey struct {
	addr Address
	slot Hash
}

// refundUndoEntry records one change to the set of slots currently claiming an
// SSTORE-clear refund so a frame rollback can replay the prior state.
type refundUndoEntry struct {
	key      sstoreSlotKey
	hadClaim bool
}

// txRefundTracker holds the transaction-wide raw SSTORE-clear refund counter.
// Refunds are accumulated while frames execute and are capped once, after the
// top-level frame finishes, so a reverted or out-of-gas sub-call cannot pay a
// refund and the per-frame cap cannot be stacked at each call boundary.
type txRefundTracker struct {
	raw     uint64
	cleared map[sstoreSlotKey]bool
	undo    []refundUndoEntry
}

// txRefundSnapshot is a rollback point for a call frame. It is valid while the
// frame that took it is still executing; nested frames push and pop LIFO.
type txRefundSnapshot struct {
	raw     uint64
	undoLen int
}

func newTxRefundTracker() *txRefundTracker {
	return &txRefundTracker{cleared: make(map[sstoreSlotKey]bool)}
}

func (t *txRefundTracker) snapshot() txRefundSnapshot {
	if t == nil {
		return txRefundSnapshot{}
	}
	return txRefundSnapshot{raw: t.raw, undoLen: len(t.undo)}
}

func (t *txRefundTracker) restore(s txRefundSnapshot) {
	if t == nil {
		return
	}
	for i := len(t.undo) - 1; i >= s.undoLen; i-- {
		e := t.undo[i]
		if e.hadClaim {
			t.cleared[e.key] = true
		} else {
			delete(t.cleared, e.key)
		}
	}
	if s.undoLen < len(t.undo) {
		t.undo = t.undo[:s.undoLen]
	}
	t.raw = s.raw
}

// setClearClaim records whether key currently contributes an
// SSTORE-clears-schedule refund. Only transitions change the raw counter, so
// repeatedly clearing a slot whose original value is non-zero credits the
// refund exactly once (and a clear followed by a non-zero write removes it).
func (t *txRefundTracker) setClearClaim(key sstoreSlotKey, claimed bool, amount uint64) {
	if t == nil {
		return
	}
	if t.cleared == nil {
		t.cleared = make(map[sstoreSlotKey]bool)
	}
	had := t.cleared[key]
	if had == claimed {
		return
	}
	t.undo = append(t.undo, refundUndoEntry{key: key, hadClaim: had})
	if claimed {
		t.cleared[key] = true
		if t.raw > ^uint64(0)-amount {
			t.raw = ^uint64(0)
		} else {
			t.raw += amount
		}
		return
	}
	delete(t.cleared, key)
	if t.raw >= amount {
		t.raw -= amount
	} else {
		t.raw = 0
	}
}

func (t *txRefundTracker) rawRefund() uint64 {
	if t == nil {
		return 0
	}
	return t.raw
}
