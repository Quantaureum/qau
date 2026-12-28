// Quantaureum Node source, version 1.0.0.
package parallel

// Regression tests for the fresh-2026-12-16 run-02 fix round covering the
// dormant-but-real parallel QVM executor (qvm/parallel + scheduler):
//
//   1. mvStateWrapper.self-write-invisible  — intra-tx read-after-write must
//      observe the transaction's own pending writes (gas debit visibility,
//      reentrancy-guard storage reads) and sender must actually pay gas.
//   2. mvmemory.aborted-incarnation-writes-persist — AbortTransaction must
//      purge the aborted incarnation's MVMemory entries, and validation must
//      be fail-closed when a writer-backed read finds no version (found==false).
//   3. validateresults.self-read-spurious-conflict — a read of the
//      transaction's own final write must validate without flagging a
//      cross-tx conflict (no retry storm / sequential fallback).
//   4. applyStateChanges.selfdestruct-dropped — SELFDESTRUCT must zero the
//      destroyed account's balance, nonce and code at commit time.

import (
	"math/big"
	"sync/atomic"
	"testing"

	"github.com/quantaureum/qau/encoding"
	"github.com/quantaureum/qau/types"
)

// ---------------------------------------------------------------------------
// Fix 1: mvStateWrapper own-write visibility
// ---------------------------------------------------------------------------

// TestRun02_Fix1_OwnWriteVisibility_GasCharged runs a two-transaction block
// through the Block-STM path and asserts the senders actually pay gas.
//
// Pre-fix behavior: every read of the sender balance resolves to base state
// (MVMemory hides own writes via strict less-than), so the upfront gas debit
// is invisible and the refund path overwrites from the pre-debit balance —
// final sender balance = B0 - value + refund, i.e. the entire gas cost is
// never charged (state inflation). Post-fix: final sender balance =
// B0 - gasCost - value + refund = B0 - 21000*gasPrice - value.
func TestRun02_Fix1_OwnWriteVisibility_GasCharged(t *testing.T) {
	state := newMinimalMockState()
	sender1 := types.Address{0xA1}
	sender2 := types.Address{0xA2}
	recv1 := types.Address{0xB1}
	recv2 := types.Address{0xB2}

	state.SetBalance(sender1, big.NewInt(1_000_000))
	state.SetBalance(sender2, big.NewInt(500_000))

	tx1 := &encoding.Transaction{
		Type:     encoding.TxTypeTransfer,
		From:     sender1,
		To:       &recv1,
		Value:    big.NewInt(100),
		GasLimit: 100_000,
		GasPrice: big.NewInt(2),
	}
	tx2 := &encoding.Transaction{
		Type:     encoding.TxTypeTransfer,
		From:     sender2,
		To:       &recv2,
		Value:    big.NewInt(0), // no-op transfer: gas debit + refund only
		GasLimit: 60_000,
		GasPrice: big.NewInt(1),
	}

	pe := NewParallelExecutor(&Config{NumWorkers: 2, MaxRetries: 5})
	receipts, err := pe.ExecuteBlock([]*encoding.Transaction{tx1, tx2}, state, &BlockContext{})
	if err != nil {
		t.Fatalf("ExecuteBlock failed: %v", err)
	}
	if len(receipts) != 2 {
		t.Fatalf("expected 2 receipts, got %d", len(receipts))
	}
	for i, r := range receipts {
		if r.Status != 1 {
			t.Fatalf("receipt %d not successful: %+v", i, r)
		}
	}

	// Sender 1 must have paid gas: 100000 limit * 2 price prepaid,
	// 79000 unused * 2 refunded => net 42000, plus the 100 value.
	wantS1 := int64(1_000_000 - 42_000 - 100)
	if got := state.GetBalance(sender1).Int64(); got != wantS1 {
		t.Fatalf("sender1 balance = %d, want %d (gas must be charged via own-write visibility)", got, wantS1)
	}
	if got := state.GetBalance(recv1).Int64(); got != 100 {
		t.Fatalf("recipient1 balance = %d, want 100", got)
	}

	// Sender 2 (value 0) must pay exactly the intrinsic gas: 21000 * 1.
	wantS2 := int64(500_000 - 21_000)
	if got := state.GetBalance(sender2).Int64(); got != wantS2 {
		t.Fatalf("sender2 balance = %d, want %d", got, wantS2)
	}

	// Conservation: total supply shrinks by exactly the consumed gas, which
	// this executor burns (no coinbase credit in executeTransaction).
	// tx1 burns 21000*2, tx2 burns 21000*1 => 63000 total.
	total := new(big.Int).Add(state.GetBalance(sender1), state.GetBalance(sender2))
	total.Add(total, state.GetBalance(recv1))
	total.Add(total, state.GetBalance(recv2))
	if total.Int64() != 1_500_000-63_000 {
		t.Fatalf("total supply = %d, want %d (state inflation/deflation)", total.Int64(), 1_500_000-63_000)
	}
}

// TestRun02_Fix1_OwnWriteVisibility_WrapperLevel asserts the wrapper-level
// read-after-write semantics directly: balance, nonce, code and especially
// storage (the reentrancy-guard pattern) must return the transaction's own
// pending write instead of the stale MVMemory/base value.
func TestRun02_Fix1_OwnWriteVisibility_WrapperLevel(t *testing.T) {
	mvm := NewMVMemory()
	base := newMinimalMockState()

	w := &mvStateWrapper{
		txIndex:     1,
		incarnation: 0,
		mvMemory:    mvm,
		baseState:   base,
		readSet:     make([]ReadDescriptor, 0),
		writeSet:    make([]WriteDescriptor, 0),
	}

	addr := types.Address{0x0C}
	contract := types.Address{0x0D}
	guardSlot := types.Hash{0x42}

	// Base state: guard unset, sender funded.
	base.SetState(contract, guardSlot, types.Hash{})
	base.SetBalance(addr, big.NewInt(1000))

	// Balance: pre-fix the read after the gas debit returned the base value.
	w.SetBalance(addr, big.NewInt(700))
	if got := w.GetBalance(addr).Int64(); got != 700 {
		t.Fatalf("GetBalance after own SetBalance = %d, want 700 (own write invisible)", got)
	}

	// Storage: nested-call SLOAD after outer-frame SSTORE of a guard slot.
	if got := w.GetState(contract, guardSlot); got != (types.Hash{}) {
		t.Fatalf("pre-write guard read = %v, want zero value", got)
	}
	w.SetState(contract, guardSlot, types.Hash{0x01})
	if got := w.GetState(contract, guardSlot); got != (types.Hash{0x01}) {
		t.Fatalf("guard read after own SSTORE = %v, want 0x01 (reentrancy guard reads false)", got)
	}

	// Nonce and code follow the same own-write rule.
	w.SetNonce(addr, 5)
	if got := w.GetNonce(addr); got != 5 {
		t.Fatalf("GetNonce after own SetNonce = %d, want 5", got)
	}
	w.SetCode(contract, []byte{0x60, 0x00})
	if got := w.GetCode(contract); len(got) != 2 || got[0] != 0x60 {
		t.Fatalf("GetCode after own SetCode = %v, want own code", got)
	}

	// Revert must discard the post-snapshot own writes.
	snap := w.Snapshot()
	w.SetState(contract, guardSlot, types.Hash{0x99})
	w.RevertToSnapshot(snap)
	if got := w.GetState(contract, guardSlot); got != (types.Hash{0x01}) {
		t.Fatalf("guard read after revert = %v, want pre-snapshot 0x01", got)
	}
}

// ---------------------------------------------------------------------------
// Fix 2: aborted incarnation cleanup + fail-closed found==false policy
// ---------------------------------------------------------------------------

// TestRun02_Fix2_AbortDeletesMVMemoryVersions verifies that AbortTransaction
// purges the aborted incarnation's writes from MVMemory via the abort hook,
// while the H-3 incarnation check still protects a retry that already
// re-wrote a key with a newer incarnation.
func TestRun02_Fix2_AbortDeletesMVMemoryVersions(t *testing.T) {
	mvm := NewMVMemory()
	addr := types.Address{0x0A}

	// Aborted incarnation (tx=1, inc=0) wrote a balance and a nonce.
	mvm.WriteBalance(addr, 1, 0, big.NewInt(123))
	mvm.WriteNonce(addr, 1, 0, 4)

	sched := NewScheduler(3)
	sched.SetAbortHook(func(txIdx, incarnation int) {
		mvm.DeleteVersion(txIdx, incarnation)
	})

	sched.AbortTransaction(1)

	if _, _, ok := mvm.ReadBalance(addr, 2); ok {
		t.Fatal("aborted incarnation's balance write survived AbortTransaction")
	}
	if _, _, ok := mvm.ReadNonce(addr, 2); ok {
		t.Fatal("aborted incarnation's nonce write survived AbortTransaction")
	}
	if got := sched.GetIncarnation(1); got != 1 {
		t.Fatalf("incarnation after abort = %d, want 1", got)
	}
	if st := TxStatus(atomic.LoadInt32(&sched.GetState(1).Status)); st != TxStatusAborted {
		t.Fatalf("status after abort = %v, want TxStatusAborted", st)
	}

	// H-3 protection must still hold: a delete request for the aborted
	// incarnation must not clobber a newer incarnation's re-write.
	mvm.WriteBalance(addr, 2, 1, big.NewInt(999))
	sched.AbortTransaction(2) // hook deletes (2, 0); stored entry is (2, 1)
	v, ver, ok := mvm.ReadBalance(addr, 3)
	if !ok || v.Int64() != 999 || ver.Incarnation != 1 {
		t.Fatalf("retry write clobbered by abort cleanup: v=%s ver=%+v ok=%v", v, ver, ok)
	}
}

// TestRun02_Fix2_ValidationFoundFalsePolicy pins the fail-closed found==false
// policy in validateTransaction: a read recorded against another
// transaction's write must NOT validate when that version is gone from
// MVMemory (writer aborted), while base-state reads stay valid and matching
// live versions (and self-reads) validate trivially.
func TestRun02_Fix2_ValidationFoundFalsePolicy(t *testing.T) {
	addr := types.Address{0x0A}
	key := types.Hash{0x03}

	t.Run("writer-backed read with vanished version is invalid", func(t *testing.T) {
		pe := NewParallelExecutor(DefaultConfig())
		pe.baseState = newMinimalMockState()
		pe.scheduler = NewScheduler(3)
		// MVMemory is empty: the writer's (1,0) entry was deleted on abort.
		st := pe.scheduler.GetState(2)
		st.ReadSet = []ReadDescriptor{{
			Key:     balanceKey{addr},
			Version: Version{TxIndex: 1, Incarnation: 0},
		}}
		pe.validateTransaction(2)
		if st := TxStatus(atomic.LoadInt32(&st.Status)); st != TxStatusAborted {
			t.Fatalf("status = %v, want TxStatusAborted (stale dependent must be re-executed)", st)
		}
	})

	t.Run("base-backed read stays valid when nothing found", func(t *testing.T) {
		pe := NewParallelExecutor(DefaultConfig())
		pe.baseState = newMinimalMockState()
		pe.scheduler = NewScheduler(3)
		st := pe.scheduler.GetState(2)
		st.ReadSet = []ReadDescriptor{{
			Key:     balanceKey{addr},
			Version: Version{TxIndex: -1, Incarnation: 0},
		}}
		pe.validateTransaction(2)
		if st := TxStatus(atomic.LoadInt32(&st.Status)); st != TxStatusValidated {
			t.Fatalf("status = %v, want TxStatusValidated (base read cannot be invalidated)", st)
		}
	})

	t.Run("matching live writer version is valid", func(t *testing.T) {
		pe := NewParallelExecutor(DefaultConfig())
		pe.baseState = newMinimalMockState()
		pe.mvMemory.WriteBalance(addr, 1, 0, big.NewInt(500))
		pe.scheduler = NewScheduler(3)
		st := pe.scheduler.GetState(2)
		st.ReadSet = []ReadDescriptor{{
			Key:     balanceKey{addr},
			Version: Version{TxIndex: 1, Incarnation: 0, Value: big.NewInt(500)},
		}}
		pe.validateTransaction(2)
		if st := TxStatus(atomic.LoadInt32(&st.Status)); st != TxStatusValidated {
			t.Fatalf("status = %v, want TxStatusValidated", st)
		}
	})

	t.Run("self-read is trivially valid despite lower writer", func(t *testing.T) {
		pe := NewParallelExecutor(DefaultConfig())
		pe.baseState = newMinimalMockState()
		// A lower-index transaction wrote the same key; the read was
		// satisfied by tx 2's own pending write instead.
		pe.mvMemory.WriteBalance(addr, 1, 0, big.NewInt(500))
		pe.scheduler = NewScheduler(3)
		st := pe.scheduler.GetState(2)
		st.ReadSet = []ReadDescriptor{{
			Key:     storageKeyWrapper{addr, key},
			Version: Version{TxIndex: 2, Incarnation: 0},
		}}
		pe.validateTransaction(2)
		if st := TxStatus(atomic.LoadInt32(&st.Status)); st != TxStatusValidated {
			t.Fatalf("status = %v, want TxStatusValidated (self-reads validate trivially)", st)
		}
	})
}

// ---------------------------------------------------------------------------
// Fix 3: validateResults self-read recognition
// ---------------------------------------------------------------------------

// TestRun02_Fix3_ValidateResults_SelfReadNoSpuriousConflict verifies that a
// read of the transaction's own final write validates as consistent, while
// genuine cross-tx conflicts (stale base read under a prior writer, malformed
// self-read on a key the tx never writes) are still rejected.
func TestRun02_Fix3_ValidateResults_SelfReadNoSpuriousConflict(t *testing.T) {
	addrA := types.Address{0xA0}
	addrB := types.Address{0xB0}
	addrC := types.Address{0xC0}
	addrD := types.Address{0xD0}
	balKey := stateResourceKey{kind: resourceBalance}
	stoKey := storageResourceKey(types.Hash{0x05})
	selfVal := types.Hash{0xAA} // value the self-read must observe

	newPQ := func(r0, r1 *ContractExecutionResult) *ParallelQVM {
		cfg := DefaultParallelQVMConfig()
		cfg.ChainID = 1
		pq := NewParallelQVM(cfg)
		pq.EnableConsensusMode()
		pq.incarnations = make([]int32, 2)
		pq.results = []*ContractExecutionResult{r0, r1}
		return pq
	}

	baseR0 := func() *ContractExecutionResult {
		return &ContractExecutionResult{
			Index:        0,
			Success:      true,
			Incarnation:  0,
			StateChanges: NewStateChanges(),
			ReadSet: map[types.Address]map[stateResourceKey]Version{
				addrA: {balKey: {TxIndex: -1, Incarnation: 0, Value: big.NewInt(1000)}},
			},
			WriteSet: map[types.Address]map[stateResourceKey]any{
				addrA: {balKey: big.NewInt(900)},
				addrB: {balKey: big.NewInt(100)},
			},
		}
	}

	t.Run("self-read validates without conflict", func(t *testing.T) {
		r1 := &ContractExecutionResult{
			Index:        1,
			Success:      true,
			Incarnation:  0,
			StateChanges: NewStateChanges(),
			// SSTORE-then-SLOAD pattern: read of a key tx 1 wrote itself.
			ReadSet: map[types.Address]map[stateResourceKey]Version{
				addrC: {stoKey: {TxIndex: 1, Incarnation: 0, Value: selfVal}},
			},
			WriteSet: map[types.Address]map[stateResourceKey]any{
				addrC: {stoKey: selfVal},
			},
		}
		pq := newPQ(baseR0(), r1)
		if !pq.validateResults() {
			t.Fatal("read-own-write flagged as cross-tx conflict (retry storm / sequential fallback)")
		}
	})

	t.Run("stale base read under prior writer still conflicts", func(t *testing.T) {
		r1 := &ContractExecutionResult{
			Index:        1,
			Success:      true,
			Incarnation:  0,
			StateChanges: NewStateChanges(),
			// Read addrB from base, but tx 0 finally writes addrB.
			ReadSet: map[types.Address]map[stateResourceKey]Version{
				addrB: {balKey: {TxIndex: -1, Incarnation: 0}},
			},
			WriteSet: map[types.Address]map[stateResourceKey]any{
				addrC: {stoKey: selfVal},
			},
		}
		pq := newPQ(baseR0(), r1)
		if pq.validateResults() {
			t.Fatal("stale cross-tx read validated (conflict detection lost)")
		}
	})

	t.Run("malformed self-read on unwritten key fails closed", func(t *testing.T) {
		r1 := &ContractExecutionResult{
			Index:        1,
			Success:      true,
			Incarnation:  0,
			StateChanges: NewStateChanges(),
			// Recorded as a self-read but tx 1 never writes addrD.
			ReadSet: map[types.Address]map[stateResourceKey]Version{
				addrD: {stoKey: {TxIndex: 1, Incarnation: 0, Value: selfVal}},
			},
			WriteSet: map[types.Address]map[stateResourceKey]any{
				addrC: {stoKey: selfVal},
			},
		}
		pq := newPQ(baseR0(), r1)
		if pq.validateResults() {
			t.Fatal("malformed self-read validated (fail-closed policy lost)")
		}
	})
}

// ---------------------------------------------------------------------------
// Fix 4: applyStateChanges consumes SelfDestructed
// ---------------------------------------------------------------------------

// TestRun02_Fix4_ApplyStateChanges_SelfDestructApplied verifies that a
// SELFDESTRUCT recorded during parallel execution zeroes the destroyed
// account's balance, nonce and code in committed state (storage is retained,
// matching the sequential adapter), the beneficiary credit survives, and a
// later same-batch re-credit of the address is not erased.
func TestRun02_Fix4_ApplyStateChanges_SelfDestructApplied(t *testing.T) {
	cfg := DefaultParallelQVMConfig()
	cfg.ChainID = 1

	t.Run("destroyed account zeroed, beneficiary credited", func(t *testing.T) {
		state := newMinimalMockState()
		contract := types.Address{0xD1}
		beneficiary := types.Address{0xD2}
		stoKey := types.Hash{0x07}

		state.SetBalance(contract, big.NewInt(500))
		state.SetNonce(contract, 3)
		state.SetCode(contract, []byte{0x60, 0x00})
		state.SetState(contract, stoKey, types.Hash{0xBB})

		pq := NewParallelQVM(cfg)
		pq.baseState = state

		changes := NewStateChanges()
		changes.MarkSelfDestruct(contract)
		// The interpreter transferred the balance to the beneficiary before
		// marking the flag (opSelfDestruct).
		changes.Balances[beneficiary] = big.NewInt(500)

		pq.applyStateChanges(changes)

		if got := state.GetBalance(contract).Int64(); got != 0 {
			t.Fatalf("destroyed contract balance = %d, want 0", got)
		}
		if got := state.GetNonce(contract); got != 0 {
			t.Fatalf("destroyed contract nonce = %d, want 0", got)
		}
		if got := state.GetCode(contract); len(got) != 0 {
			t.Fatalf("destroyed contract code = %v, want empty", got)
		}
		if got := state.GetState(contract, stoKey); got != (types.Hash{0xBB}) {
			t.Fatalf("destroyed contract storage = %v, want retained (sequential adapter keeps slots)", got)
		}
		if got := state.GetBalance(beneficiary).Int64(); got != 500 {
			t.Fatalf("beneficiary balance = %d, want 500", got)
		}
	})

	t.Run("later same-batch re-credit wins over destruction", func(t *testing.T) {
		state := newMinimalMockState()
		contract := types.Address{0xD3}

		pq := NewParallelQVM(cfg)
		pq.baseState = state

		changes := NewStateChanges()
		changes.MarkSelfDestruct(contract)
		// A later transaction in the same batch credited the address.
		changes.Balances[contract] = big.NewInt(77)

		pq.applyStateChanges(changes)

		if got := state.GetBalance(contract).Int64(); got != 77 {
			t.Fatalf("re-credited balance = %d, want 77 (serial order: later write wins)", got)
		}
		if got := state.GetNonce(contract); got != 0 {
			t.Fatalf("nonce = %d, want 0", got)
		}
	})
}

// ---------------------------------------------------------------------------
// run-02 re-review residual: per-abort DeleteVersion scoped to the aborted
// tx's own write set
// ---------------------------------------------------------------------------

// TestRun02_Residual_DeleteVersionScopedToOwnWrites pins the semantics of the
// per-tx write index added to MVMemory. Pre-fix, every abort hook call
// Range-scanned ALL four stores (O(total distinct keys) per abort, repeated
// for every abort in conflict-heavy blocks). Post-fix, DeleteVersion visits
// only the keys the aborted incarnation actually wrote. The behavioral
// contract must be unchanged: the aborted incarnation's writes disappear from
// every store, unrelated transactions' writes are untouched, and the index
// does not leak entries.
func TestRun02_Residual_DeleteVersionScopedToOwnWrites(t *testing.T) {
	mvm := NewMVMemory()
	victim := types.Address{0x0A}
	other := types.Address{0x0B}
	skey := types.Hash{0x01}

	// tx 1 (inc 0) writes all four stores; tx 0 writes unrelated keys.
	mvm.WriteBalance(victim, 1, 0, big.NewInt(1))
	mvm.WriteNonce(victim, 1, 0, 7)
	mvm.WriteStorage(victim, skey, 1, 0, types.Hash{0xAA})
	mvm.WriteCode(victim, 1, 0, []byte{0xDE, 0xAD})
	mvm.WriteBalance(other, 0, 0, big.NewInt(2))
	mvm.WriteStorage(other, skey, 0, 0, types.Hash{0xBB})

	mvm.DeleteVersion(1, 0)

	if _, _, ok := mvm.ReadBalance(victim, 2); ok {
		t.Fatal("aborted incarnation's balance write survived DeleteVersion")
	}
	if _, _, ok := mvm.ReadNonce(victim, 2); ok {
		t.Fatal("aborted incarnation's nonce write survived DeleteVersion")
	}
	if _, _, ok := mvm.ReadStorage(victim, skey, 2); ok {
		t.Fatal("aborted incarnation's storage write survived DeleteVersion")
	}
	if _, _, ok := mvm.ReadCode(victim, 2); ok {
		t.Fatal("aborted incarnation's code write survived DeleteVersion")
	}

	// Unrelated transactions' writes must be untouched.
	if v, _, ok := mvm.ReadBalance(other, 2); !ok || v.Int64() != 2 {
		t.Fatalf("unrelated balance write disturbed: v=%v ok=%v", v, ok)
	}
	if v, _, ok := mvm.ReadStorage(other, skey, 2); !ok || v != (types.Hash{0xBB}) {
		t.Fatalf("unrelated storage write disturbed: v=%v ok=%v", v, ok)
	}

	// The aborted tx's index entries must be gone; the other tx's must remain
	// (balance + storage) so ITS aborts can still be scoped.
	mvm.writesMu.Lock()
	if _, ok := mvm.writes[1]; ok {
		t.Error("write index retained entries for the deleted tx (index leak)")
	}
	if got := len(mvm.writes[0]); got != 2 {
		t.Errorf("other tx's index entries = %d, want 2", got)
	}
	mvm.writesMu.Unlock()
}

// TestRun02_Residual_DeleteVersionKeepsNewerIncarnationIndexed pins the
// double-abort corner interaction: a key re-written by an in-flight newer
// incarnation keeps its write-index entry after an abort pass for the older
// incarnation (H-3 makes that pass a no-op on the store), so a LATER abort of
// the newer incarnation still purges it. Losing the entry here would let a
// stale write survive into validation — the exact hole the abort hook exists
// to close.
func TestRun02_Residual_DeleteVersionKeepsNewerIncarnationIndexed(t *testing.T) {
	mvm := NewMVMemory()
	addr := types.Address{0x0C}

	// inc 0 writes the key, then an in-flight retry (inc 1) re-writes it
	// before the abort pass for inc 0 runs (add replaces the stored version).
	mvm.WriteBalance(addr, 1, 0, big.NewInt(1))
	mvm.WriteBalance(addr, 1, 1, big.NewInt(2))

	mvm.DeleteVersion(1, 0)
	if v, ver, ok := mvm.ReadBalance(addr, 2); !ok || v.Int64() != 2 || ver.Incarnation != 1 {
		t.Fatalf("newer incarnation's rewrite clobbered by older-incarnation delete: v=%v ver=%+v ok=%v", v, ver, ok)
	}

	// The later abort of the newer incarnation must still find the key in
	// the write index and purge it.
	mvm.DeleteVersion(1, 1)
	if _, _, ok := mvm.ReadBalance(addr, 2); ok {
		t.Fatal("newer incarnation's write survived its own abort (index entry lost)")
	}
}
