// Quantaureum Node source, version 1.0.0.
package txpool

import (
	"math/big"
	"strings"
	"testing"

	"github.com/quantaureum/qau/economics"
	"github.com/quantaureum/qau/encoding"
	"github.com/quantaureum/qau/types"
)

// ledgerTestState is a minimal in-memory StateDB with snapshot/revert support.
// It models the storage and balance semantics the unstake ledger relies on
// (including reverting ledger writes on failed transactions).
type ledgerTestState struct {
	balances  map[types.Address]*big.Int
	nonces    map[types.Address]uint64
	code      map[types.Address][]byte
	storage   map[types.Address]map[types.Hash]types.Hash
	snapshots []ledgerTestStateSnapshot
}

type ledgerTestStateSnapshot struct {
	balances map[types.Address]*big.Int
	nonces   map[types.Address]uint64
	code     map[types.Address][]byte
	storage  map[types.Address]map[types.Hash]types.Hash
}

func newLedgerTestState() *ledgerTestState {
	return &ledgerTestState{
		balances: make(map[types.Address]*big.Int),
		nonces:   make(map[types.Address]uint64),
		code:     make(map[types.Address][]byte),
		storage:  make(map[types.Address]map[types.Hash]types.Hash),
	}
}

func (s *ledgerTestState) GetBalance(addr types.Address) *big.Int {
	if bal, ok := s.balances[addr]; ok {
		return new(big.Int).Set(bal)
	}
	return new(big.Int)
}

func (s *ledgerTestState) SetBalance(addr types.Address, balance *big.Int) {
	s.balances[addr] = new(big.Int).Set(balance)
}

func (s *ledgerTestState) GetNonce(addr types.Address) uint64 {
	return s.nonces[addr]
}

func (s *ledgerTestState) SetNonce(addr types.Address, nonce uint64) {
	s.nonces[addr] = nonce
}

func (s *ledgerTestState) IncrementNonce(addr types.Address) {
	s.nonces[addr]++
}

func (s *ledgerTestState) GetCode(addr types.Address) []byte {
	if code, ok := s.code[addr]; ok {
		return append([]byte(nil), code...)
	}
	return nil
}

func (s *ledgerTestState) SetCode(addr types.Address, code []byte) {
	s.code[addr] = append([]byte(nil), code...)
}

func (s *ledgerTestState) GetState(addr types.Address, key types.Hash) types.Hash {
	if slots, ok := s.storage[addr]; ok {
		return slots[key]
	}
	return types.Hash{}
}

func (s *ledgerTestState) SetState(addr types.Address, key, value types.Hash) {
	slots, ok := s.storage[addr]
	if !ok {
		slots = make(map[types.Hash]types.Hash)
		s.storage[addr] = slots
	}
	slots[key] = value
}

func (s *ledgerTestState) Snapshot() int {
	s.snapshots = append(s.snapshots, s.copySnapshot())
	return len(s.snapshots) - 1
}

func (s *ledgerTestState) RevertToSnapshot(id int) {
	if id < 0 || id >= len(s.snapshots) {
		return
	}
	snap := s.snapshots[id]
	s.balances = snap.balances
	s.nonces = snap.nonces
	s.code = snap.code
	s.storage = snap.storage
	s.snapshots = s.snapshots[:id]
}

func (s *ledgerTestState) copySnapshot() ledgerTestStateSnapshot {
	snap := ledgerTestStateSnapshot{
		balances: make(map[types.Address]*big.Int, len(s.balances)),
		nonces:   make(map[types.Address]uint64, len(s.nonces)),
		code:     make(map[types.Address][]byte, len(s.code)),
		storage:  make(map[types.Address]map[types.Hash]types.Hash, len(s.storage)),
	}
	for addr, bal := range s.balances {
		snap.balances[addr] = new(big.Int).Set(bal)
	}
	for addr, nonce := range s.nonces {
		snap.nonces[addr] = nonce
	}
	for addr, code := range s.code {
		snap.code[addr] = append([]byte(nil), code...)
	}
	for addr, slots := range s.storage {
		copied := make(map[types.Hash]types.Hash, len(slots))
		for key, value := range slots {
			copied[key] = value
		}
		snap.storage[addr] = copied
	}
	return snap
}

func ledgerTestAddr(b byte) types.Address {
	var addr types.Address
	addr[19] = b
	return addr
}

func newLedgerTestExecutor(activation uint64) *TxExecutor {
	executor := NewTxExecutor()
	executor.SetUnstakeLedgerActivationHeight(activation)
	return executor
}

func ledgerTestBlock(number uint64) *BlockContext {
	return &BlockContext{BlockNumber: number}
}

func ledgerTestStakeTx(from types.Address, nonce uint64, amount int64) *encoding.Transaction {
	to := economics.StakingContractAddress
	return &encoding.Transaction{
		Type:     encoding.TxTypeStake,
		Nonce:    nonce,
		From:     from,
		To:       &to,
		Value:    big.NewInt(amount),
		GasLimit: 21000,
		GasPrice: big.NewInt(0),
	}
}

func ledgerTestUnstakeTx(from types.Address, nonce uint64, amount int64) *encoding.Transaction {
	to := economics.StakingContractAddress
	return &encoding.Transaction{
		Type:     encoding.TxTypeUnstake,
		Nonce:    nonce,
		From:     from,
		To:       &to,
		Value:    big.NewInt(amount),
		GasLimit: 21000,
		GasPrice: big.NewInt(0),
	}
}

func ledgerTestWithdrawTx(from types.Address, nonce uint64) *encoding.Transaction {
	to := economics.StakingContractAddress
	return &encoding.Transaction{
		Type:     encoding.TxTypeWithdrawUnstake,
		Nonce:    nonce,
		From:     from,
		To:       &to,
		Value:    big.NewInt(0),
		GasLimit: 21000,
		GasPrice: big.NewInt(0),
	}
}

func execLedgerTestTx(executor *TxExecutor, state *ledgerTestState, tx *encoding.Transaction, blockNumber uint64) *Receipt {
	return executor.Execute(tx, state, ledgerTestBlock(blockNumber))
}

func assertLedgerAmount(t *testing.T, state *ledgerTestState, account types.Address, field byte, want int64) {
	t.Helper()
	got := readUnstakeLedgerAmount(state, account, field)
	if got.Cmp(big.NewInt(want)) != 0 {
		t.Fatalf("ledger field %d for %s = %s, want %d", field, account.String(), got.String(), want)
	}
}

func TestUnstakeLedgerStakeUnstakeWithdrawFlow(t *testing.T) {
	state := newLedgerTestState()
	executor := newLedgerTestExecutor(100)
	owner := ledgerTestAddr(0xA1)
	state.SetBalance(owner, big.NewInt(1_000_000))

	// Stake after activation credits withdrawable principal.
	if r := execLedgerTestTx(executor, state, ledgerTestStakeTx(owner, 0, 1000), 100); r.Status != 1 {
		t.Fatalf("stake failed: %s", r.Error)
	}
	assertLedgerAmount(t, state, owner, unstakeLedgerFieldPrincipal, 1000)
	if got := state.GetBalance(economics.StakingContractAddress); got.Cmp(big.NewInt(1000)) != 0 {
		t.Fatalf("staking contract balance = %s, want 1000", got.String())
	}

	// Unstake moves principal into a locked pending request.
	if r := execLedgerTestTx(executor, state, ledgerTestUnstakeTx(owner, 1, 400), 100); r.Status != 1 {
		t.Fatalf("unstake failed: %s", r.Error)
	}
	assertLedgerAmount(t, state, owner, unstakeLedgerFieldPrincipal, 600)
	assertLedgerAmount(t, state, owner, unstakeLedgerFieldPendingAmount, 400)
	unlock := uint64(100) + unstakeLedgerUnbondingPeriod
	if got := readUnstakeLedgerUnlockHeight(state, owner); got != unlock {
		t.Fatalf("unlock height = %d, want %d", got, unlock)
	}

	// Withdraw before the unlock height fails and consumes nothing.
	beforeOwner := state.GetBalance(owner)
	beforeContract := state.GetBalance(economics.StakingContractAddress)
	if r := execLedgerTestTx(executor, state, ledgerTestWithdrawTx(owner, 2), unlock-1); r.Status != 0 {
		t.Fatalf("withdraw before unlock succeeded: %+v", r)
	} else if !strings.Contains(r.Error, "locked") {
		t.Fatalf("withdraw before unlock error = %q, want locked", r.Error)
	}
	assertLedgerAmount(t, state, owner, unstakeLedgerFieldPendingAmount, 400)
	if got := state.GetBalance(owner); got.Cmp(beforeOwner) != 0 {
		t.Fatalf("owner balance changed on failed withdraw: %s -> %s", beforeOwner.String(), got.String())
	}
	if got := state.GetBalance(economics.StakingContractAddress); got.Cmp(beforeContract) != 0 {
		t.Fatalf("contract balance changed on failed withdraw: %s -> %s", beforeContract.String(), got.String())
	}

	// Withdraw at the unlock height pays the recorded principal and clears request.
	if r := execLedgerTestTx(executor, state, ledgerTestWithdrawTx(owner, 3), unlock); r.Status != 1 {
		t.Fatalf("withdraw at unlock failed: %s", r.Error)
	}
	assertLedgerAmount(t, state, owner, unstakeLedgerFieldPendingAmount, 0)
	if got := readUnstakeLedgerUnlockHeight(state, owner); got != 0 {
		t.Fatalf("unlock height after withdraw = %d, want 0", got)
	}
	if got := state.GetBalance(owner); got.Cmp(new(big.Int).Add(beforeOwner, big.NewInt(400))) != 0 {
		t.Fatalf("owner balance after withdraw = %s, want %s", got.String(), new(big.Int).Add(beforeOwner, big.NewInt(400)).String())
	}
	if got := state.GetBalance(economics.StakingContractAddress); got.Cmp(big.NewInt(600)) != 0 {
		t.Fatalf("contract balance after withdraw = %s, want 600", got.String())
	}

	// A second withdraw finds no pending request.
	afterOwner := state.GetBalance(owner)
	if r := execLedgerTestTx(executor, state, ledgerTestWithdrawTx(owner, 4), unlock+1); r.Status != 0 {
		t.Fatalf("second withdraw succeeded: %+v", r)
	} else if !strings.Contains(r.Error, "no pending unstake request") {
		t.Fatalf("second withdraw error = %q, want no pending request", r.Error)
	}
	if got := state.GetBalance(owner); got.Cmp(afterOwner) != 0 {
		t.Fatalf("owner balance changed on second withdraw: %s -> %s", afterOwner.String(), got.String())
	}
}

func TestUnstakeLedgerRepeatedUnstakeResetsUnlock(t *testing.T) {
	state := newLedgerTestState()
	executor := newLedgerTestExecutor(100)
	owner := ledgerTestAddr(0xA2)
	state.SetBalance(owner, big.NewInt(1_000_000))

	if r := execLedgerTestTx(executor, state, ledgerTestStakeTx(owner, 0, 1000), 100); r.Status != 1 {
		t.Fatalf("stake failed: %s", r.Error)
	}
	if r := execLedgerTestTx(executor, state, ledgerTestUnstakeTx(owner, 1, 200), 100); r.Status != 1 {
		t.Fatalf("first unstake failed: %s", r.Error)
	}
	if r := execLedgerTestTx(executor, state, ledgerTestUnstakeTx(owner, 2, 300), 150); r.Status != 1 {
		t.Fatalf("second unstake failed: %s", r.Error)
	}
	assertLedgerAmount(t, state, owner, unstakeLedgerFieldPrincipal, 500)
	assertLedgerAmount(t, state, owner, unstakeLedgerFieldPendingAmount, 500)
	unlock := uint64(150) + unstakeLedgerUnbondingPeriod
	if got := readUnstakeLedgerUnlockHeight(state, owner); got != unlock {
		t.Fatalf("unlock height = %d, want %d", got, unlock)
	}

	// The earlier unlock height is no longer sufficient.
	if r := execLedgerTestTx(executor, state, ledgerTestWithdrawTx(owner, 3), 100+unstakeLedgerUnbondingPeriod); r.Status != 0 {
		t.Fatalf("withdraw with stale unlock height succeeded: %+v", r)
	}
	// The reset unlock height releases the combined pending amount.
	before := state.GetBalance(owner)
	if r := execLedgerTestTx(executor, state, ledgerTestWithdrawTx(owner, 4), unlock); r.Status != 1 {
		t.Fatalf("withdraw after reset unlock failed: %s", r.Error)
	}
	if got := state.GetBalance(owner); got.Cmp(new(big.Int).Add(before, big.NewInt(500))) != 0 {
		t.Fatalf("owner balance after withdraw = %s, want %s", got.String(), new(big.Int).Add(before, big.NewInt(500)).String())
	}
}

func TestUnstakeLedgerActivationHeightGating(t *testing.T) {
	state := newLedgerTestState()
	executor := newLedgerTestExecutor(100)
	owner := ledgerTestAddr(0xA3)
	state.SetBalance(owner, big.NewInt(1_000_000))

	// Pre-activation stake and unstake execute historically but never write ledger state.
	if r := execLedgerTestTx(executor, state, ledgerTestStakeTx(owner, 0, 1000), 99); r.Status != 1 {
		t.Fatalf("pre-activation stake failed: %s", r.Error)
	}
	if r := execLedgerTestTx(executor, state, ledgerTestUnstakeTx(owner, 1, 400), 99); r.Status != 1 {
		t.Fatalf("pre-activation unstake failed: %s", r.Error)
	}
	assertLedgerAmount(t, state, owner, unstakeLedgerFieldPrincipal, 0)
	assertLedgerAmount(t, state, owner, unstakeLedgerFieldPendingAmount, 0)
	if len(state.storage[economics.StakingContractAddress]) != 0 {
		t.Fatalf("pre-activation staking tx wrote storage slots")
	}

	// Withdraw is rejected before activation without state changes.
	if r := execLedgerTestTx(executor, state, ledgerTestWithdrawTx(owner, 2), 99); r.Status != 0 {
		t.Fatalf("pre-activation withdraw succeeded: %+v", r)
	} else if !strings.Contains(r.Error, "before unstake ledger activation") {
		t.Fatalf("pre-activation withdraw error = %q", r.Error)
	}

	// Post-activation stake writes the ledger and can be withdrawn.
	if r := execLedgerTestTx(executor, state, ledgerTestStakeTx(owner, 3, 500), 100); r.Status != 1 {
		t.Fatalf("post-activation stake failed: %s", r.Error)
	}
	assertLedgerAmount(t, state, owner, unstakeLedgerFieldPrincipal, 500)
	if r := execLedgerTestTx(executor, state, ledgerTestUnstakeTx(owner, 4, 500), 100); r.Status != 1 {
		t.Fatalf("post-activation unstake failed: %s", r.Error)
	}
	unlock := uint64(100) + unstakeLedgerUnbondingPeriod
	before := state.GetBalance(owner)
	if r := execLedgerTestTx(executor, state, ledgerTestWithdrawTx(owner, 5), unlock); r.Status != 1 {
		t.Fatalf("post-activation withdraw failed: %s", r.Error)
	}
	if got := state.GetBalance(owner); got.Cmp(new(big.Int).Add(before, big.NewInt(500))) != 0 {
		t.Fatalf("owner balance after withdraw = %s, want %s", got.String(), new(big.Int).Add(before, big.NewInt(500)).String())
	}
}

func TestUnstakeLedgerRejectsMalformedWithdraw(t *testing.T) {
	state := newLedgerTestState()
	executor := newLedgerTestExecutor(100)
	owner := ledgerTestAddr(0xA4)
	state.SetBalance(owner, big.NewInt(1_000_000))

	if r := execLedgerTestTx(executor, state, ledgerTestStakeTx(owner, 0, 1000), 100); r.Status != 1 {
		t.Fatalf("stake failed: %s", r.Error)
	}
	if r := execLedgerTestTx(executor, state, ledgerTestUnstakeTx(owner, 1, 400), 100); r.Status != 1 {
		t.Fatalf("unstake failed: %s", r.Error)
	}
	unlock := uint64(100) + unstakeLedgerUnbondingPeriod
	pendingBefore := readUnstakeLedgerAmount(state, owner, unstakeLedgerFieldPendingAmount)
	contractBefore := state.GetBalance(economics.StakingContractAddress)

	withdraw := func(mutate func(*encoding.Transaction)) *Receipt {
		tx := ledgerTestWithdrawTx(owner, state.GetNonce(owner))
		if mutate != nil {
			mutate(tx)
		}
		return executor.Execute(tx, state, ledgerTestBlock(unlock))
	}

	// Missing recipient.
	if r := withdraw(func(tx *encoding.Transaction) { tx.To = nil }); r.Status != 0 {
		t.Fatalf("withdraw with nil recipient succeeded")
	}
	// Wrong recipient (attacker cannot redirect the payout target).
	wrong := ledgerTestAddr(0xEE)
	if r := withdraw(func(tx *encoding.Transaction) { tx.To = &wrong }); r.Status != 0 {
		t.Fatalf("withdraw with wrong recipient succeeded")
	} else if !strings.Contains(r.Error, "0x...1001") {
		t.Fatalf("wrong recipient error = %q", r.Error)
	}
	// Non-zero value is rejected (amount must come from the ledger only).
	if r := withdraw(func(tx *encoding.Transaction) { tx.Value = big.NewInt(1) }); r.Status != 0 {
		t.Fatalf("withdraw with non-zero value succeeded")
	} else if !strings.Contains(r.Error, "must not carry value") {
		t.Fatalf("non-zero value error = %q", r.Error)
	}
	// Nil block context.
	if r := executor.Execute(ledgerTestWithdrawTx(owner, state.GetNonce(owner)), state, nil); r.Status != 0 {
		t.Fatalf("withdraw with nil block context succeeded")
	} else if !strings.Contains(r.Error, "block context") {
		t.Fatalf("nil block context error = %q", r.Error)
	}

	// Insufficient contract balance fails closed and leaves the request intact.
	state.SetBalance(economics.StakingContractAddress, big.NewInt(100))
	if r := withdraw(nil); r.Status != 0 {
		t.Fatalf("withdraw with insufficient contract balance succeeded")
	} else if !strings.Contains(r.Error, "below request amount") {
		t.Fatalf("insufficient contract balance error = %q", r.Error)
	}
	if got := readUnstakeLedgerAmount(state, owner, unstakeLedgerFieldPendingAmount); got.Cmp(pendingBefore) != 0 {
		t.Fatalf("pending amount changed on failed withdraw: %s -> %s", pendingBefore.String(), got.String())
	}
	if got := state.GetBalance(economics.StakingContractAddress); got.Cmp(big.NewInt(100)) != 0 {
		t.Fatalf("contract balance changed on failed withdraw: %s", got.String())
	}

	// Restoring the contract balance makes the same request claimable.
	state.SetBalance(economics.StakingContractAddress, contractBefore)
	if r := withdraw(nil); r.Status != 1 {
		t.Fatalf("withdraw after balance restore failed: %s", r.Error)
	}
}

func TestUnstakeLedgerCapsAtPrincipalAndPaysRecordedAmount(t *testing.T) {
	state := newLedgerTestState()
	executor := newLedgerTestExecutor(100)
	owner := ledgerTestAddr(0xA5)
	state.SetBalance(owner, big.NewInt(1_000_000))

	if r := execLedgerTestTx(executor, state, ledgerTestStakeTx(owner, 0, 100), 100); r.Status != 1 {
		t.Fatalf("stake failed: %s", r.Error)
	}
	// Requesting more than the contract-backed principal is capped at 100.
	if r := execLedgerTestTx(executor, state, ledgerTestUnstakeTx(owner, 1, 150), 100); r.Status != 1 {
		t.Fatalf("unstake over principal failed: %s", r.Error)
	}
	assertLedgerAmount(t, state, owner, unstakeLedgerFieldPrincipal, 0)
	assertLedgerAmount(t, state, owner, unstakeLedgerFieldPendingAmount, 100)

	// A later unstake with no remaining principal resets the unlock height
	// without increasing the pending amount.
	if r := execLedgerTestTx(executor, state, ledgerTestUnstakeTx(owner, 2, 50), 120); r.Status != 1 {
		t.Fatalf("extra unstake failed: %s", r.Error)
	}
	assertLedgerAmount(t, state, owner, unstakeLedgerFieldPendingAmount, 100)
	unlock := uint64(120) + unstakeLedgerUnbondingPeriod
	if got := readUnstakeLedgerUnlockHeight(state, owner); got != unlock {
		t.Fatalf("unlock height = %d, want %d", got, unlock)
	}

	// Direct transfers to the staking contract are not claimable.
	state.SetBalance(economics.StakingContractAddress, new(big.Int).Add(state.GetBalance(economics.StakingContractAddress), big.NewInt(999)))

	before := state.GetBalance(owner)
	if r := execLedgerTestTx(executor, state, ledgerTestWithdrawTx(owner, 3), unlock); r.Status != 1 {
		t.Fatalf("withdraw failed: %s", r.Error)
	}
	if got := state.GetBalance(owner); got.Cmp(new(big.Int).Add(before, big.NewInt(100))) != 0 {
		t.Fatalf("owner balance after withdraw = %s, want %s", got.String(), new(big.Int).Add(before, big.NewInt(100)).String())
	}
	if got := state.GetBalance(economics.StakingContractAddress); got.Cmp(big.NewInt(999)) != 0 {
		t.Fatalf("contract balance after withdraw = %s, want 999", got.String())
	}
}

func TestUnstakeLedgerDeterministicAcrossReplay(t *testing.T) {
	run := func() (*ledgerTestState, types.Address) {
		state := newLedgerTestState()
		executor := newLedgerTestExecutor(100)
		owner := ledgerTestAddr(0xA6)
		state.SetBalance(owner, big.NewInt(1_000_000))

		// Historical block below activation must not write storage.
		if r := execLedgerTestTx(executor, state, ledgerTestStakeTx(owner, 0, 700), 99); r.Status != 1 {
			t.Fatalf("historical stake failed: %s", r.Error)
		}
		if r := execLedgerTestTx(executor, state, ledgerTestStakeTx(owner, 1, 300), 100); r.Status != 1 {
			t.Fatalf("active stake failed: %s", r.Error)
		}
		if r := execLedgerTestTx(executor, state, ledgerTestUnstakeTx(owner, 2, 250), 100); r.Status != 1 {
			t.Fatalf("active unstake failed: %s", r.Error)
		}
		unlock := uint64(100) + unstakeLedgerUnbondingPeriod
		if r := execLedgerTestTx(executor, state, ledgerTestWithdrawTx(owner, 3), unlock); r.Status != 1 {
			t.Fatalf("active withdraw failed: %s", r.Error)
		}
		return state, owner
	}

	stateA, ownerA := run()
	stateB, ownerB := run()
	if ownerA != ownerB {
		t.Fatalf("owner mismatch")
	}
	if gotA, gotB := stateA.GetBalance(ownerA), stateB.GetBalance(ownerB); gotA.Cmp(gotB) != 0 {
		t.Fatalf("replay owner balance mismatch: %s vs %s", gotA.String(), gotB.String())
	}
	slotsA := stateA.storage[economics.StakingContractAddress]
	slotsB := stateB.storage[economics.StakingContractAddress]
	if len(slotsA) != len(slotsB) {
		t.Fatalf("replay storage slot count mismatch: %d vs %d", len(slotsA), len(slotsB))
	}
	for key, valueA := range slotsA {
		if valueB, ok := slotsB[key]; !ok || valueA != valueB {
			t.Fatalf("replay storage mismatch at %x", key[:])
		}
	}
	// 300 staked - 250 withdrawn leaves 50 principal and a cleared pending request.
	assertLedgerAmount(t, stateA, ownerA, unstakeLedgerFieldPrincipal, 50)
	assertLedgerAmount(t, stateA, ownerA, unstakeLedgerFieldPendingAmount, 0)
}

func TestUnstakeLedgerActivationHeightAccessors(t *testing.T) {
	executor := NewTxExecutor()
	if executor.unstakeLedgerActivationHeight != 0 {
		t.Fatalf("default activation height = %d, want 0", executor.unstakeLedgerActivationHeight)
	}
	executor.SetUnstakeLedgerActivationHeight(550000)
	if executor.unstakeLedgerActivationHeight != 550000 {
		t.Fatalf("activation height = %d, want 550000", executor.unstakeLedgerActivationHeight)
	}
	// A nil block context never activates the ledger.
	if executor.unstakeLedgerActive(nil) {
		t.Fatalf("nil block context must not activate the ledger")
	}
	if executor.unstakeLedgerActive(&BlockContext{BlockNumber: 549999}) {
		t.Fatalf("block below activation height must not be active")
	}
	if !executor.unstakeLedgerActive(&BlockContext{BlockNumber: 550000}) {
		t.Fatalf("block at activation height must be active")
	}
}
