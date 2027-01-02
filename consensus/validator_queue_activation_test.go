package consensus

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/quantaureum/qau/types"
)

func newQueueTestValidator(t *testing.T, vm *ValidatorManager) types.Address {
	t.Helper()
	_, pubKey := createTestKeyPair(t)
	addr := pubKey.Address()
	if err := vm.AddValidator(addr, addr, pubKey, validStake(), 100, 10); err != nil {
		t.Fatalf("AddValidator: %v", err)
	}
	return addr
}

func TestScheduleActivation_ActivatesOnlyAtActivationEpoch(t *testing.T) {
	vm := NewValidatorManager()
	addr := newQueueTestValidator(t, vm)

	if err := vm.ScheduleActivation(addr, 14); err != nil {
		t.Fatalf("ScheduleActivation: %v", err)
	}
	info, _ := vm.GetValidator(addr)
	if info.Active || !info.ActivationPending || info.ActivationEpoch != 14 {
		t.Fatalf("unexpected state after schedule: active=%v pending=%v epoch=%d",
			info.Active, info.ActivationPending, info.ActivationEpoch)
	}
	if due := vm.ListPendingActivations(13); len(due) != 0 {
		t.Fatalf("validator due before activation epoch: %v", due)
	}
	if due := vm.ListPendingActivations(14); len(due) != 1 || due[0] != addr {
		t.Fatalf("ListPendingActivations(14)=%v, want [%v]", due, addr)
	}
	if err := vm.ActivateScheduledValidator(addr, 13, nil); err == nil {
		t.Fatal("activation before ActivationEpoch must be rejected")
	}

	newStake := new(big.Int).Mul(big.NewInt(40), big.NewInt(1e18))
	if err := vm.ActivateScheduledValidator(addr, 14, newStake); err != nil {
		t.Fatalf("ActivateScheduledValidator: %v", err)
	}
	info, _ = vm.GetValidator(addr)
	if !info.Active || !info.EverActivated || info.ActivationPending {
		t.Fatalf("unexpected state after activation: active=%v ever=%v pending=%v",
			info.Active, info.EverActivated, info.ActivationPending)
	}
	if info.ActivationEpoch != 14 {
		t.Fatalf("ActivationEpoch not retained for rebuild ordering: %d", info.ActivationEpoch)
	}
	if info.Stake.Cmp(newStake) != 0 {
		t.Fatalf("stake not refreshed from chain on activation: got %s want %s", info.Stake, newStake)
	}
	if due := vm.ListPendingActivations(20); len(due) != 0 {
		t.Fatalf("activated validator still listed as pending: %v", due)
	}
}

func TestListPendingActivations_DeterministicOrder(t *testing.T) {
	vm := NewValidatorManager()
	var addrs []types.Address
	for i := 0; i < 4; i++ {
		addrs = append(addrs, newQueueTestValidator(t, vm))
	}
	epochs := []uint64{16, 14, 16, 14}
	for i, addr := range addrs {
		if err := vm.ScheduleActivation(addr, epochs[i]); err != nil {
			t.Fatalf("ScheduleActivation[%d]: %v", i, err)
		}
	}
	got := vm.ListPendingActivations(20)
	if len(got) != 4 {
		t.Fatalf("len=%d want 4", len(got))
	}
	for i := 0; i < len(got); i++ {
		for j := i + 1; j < len(got); j++ {
			ei, ej := epochs[indexOfAddr(addrs, got[i])], epochs[indexOfAddr(addrs, got[j])]
			if ei > ej || (ei == ej && bytes.Compare(got[i][:], got[j][:]) > 0) {
				t.Fatalf("ListPendingActivations not sorted by (ActivationEpoch, address): %v", got)
			}
		}
	}
}

func indexOfAddr(addrs []types.Address, target types.Address) int {
	for i, a := range addrs {
		if a == target {
			return i
		}
	}
	return -1
}

func TestActivateScheduledValidator_SafetyChecks(t *testing.T) {
	t.Run("permanently slashed", func(t *testing.T) {
		vm := NewValidatorManager()
		addr := newQueueTestValidator(t, vm)
		if err := vm.ScheduleActivation(addr, 14); err != nil {
			t.Fatalf("ScheduleActivation: %v", err)
		}
		systemCaller := types.Address{0x52}
		RegisterSystemCaller(systemCaller)
		defer UnregisterSystemCaller(systemCaller)
		if err := vm.MarkPermanentlySlashed(systemCaller, addr); err != nil {
			t.Fatalf("MarkPermanentlySlashed: %v", err)
		}
		if err := vm.ActivateScheduledValidator(addr, 14, nil); err == nil {
			t.Fatal("permanently slashed validator must not activate")
		}
		info, _ := vm.GetValidator(addr)
		if info.Active {
			t.Fatal("permanently slashed validator became active")
		}
	})

	t.Run("jailed until expiry", func(t *testing.T) {
		vm := NewValidatorManager()
		addr := newQueueTestValidator(t, vm)
		if err := vm.ScheduleActivation(addr, 14); err != nil {
			t.Fatalf("ScheduleActivation: %v", err)
		}
		vm.SetCurrentBlockTime(1000)
		vm.mu.Lock()
		vm.validators[addr].JailedUntil = 2000
		vm.mu.Unlock()
		if err := vm.ActivateScheduledValidator(addr, 14, nil); err == nil {
			t.Fatal("jailed validator must not activate before jail expiry")
		}
		info, _ := vm.GetValidator(addr)
		if !info.ActivationPending {
			t.Fatal("failed activation must leave the validator pending for retry")
		}
		vm.SetCurrentBlockTime(2001)
		if err := vm.ActivateScheduledValidator(addr, 14, nil); err == nil {
			t.Fatal("activation must stay fail-closed until the slashing subsystem clears the jail")
		}
		vm.mu.Lock()
		vm.validators[addr].JailedUntil = 0
		vm.mu.Unlock()
		if err := vm.ActivateScheduledValidator(addr, 14, nil); err != nil {
			t.Fatalf("activation after jail cleared: %v", err)
		}
	})

	t.Run("pending deactivation", func(t *testing.T) {
		vm := NewValidatorManager()
		addr := newQueueTestValidator(t, vm)
		if err := vm.ScheduleActivation(addr, 14); err != nil {
			t.Fatalf("ScheduleActivation: %v", err)
		}
		vm.MarkPendingDeactivation(addr)
		if err := vm.ActivateScheduledValidator(addr, 14, nil); err == nil {
			t.Fatal("validator pending deactivation must not be activated from queue")
		}
		vm.mu.RLock()
		info := vm.validators[addr]
		pending, active, stillQueued := info.PendingDeactivation, info.Active, info.ActivationPending
		vm.mu.RUnlock()
		if !pending || active || !stillQueued {
			t.Fatalf("pending-deactivation activation state changed: pending=%v active=%v queued=%v", pending, active, stillQueued)
		}
	})

	t.Run("stake below minimum", func(t *testing.T) {
		vm := NewValidatorManager()
		addr := newQueueTestValidator(t, vm)
		if err := vm.ScheduleActivation(addr, 14); err != nil {
			t.Fatalf("ScheduleActivation: %v", err)
		}
		low := big.NewInt(1)
		if err := vm.ActivateScheduledValidator(addr, 14, low); err != ErrInsufficientStake {
			t.Fatalf("got err=%v want ErrInsufficientStake", err)
		}
		info, _ := vm.GetValidator(addr)
		if info.Active || !info.ActivationPending {
			t.Fatalf("rejected activation mutated state: active=%v pending=%v", info.Active, info.ActivationPending)
		}
	})
}

func TestCancelPendingActivation(t *testing.T) {
	vm := NewValidatorManager()
	addr := newQueueTestValidator(t, vm)
	if err := vm.ScheduleActivation(addr, 14); err != nil {
		t.Fatalf("ScheduleActivation: %v", err)
	}
	if !vm.CancelPendingActivation(addr) {
		t.Fatal("CancelPendingActivation returned false")
	}
	info, _ := vm.GetValidator(addr)
	if info.ActivationPending || info.ActivationEpoch != 0 || info.Active {
		t.Fatalf("cancel did not clear pending state: %+v", info)
	}
	if due := vm.ListPendingActivations(100); len(due) != 0 {
		t.Fatalf("canceled validator still listed: %v", due)
	}
	if err := vm.ActivateScheduledValidator(addr, 100, nil); err == nil {
		t.Fatal("canceled validator must not activate without a new schedule")
	}
}

func TestScheduleActivation_RejectsActiveValidator(t *testing.T) {
	vm := NewValidatorManager()
	_, pubKey := createTestKeyPair(t)
	addr := pubKey.Address()
	if err := vm.AddGenesisValidator(addr, addr, pubKey, validStake(), 100, 0); err != nil {
		t.Fatalf("AddGenesisValidator: %v", err)
	}
	if err := vm.ScheduleActivation(addr, 14); err == nil {
		t.Fatal("active validator must not be schedulable")
	}
}
