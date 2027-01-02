package consensus

import (
	"math/big"
	"testing"

	"github.com/quantaureum/qau/types"
)

func newStakingActivationValidator(t *testing.T) (*ValidatorManager, types.Address) {
	t.Helper()
	vm := NewValidatorManager()
	_, pubKey := createTestKeyPair(t)
	addr := pubKey.Address()
	if err := vm.AddValidator(addr, addr, pubKey, validStake(), 100, 42); err != nil {
		t.Fatalf("AddValidator: %v", err)
	}
	return vm, addr
}

func TestActivateStakingValidator_FirstTimeActivation(t *testing.T) {
	vm, addr := newStakingActivationValidator(t)

	before, err := vm.GetValidator(addr)
	if err != nil {
		t.Fatalf("GetValidator before: %v", err)
	}
	if before.Active || before.EverActivated {
		t.Fatalf("precondition: non-genesis validator must start inactive (active=%v ever=%v)",
			before.Active, before.EverActivated)
	}

	if err := vm.ActivateStakingValidator(addr); err != nil {
		t.Fatalf("ActivateStakingValidator: %v", err)
	}
	after, err := vm.GetValidator(addr)
	if err != nil {
		t.Fatalf("GetValidator after: %v", err)
	}
	if !after.Active || !after.EverActivated {
		t.Fatalf("validator not activated: active=%v everActivated=%v", after.Active, after.EverActivated)
	}

	active := vm.GetActiveValidators()
	found := false
	for _, v := range active {
		if v.Address == addr {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("ActivateStakingValidator: validator missing from GetActiveValidators")
	}

	// Re-running the activation (e.g. rescan replay or re-stake) is idempotent.
	if err := vm.ActivateStakingValidator(addr); err != nil {
		t.Fatalf("second ActivateStakingValidator: %v", err)
	}
}

func TestActivateStakingValidator_UnknownValidatorRejected(t *testing.T) {
	vm := NewValidatorManager()
	if err := vm.ActivateStakingValidator(types.Address{0x01}); err != ErrValidatorNotFound {
		t.Fatalf("got err=%v, want ErrValidatorNotFound", err)
	}
}

func TestActivateStakingValidator_PermanentlySlashedRejected(t *testing.T) {
	vm, addr := newStakingActivationValidator(t)
	systemCaller := types.Address{0x51}
	RegisterSystemCaller(systemCaller)
	defer UnregisterSystemCaller(systemCaller)
	if err := vm.MarkPermanentlySlashed(systemCaller, addr); err != nil {
		t.Fatalf("MarkPermanentlySlashed: %v", err)
	}
	if err := vm.ActivateStakingValidator(addr); err == nil {
		t.Fatal("permanently slashed validator must not be activated")
	}
	info, _ := vm.GetValidator(addr)
	if info.Active {
		t.Fatal("permanently slashed validator became active")
	}
}

func TestActivateStakingValidator_JailedRejectedFailClosed(t *testing.T) {
	vm, addr := newStakingActivationValidator(t)
	vm.SetCurrentBlockTime(1000)
	vm.mu.Lock()
	vm.validators[addr].JailedUntil = 2000
	vm.mu.Unlock()

	if err := vm.ActivateStakingValidator(addr); err == nil {
		t.Fatal("jailed validator must not be activated")
	}
	// Even past the timestamp, activation must not consult wall-clock time or
	// clear the slashing-owned jail flag; Unjail clears it.
	vm.SetCurrentBlockTime(2001)
	if err := vm.ActivateStakingValidator(addr); err == nil {
		t.Fatal("activation must stay fail-closed until the slashing subsystem clears the jail")
	}
	info, _ := vm.GetValidator(addr)
	if info.Active || info.JailedUntil != 2000 {
		t.Fatalf("jail state mutated by activation: active=%v jailedUntil=%d", info.Active, info.JailedUntil)
	}
	vm.mu.Lock()
	vm.validators[addr].JailedUntil = 0
	vm.mu.Unlock()
	if err := vm.ActivateStakingValidator(addr); err != nil {
		t.Fatalf("ActivateStakingValidator after Unjail cleared jail: %v", err)
	}
}

func TestActivateStakingValidator_BelowMinStakeRejected(t *testing.T) {
	vm, addr := newStakingActivationValidator(t)
	vm.mu.Lock()
	vm.validators[addr].Stake = big.NewInt(1)
	vm.mu.Unlock()
	if err := vm.ActivateStakingValidator(addr); err != ErrInsufficientStake {
		t.Fatalf("got err=%v, want ErrInsufficientStake", err)
	}
}

func TestActivateStakingValidator_PendingDeactivationRejected(t *testing.T) {
	vm, addr := newStakingActivationValidator(t)
	vm.MarkPendingDeactivation(addr)
	if err := vm.ActivateStakingValidator(addr); err == nil {
		t.Fatal("validator pending deactivation must not be activated")
	}
	vm.mu.RLock()
	info := vm.validators[addr]
	pending, active := info.PendingDeactivation, info.Active
	vm.mu.RUnlock()
	if !pending || active {
		t.Fatalf("pending-deactivation state mutated: pending=%v active=%v", pending, active)
	}
}
