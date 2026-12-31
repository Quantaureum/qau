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

func TestActivateStakingValidator_JailedRejectedUntilExpiry(t *testing.T) {
	vm, addr := newStakingActivationValidator(t)
	vm.SetCurrentBlockTime(1000)
	vm.mu.Lock()
	vm.validators[addr].JailedUntil = 2000
	vm.mu.Unlock()

	if err := vm.ActivateStakingValidator(addr); err == nil {
		t.Fatal("jailed validator must not be activated before jail expiry")
	}

	vm.SetCurrentBlockTime(2001)
	if err := vm.ActivateStakingValidator(addr); err != nil {
		t.Fatalf("ActivateStakingValidator after jail expiry: %v", err)
	}
	info, _ := vm.GetValidator(addr)
	if !info.Active || info.JailedUntil != 0 {
		t.Fatalf("expected active validator with cleared jail, got active=%v jailedUntil=%d", info.Active, info.JailedUntil)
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

func TestActivateStakingValidator_PreservesPendingDeactivation(t *testing.T) {
	vm, addr := newStakingActivationValidator(t)
	vm.MarkPendingDeactivation(addr)
	if err := vm.ActivateStakingValidator(addr); err != nil {
		t.Fatalf("ActivateStakingValidator: %v", err)
	}
	// GetValidator's copy omits PendingDeactivation; inspect the stored entry.
	vm.mu.RLock()
	pending := vm.validators[addr].PendingDeactivation
	vm.mu.RUnlock()
	if !pending {
		t.Fatal("activation must not clear the slashing PendingDeactivation flag")
	}
}
