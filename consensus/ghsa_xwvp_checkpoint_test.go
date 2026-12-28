package consensus

import (
	"math/big"
	"testing"

	"github.com/quantaureum/qau/crypto"
	"github.com/quantaureum/qau/types"
)

func makeSignedCheckpoint(t *testing.T, priv *crypto.PrivateKey, addr types.Address) *Checkpoint {
	t.Helper()
	cp := &Checkpoint{Height: 10, BlockHash: types.Hash{1}, StateRoot: types.Hash{2}, Timestamp: 100, Epoch: 1}
	pub, err := priv.PublicKeySafe()
	if err != nil {
		t.Fatalf("PublicKeySafe: %v", err)
	}
	_ = pub
	hash := cp.Hash()
	sig, err := priv.Sign(hash[:])
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	cp.Signatures = []*CheckpointSignature{{ValidatorAddr: addr, Signature: sig, Stake: big.NewInt(1)}}
	return cp
}

func TestGHSAXwvpCheckpointVerifyIgnoresInactiveValidators(t *testing.T) {
	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	pub, err := kp.Private.PublicKeySafe()
	if err != nil {
		t.Fatalf("PublicKeySafe: %v", err)
	}
	addr := pub.Address()
	vm := NewValidatorManager()
	stake := new(big.Int).Mul(big.NewInt(32), big.NewInt(1e18))
	if err := vm.addValidatorInternal(addr, addr, pub, stake, 100, 0, true); err != nil {
		t.Fatalf("addValidatorInternal: %v", err)
	}
	cp := makeSignedCheckpoint(t, kp.Private, addr)
	// Active validator signature passes.
	if err := cp.Verify(vm, 1); err != nil {
		t.Fatalf("active validator checkpoint rejected: %v", err)
	}

	// Inactive validator must not count toward quorum.
	vm.mu.Lock()
	vm.validators[addr].Active = false
	vm.mu.Unlock()
	if err := cp.Verify(vm, 1); err != ErrInsufficientSignatures {
		t.Fatalf("inactive validator checkpoint err = %v, want ErrInsufficientSignatures", err)
	}

	// Permanently slashed active validator must also not count.
	vm.mu.Lock()
	vm.validators[addr].Active = true
	vm.validators[addr].PermanentlySlashed = true
	vm.mu.Unlock()
	if err := cp.Verify(vm, 1); err != ErrInsufficientSignatures {
		t.Fatalf("slashed validator checkpoint err = %v, want ErrInsufficientSignatures", err)
	}
}

func TestGHSAXwvpCheckpointVerifyHandlesNilEntries(t *testing.T) {
	vm := NewValidatorManager()
	cp := &Checkpoint{Height: 10, BlockHash: types.Hash{1}, StateRoot: types.Hash{2}, Signatures: []*CheckpointSignature{nil}}
	if err := cp.Verify(vm, 1); err != ErrInsufficientSignatures {
		t.Fatalf("nil signature entry err = %v, want ErrInsufficientSignatures", err)
	}
}
