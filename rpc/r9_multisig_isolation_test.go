// Quantaureum Node source, version 1.0.0.
package rpc

import (
	"math/big"
	"sync"
	"testing"

	"github.com/quantaureum/qau/types"
	"github.com/quantaureum/qau/wallet/multisig"
)

type recordingChainStateDB struct {
	mu         sync.Mutex
	setStates  int
	subBalance int
	addBalance int
}

func (r *recordingChainStateDB) GetState(addr types.Address, key types.Hash) types.Hash {
	return types.Hash{}
}

func (r *recordingChainStateDB) SetState(addr types.Address, key, value types.Hash) {
	r.mu.Lock()
	r.setStates++
	r.mu.Unlock()
}

func (r *recordingChainStateDB) GetBalance(addr types.Address) *big.Int {
	return big.NewInt(1000)
}

func (r *recordingChainStateDB) SubBalance(addr types.Address, amount *big.Int) error {
	r.mu.Lock()
	r.subBalance++
	r.mu.Unlock()
	return nil
}

func (r *recordingChainStateDB) AddBalance(addr types.Address, amount *big.Int) error {
	r.mu.Lock()
	r.addBalance++
	r.mu.Unlock()
	return nil
}

func (r *recordingChainStateDB) writes() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.setStates + r.subBalance + r.addBalance
}

// TestRun09_MultisigRPCIsolatesConsensusState verifies the run-09 fix: the
// RPC multisig bridge writes only to its shadow overlay and never mutates the
// live consensus StateDB, execution is refused fail-closed (must go on-chain),
// and expiry uses the supplied block-time provider rather than wall clock.
func TestRun09_MultisigRPCIsolatesConsensusState(t *testing.T) {
	base := &recordingChainStateDB{}
	store := multisig.NewMultisigStateStore()
	api := NewMultisigAPI(store, newMockStateReader(), base)
	api.SetChainInfo(newMockChainInfo())
	api.SetBlockTimeProvider(func() uint64 { return 4242 })

	if api.multisigContract == nil {
		t.Fatal("multisig V2 bridge was not wired")
	}

	addrA := types.Address{0x1}
	addrB := types.Address{0x2}
	if err := api.multisigContract.stateDB.SubBalance(addrA, big.NewInt(10)); err != nil {
		t.Fatalf("shadow SubBalance failed: %v", err)
	}
	if err := api.multisigContract.stateDB.AddBalance(addrB, big.NewInt(10)); err != nil {
		t.Fatalf("shadow AddBalance failed: %v", err)
	}
	api.multisigContract.stateDB.SetState(types.Address{0x3}, types.Hash{0x1}, types.Hash{0x2})

	if got := base.writes(); got != 0 {
		t.Fatalf("RPC bridge wrote %d times to the live consensus StateDB, want 0", got)
	}

	if err := api.executeProposalViaPrecompile(&multisig.Proposal{}, addrA, types.Hash{0x9}); err == nil {
		t.Fatal("executeProposalViaPrecompile must fail closed instead of mutating live state")
	}
	if got := base.writes(); got != 0 {
		t.Fatalf("execute path wrote %d times to the live consensus StateDB, want 0", got)
	}

	if got := api.blockTime(); got != 4242 {
		t.Fatalf("blockTime() = %d, want provider value 4242", got)
	}
}
