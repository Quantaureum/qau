// Quantaureum Node source, version 1.0.0.
package node

// Regression tests for GHSA-p3pj-jr6q-7c67: the full-chain staking rescan must
// classify transactions with exactly the same rule as the live block-processing
// path (syncStakingFromBlock): recipient AND tx type must BOTH match. Under the
// previous OR fallback, an ordinary transfer to the staking system address (or
// a TxTypeStake whose recipient was a foreign address) was collected as a stake
// by the rescan but ignored by live processing, so a rebuilding node recognized
// a validator and stake weight that continuously running nodes never created.
//
// Every test drives the production paths end to end — live blocks through
// syncStakingFromBlock, the rebuild through syncStakingFromChain — and requires
// byte-identical staking state between the two.

import (
	"math/big"
	"testing"

	"github.com/quantaureum/qau/consensus"
	"github.com/quantaureum/qau/economics"
	"github.com/quantaureum/qau/encoding"
	"github.com/quantaureum/qau/qaudb/block"
	"github.com/quantaureum/qau/types"
)

// newClassifyQPOS builds a small QPOS set of filler validators so a live node
// can run the staking sync's QPOS mirroring without nil producers.
func newClassifyQPOS(t *testing.T) *consensus.QPOS {
	t.Helper()
	base := make([]*consensus.Validator, 4)
	for i := range base {
		base[i] = &consensus.Validator{
			Address: types.Address{19: byte(0x90 + i)},
			Stake:   big.NewInt(1000000),
			Active:  true,
		}
	}
	set, err := consensus.NewValidatorSet(base)
	if err != nil {
		t.Fatalf("NewValidatorSet: %v", err)
	}
	qpos, err := consensus.NewQPOS(set)
	if err != nil {
		t.Fatalf("NewQPOS: %v", err)
	}
	return qpos
}

// newClassifyNode boots a node over the given store; callers attach a QPOS
// block producer to mirror the production wiring of syncStakingFromBlock.
func newClassifyNode(store *block.BlockStore, dataDir string) *Node {
	n := &Node{
		blockStore:     store,
		stakingManager: economics.NewStakingManager(nil),
		config:         &Config{DataDir: dataDir, MaxGasLimit: 30000000},
	}
	n.validatorManager = consensus.NewValidatorManager()
	return n
}

// mkTransferTxTo builds an ordinary signed-shape transfer transaction to an
// arbitrary recipient (no signature needed: neither the live staking sync nor
// the rescan verifies signatures — the executor already did upstream).
func mkTransferTxTo(from types.Address, to types.Address, value *big.Int) *encoding.Transaction {
	return &encoding.Transaction{
		Type:     encoding.TxTypeTransfer,
		From:     from,
		To:       &to,
		Value:    value,
		GasLimit: 21000,
		GasPrice: big.NewInt(1),
		Nonce:    1,
		ChainID:  1,
	}
}

// mkStakeTypeTxTo builds a TxTypeStake transaction to an arbitrary recipient.
func mkStakeTypeTxTo(from types.Address, pkBytes []byte, to types.Address, value *big.Int) *encoding.Transaction {
	return &encoding.Transaction{
		Type:      encoding.TxTypeStake,
		From:      from,
		To:        &to,
		Value:     value,
		GasLimit:  21000,
		GasPrice:  big.NewInt(1),
		Nonce:     1,
		ChainID:   1,
		PublicKey: pkBytes,
	}
}

// replayBlocksLive feeds blocks [1..tip] of the store through the live
// block-processing path, one block at a time.
func replayBlocksLive(t *testing.T, n *Node, store *block.BlockStore, tip uint64) {
	t.Helper()
	for height := uint64(1); height <= tip; height++ {
		blk, err := store.GetBlockByHeight(height)
		if err != nil {
			t.Fatalf("GetBlockByHeight(%d): %v", height, err)
		}
		n.syncStakingFromBlock(blk)
	}
}

// TestStakingRescanClassification_TransferToStakingAddressIgnoredByBoth pins
// scenario: an ordinary transfer to the staking system address must be counted
// as stake by NEITHER the live path NOR the rescan, and both must end on
// identical state.
func TestStakingRescanClassification_TransferToStakingAddressIgnoredByBoth(t *testing.T) {
	env := newStakingScanEnv(t)
	sender, _ := env.validator("transfer-sender")

	// A single ordinary transfer of the 32 QAU minimum to the staking system
	// address. The executor would move the value there; the staking layers
	// must not treat it as a stake.
	env.putBlock(1, mkTransferTxTo(sender, economics.StakingContractAddress, stakingTestQAU(32)))

	live := newClassifyNode(env.store, t.TempDir())
	live.blockProducer = &BlockProducer{qpos: newClassifyQPOS(t)}
	replayBlocksLive(t, live, env.store, 1)

	rescanned := newClassifyNode(env.store, env.dataDir)
	rescanned.blockProducer = &BlockProducer{qpos: newClassifyQPOS(t)}
	if err := rescanned.syncStakingFromChain(); err != nil {
		t.Fatalf("syncStakingFromChain: %v", err)
	}
	rescanned.syncQPOSValidatorsFromStaking()

	// Live path: no stake record.
	if _, err := live.stakingManager.GetStake(sender); err == nil {
		t.Fatal("live path counted an ordinary transfer as stake")
	}
	// Rescan path: no stake record either.
	if _, err := rescanned.stakingManager.GetStake(sender); err == nil {
		t.Fatal("rescan counted an ordinary transfer as stake")
	}
	// The scanner itself must not collect it.
	scan := rescanned.scanStakingTransactions(1, 1)
	if len(scan.stakes) != 0 || len(scan.unstakes) != 0 {
		t.Fatalf("scan collected %d stakes / %d unstakes from a pure transfer block; want 0/0",
			len(scan.stakes), len(scan.unstakes))
	}
	// No validator registration may leak from the transfer.
	if live.validatorManager.IsValidator(sender) || rescanned.validatorManager.IsValidator(sender) {
		t.Fatal("ordinary transfer registered a validator")
	}
	if got := live.stakingManager.GetTotalStaked().String(); got != "0" {
		t.Fatalf("live total staked = %s, want 0", got)
	}
	if got := rescanned.stakingManager.GetTotalStaked().String(); got != "0" {
		t.Fatalf("rescan total staked = %s, want 0", got)
	}
	// QPOS must not know the sender on either side.
	if liveQ := live.blockProducer.QPOS().GetValidatorSet().GetValidator(sender); liveQ != nil {
		t.Fatalf("live QPOS recognized transfer sender: %+v", liveQ)
	}
	if rescanQ := rescanned.blockProducer.QPOS().GetValidatorSet().GetValidator(sender); rescanQ != nil {
		t.Fatalf("rescan QPOS recognized transfer sender: %+v", rescanQ)
	}
	requireEqualStates(t,
		takeStakingSnapshot(t, live.stakingManager, sender),
		takeStakingSnapshot(t, rescanned.stakingManager, sender))
}

// TestStakingRescanClassification_MixedBlockMatchesLiveParity drives the two
// non-stake shapes that the OR fallback mis-collected — an ordinary transfer to
// the staking address and a TxTypeStake to a foreign address — in the same
// chain as a legitimate stake, and requires live and rescan to agree exactly.
func TestStakingRescanClassification_MixedBlockMatchesLiveParity(t *testing.T) {
	env := newStakingScanEnv(t)
	v1, pk1 := env.validator("real-staker")
	v2, _ := env.validator("transfer-sender")
	v3, pk3 := env.validator("wrong-recipient-staker")
	foreign := types.Address{19: 0xAB}

	// Block 1: ordinary transfer of the minimum stake to the staking address
	// (previously mis-collected by the rescan's OR fallback).
	env.putBlock(1, mkTransferTxTo(v2, economics.StakingContractAddress, stakingTestQAU(32)))
	// Block 2: a legitimate stake (positive control: must be counted).
	env.putBlock(2, mkStakeTx(v1, pk1, stakingTestQAU(100)))
	// Block 3: TxTypeStake whose recipient is NOT the staking contract
	// (the other OR-fallback half; live ignores it because the recipient
	// does not match).
	env.putBlock(3, mkStakeTypeTxTo(v3, pk3, foreign, stakingTestQAU(50)))
	// Block 4: transfer and legitimate stake in one block (in-block mix).
	env.putBlock(4,
		mkTransferTxTo(v2, economics.StakingContractAddress, stakingTestQAU(16)),
		mkStakeTx(v1, pk1, stakingTestQAU(20)),
	)

	live := newClassifyNode(env.store, t.TempDir())
	live.blockProducer = &BlockProducer{qpos: newClassifyQPOS(t)}
	replayBlocksLive(t, live, env.store, 4)

	rescanned := newClassifyNode(env.store, env.dataDir)
	rescanned.blockProducer = &BlockProducer{qpos: newClassifyQPOS(t)}
	if err := rescanned.syncStakingFromChain(); err != nil {
		t.Fatalf("syncStakingFromChain: %v", err)
	}
	rescanned.syncQPOSValidatorsFromStaking()

	// Only the legitimate stakes count, on both sides: v1 = 120, and nothing
	// for the transfer sender or the wrong-recipient staker.
	wantStake(t, live, v1, stakingTestQAU(120))
	wantStake(t, rescanned, v1, stakingTestQAU(120))
	for _, sender := range []types.Address{v2, v3} {
		if _, err := live.stakingManager.GetStake(sender); err == nil {
			t.Fatalf("live path counted tx from %s as stake", sender.ToHexAddress())
		}
		if _, err := rescanned.stakingManager.GetStake(sender); err == nil {
			t.Fatalf("rescan counted tx from %s as stake", sender.ToHexAddress())
		}
		if rescanned.validatorManager.IsValidator(sender) {
			t.Fatalf("rescan registered %s as validator from a non-stake tx", sender.ToHexAddress())
		}
	}
	if !rescanned.validatorManager.IsValidator(v1) || !live.validatorManager.IsValidator(v1) {
		t.Fatal("legitimate stake did not register its validator on both paths")
	}
	// QPOS weight must match the live side (120, not 132/170).
	liveQ := live.blockProducer.QPOS().GetValidatorSet().GetValidator(v1)
	rescanQ := rescanned.blockProducer.QPOS().GetValidatorSet().GetValidator(v1)
	if liveQ == nil || liveQ.Stake.Cmp(stakingTestQAU(120)) != 0 {
		t.Fatalf("live QPOS stake = %+v, want 120 QAU", liveQ)
	}
	if rescanQ == nil || rescanQ.Stake.Cmp(stakingTestQAU(120)) != 0 {
		t.Fatalf("rescan QPOS stake = %+v, want 120 QAU", rescanQ)
	}
	// Full state parity.
	requireEqualStates(t,
		takeStakingSnapshot(t, live.stakingManager, v1, v2, v3),
		takeStakingSnapshot(t, rescanned.stakingManager, v1, v2, v3))
}
