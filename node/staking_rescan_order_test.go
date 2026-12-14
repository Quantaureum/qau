// Quantaureum Node source, version 1.0.0.
package node

// Regression tests for GHSA-8r75-98wg-h57w: the full-chain staking rescan must
// replay the collected operations in the order the transactions appear in the
// chain (block height, then in-block transaction order) instead of applying
// every stake before every unstake. ProcessUnstakeFromTx caps an unstake at
// the CURRENT stake, so the phase order made a rebuilt node's stake balances
// and validator activity diverge from a node that processed the same blocks
// live.
//
// The parity shape is always the same: a live node walks the blocks through
// syncStakingFromBlock (the production per-block path), a rebuilding node runs
// syncStakingFromChain (the production rescan), and the resulting staking
// state must be byte-identical.
//
// A first external audit round (R1) added four adversarial scenarios on top of
// the base cases: a same-block stake-then-over-unstake, a mid-block reward
// claim interleaved between unstakes, a saturated MaxValidators config, and
// the full-unstake/re-stake validator-set cycle. They are reproduced below
// with the observed production-path behavior as the assertion of record.

import (
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/quantaureum/qau/consensus"
	"github.com/quantaureum/qau/economics"
	"github.com/quantaureum/qau/encoding"
	"github.com/quantaureum/qau/types"
)

// orderStakeTx / orderUnstakeTx are the classification-aligned transaction
// shapes the rescan collects.
func orderStakeTx(from types.Address, pkBytes []byte, value *big.Int) *encoding.Transaction {
	return mkStakeTx(from, pkBytes, value)
}

func orderUnstakeTx(from types.Address, value *big.Int) *encoding.Transaction {
	return mkUnstakeTx(from, value)
}

// TestStakingRescanOrder_UnstakeCappedAtContemporaneousStake pins the advisory
// sequence directly against applyStakingScanResults: stake 32 (block 1),
// unstake 64 (block 2), stake 32 (block 3). Live ends at 32 active (the
// middle unstake can only remove the 32 that existed at its height); the
// replay must land on exactly the same state instead of 0.
func TestStakingRescanOrder_UnstakeCappedAtContemporaneousStake(t *testing.T) {
	env := newStakingScanEnv(t)
	v1, pk1 := env.validator("order-v1")
	stake32 := stakingTestQAU(32)
	unstake64 := stakingTestQAU(64)

	// Reference trajectory: the exact calls the live path makes, in order.
	live := economics.NewStakingManager(nil)
	if err := live.AddStakeFromTx(v1, stake32, 1); err != nil {
		t.Fatalf("live stake 1: %v", err)
	}
	if err := live.ProcessUnstakeFromTx(v1, unstake64, 2); err != nil {
		t.Fatalf("live unstake: %v", err)
	}
	if err := live.AddStakeFromTx(v1, stake32, 3); err != nil {
		t.Fatalf("live stake 2: %v", err)
	}

	// Rescan replay over the same operation set, collected per category the
	// way the scanner produces it. GHSA-j5w9: applyStakingScanResults re-
	// derives the execution-receipt gate for every record, so the fixture
	// persists a successful receipt for each hand-built transaction and the
	// records carry the v4 TxHash/Status fields alongside Seq.
	stakeTx1 := orderStakeTx(v1, pk1, stake32)
	unstakeTx := orderUnstakeTx(v1, unstake64)
	stakeTx2 := orderStakeTx(v1, pk1, stake32)
	stakeTx2.Nonce = 2
	env.putBlock(1, stakeTx1)
	env.putBlock(2, unstakeTx)
	env.putBlock(3, stakeTx2)
	n := &Node{stakingManager: economics.NewStakingManager(nil), blockStore: env.store}
	n.validatorManager = nil
	stakes := []stakingScanRecord{
		{From: v1.ToHexAddress(), To: economics.StakingContractAddress.ToHexAddress(),
			Value: stake32.String(), BlockHeight: 1,
			TxHash: hex.EncodeToString(stakeTx1.Hash().Bytes()), Status: 1, Seq: 0},
		{From: v1.ToHexAddress(), To: economics.StakingContractAddress.ToHexAddress(),
			Value: stake32.String(), BlockHeight: 3,
			TxHash: hex.EncodeToString(stakeTx2.Hash().Bytes()), Status: 1, Seq: 1},
	}
	unstakes := []stakingScanRecord{
		{From: v1.ToHexAddress(), To: economics.UnstakeContractAddress.ToHexAddress(),
			Value: unstake64.String(), BlockHeight: 2,
			TxHash: hex.EncodeToString(unstakeTx.Hash().Bytes()), Status: 1, Seq: 0},
	}
	if err := n.applyStakingScanResults(stakes, unstakes, nil); err != nil {
		t.Fatalf("applyStakingScanResults: %v", err)
	}

	requireEqualStates(t,
		takeStakingSnapshot(t, live, v1),
		takeStakingSnapshot(t, n.stakingManager, v1))
	// Pin the headline numbers explicitly: 32 active, not 0.
	wantStake(t, n, v1, stake32)
	info, err := n.stakingManager.GetStake(v1)
	if err != nil || !info.Active {
		t.Fatalf("replayed stake inactive: %+v err=%v", info, err)
	}

	// Contrast: the pre-fix phased pipeline (SyncFromChain over all stakes,
	// then all unstakes) on the same records leaves 0 — the divergence this
	// fix removes.
	oldOrder := economics.NewStakingManager(nil)
	stakingTxs := make([]economics.ChainTransaction, 0, len(stakes))
	for _, rec := range stakes {
		stakingTxs = append(stakingTxs, rec.chainTransaction())
	}
	if err := oldOrder.SyncFromChain(stakingTxs); err != nil {
		t.Fatalf("old-pipeline SyncFromChain: %v", err)
	}
	for _, rec := range unstakes {
		tx := rec.chainTransaction()
		if err := oldOrder.ProcessUnstakeFromTx(tx.From, tx.Value, tx.BlockHeight); err != nil {
			t.Fatalf("old-pipeline unstake: %v", err)
		}
	}
	oldInfo, err := oldOrder.GetStake(v1)
	if err != nil {
		t.Fatalf("old-pipeline stake record missing: %v", err)
	}
	if oldInfo.Amount.Sign() != 0 || oldInfo.Active {
		t.Fatalf("expected the pre-fix pipeline to zero the stake (rescan bug shape), got %+v", oldInfo)
	}
}

// TestStakingRescanOrder_CrossBlockInterleaveMatchesLive drives the 32/64/32
// sequence through the real production paths end to end and requires the
// rebuilt node to match the live node, including the QPOS validator set.
func TestStakingRescanOrder_CrossBlockInterleaveMatchesLive(t *testing.T) {
	env := newStakingScanEnv(t)
	v1, pk1 := env.validator("xblk-v1")
	env.putBlock(1, orderStakeTx(v1, pk1, stakingTestQAU(32)))
	env.putBlock(2, orderUnstakeTx(v1, stakingTestQAU(64)))
	env.putBlock(3, orderStakeTx(v1, pk1, stakingTestQAU(32)))

	live := newClassifyNode(env.store, t.TempDir())
	live.blockProducer = &BlockProducer{qpos: newClassifyQPOS(t)}
	replayBlocksLive(t, live, env.store, 3)

	rescanned := newClassifyNode(env.store, env.dataDir)
	rescanned.blockProducer = &BlockProducer{qpos: newClassifyQPOS(t)}
	if err := rescanned.syncStakingFromChain(); err != nil {
		t.Fatalf("syncStakingFromChain: %v", err)
	}
	rescanned.syncQPOSValidatorsFromStaking()

	requireEqualStates(t,
		takeStakingSnapshot(t, live.stakingManager, v1),
		takeStakingSnapshot(t, rescanned.stakingManager, v1))
	wantStake(t, live, v1, stakingTestQAU(32))
	wantStake(t, rescanned, v1, stakingTestQAU(32))
	// The unstake request must record the capped amount at its own height on
	// both sides, not the full 64.
	for label, n := range map[string]*Node{"live": live, "rescan": rescanned} {
		req, err := n.stakingManager.GetUnstakeRequest(v1)
		if err != nil {
			t.Fatalf("%s: unstake request missing: %v", label, err)
		}
		if req.Amount.Cmp(stakingTestQAU(32)) != 0 || req.RequestHeight != 2 {
			t.Fatalf("%s: unstake request = %+v, want amount 32 at height 2", label, req)
		}
	}
	// QPOS must agree with the live side: the validator is present with 32.
	liveQ := live.blockProducer.QPOS().GetValidatorSet().GetValidator(v1)
	rescanQ := rescanned.blockProducer.QPOS().GetValidatorSet().GetValidator(v1)
	if liveQ == nil || liveQ.Stake.Cmp(stakingTestQAU(32)) != 0 {
		t.Fatalf("live QPOS = %+v, want validator with 32 QAU", liveQ)
	}
	if rescanQ == nil || rescanQ.Stake.Cmp(stakingTestQAU(32)) != 0 {
		t.Fatalf("rescan QPOS = %+v, want validator with 32 QAU", rescanQ)
	}
}

// TestStakingRescanOrder_SameBlockOrderMatchesLive pins the in-block ordering:
// within one block the replay must follow the transaction list order, so an
// unstake that appears before a later stake in the same block is capped by the
// stake that existed BEFORE the block, exactly as live processing caps it.
func TestStakingRescanOrder_SameBlockOrderMatchesLive(t *testing.T) {
	env := newStakingScanEnv(t)
	v1, pk1 := env.validator("sblk-v1")

	// Block 1: a 50 QAU stake.
	env.putBlock(1, orderStakeTx(v1, pk1, stakingTestQAU(50)))
	// Block 2, transaction order: [unstake 80, stake 50]. Live caps the
	// unstake at the 50 that exists when it executes (removing all of it),
	// then the 50 stake re-activates. Applying the block's stake first (the
	// pre-fix phase order) would instead leave 20 staked and reject the
	// block-3 unstake outright.
	env.putBlock(2,
		orderUnstakeTx(v1, stakingTestQAU(80)),
		orderStakeTx(v1, pk1, stakingTestQAU(50)),
	)
	// Block 3, transaction order: [unstake 30, stake 100]. Live partially
	// unstakes (50 -> 20) and then re-tops-up to 120. The pre-fix phase order
	// would have processed the block-2 stake before the block-2 unstake,
	// leaving a different balance and unstake request.
	env.putBlock(3,
		orderUnstakeTx(v1, stakingTestQAU(30)),
		orderStakeTx(v1, pk1, stakingTestQAU(100)),
	)

	live := newClassifyNode(env.store, t.TempDir())
	live.blockProducer = &BlockProducer{qpos: newClassifyQPOS(t)}
	replayBlocksLive(t, live, env.store, 3)

	rescanned := newClassifyNode(env.store, env.dataDir)
	rescanned.blockProducer = &BlockProducer{qpos: newClassifyQPOS(t)}
	if err := rescanned.syncStakingFromChain(); err != nil {
		t.Fatalf("syncStakingFromChain: %v", err)
	}
	rescanned.syncQPOSValidatorsFromStaking()

	// Live final state: 120 active (50 after block 2, -30 +100 in block 3),
	// with a cumulative 80 unstake request from the two unstakes.
	requireEqualStates(t,
		takeStakingSnapshot(t, live.stakingManager, v1),
		takeStakingSnapshot(t, rescanned.stakingManager, v1))
	wantStake(t, live, v1, stakingTestQAU(120))
	wantStake(t, rescanned, v1, stakingTestQAU(120))
}

// TestStakingRescanOrder_GenesisValidatorChainStakeMix covers the mixed
// genesis + on-chain history: a genesis validator stakes more on-chain and
// partially unstakes; the rebuild must observe the genesis stake before the
// chain replay, exactly as the live node's init-time injection did.
func TestStakingRescanOrder_GenesisValidatorChainStakeMix(t *testing.T) {
	env := newStakingScanEnv(t)
	v1, pk1 := env.validator("genmix-v1")
	v2, pk2 := env.validator("genmix-v2")

	genesis := &Genesis{Validators: []GenesisValidator{
		{Address: v1.ToHexAddress(), Stake: "30000000000000000000000"}, // 30000 QAU
		{Address: v2.ToHexAddress(), Stake: "25000000000000000000000"}, // 25000 QAU
	}}

	env.putBlock(1)
	env.putBlock(2, orderStakeTx(v1, pk1, stakingTestQAU(40)))
	env.putBlock(3, orderUnstakeTx(v1, stakingTestQAU(10000)))
	env.putBlock(4, orderStakeTx(v2, pk2, stakingTestQAU(32)))

	// Live reference: init-time genesis injection (initEconomics) followed by
	// per-block processing.
	live := newClassifyNode(env.store, t.TempDir())
	live.blockProducer = &BlockProducer{qpos: newClassifyQPOS(t)}
	live.genesis = genesis
	if err := live.stakingManager.Stake(v1, stakingTestQAU(30000), 100, 0); err != nil {
		t.Fatalf("live genesis injection v1: %v", err)
	}
	if err := live.stakingManager.Stake(v2, stakingTestQAU(25000), 100, 0); err != nil {
		t.Fatalf("live genesis injection v2: %v", err)
	}
	replayBlocksLive(t, live, env.store, 4)

	// Rebuild through the production rescan with genesis configured.
	rescanned := newClassifyNode(env.store, env.dataDir)
	rescanned.blockProducer = &BlockProducer{qpos: newClassifyQPOS(t)}
	rescanned.genesis = genesis
	if err := rescanned.syncStakingFromChain(); err != nil {
		t.Fatalf("syncStakingFromChain: %v", err)
	}
	rescanned.syncQPOSValidatorsFromStaking()

	requireEqualStates(t,
		takeStakingSnapshot(t, live.stakingManager, v1, v2),
		takeStakingSnapshot(t, rescanned.stakingManager, v1, v2))
	// v1: 30000 + 40 - 10000 = 20040, active on both sides.
	wantStake(t, live, v1, new(big.Int).Sub(
		new(big.Int).Add(stakingTestQAU(30000), stakingTestQAU(40)), stakingTestQAU(10000)))
	wantStake(t, rescanned, v1, stakingTestQAU(20040))
	wantStake(t, rescanned, v2, stakingTestQAU(25032))
}

// TestStakingRescanOrder_RepeatScanIdempotent requires the rescan to be
// idempotent (reset + replay), including across the checkpoint resume path.
func TestStakingRescanOrder_RepeatScanIdempotent(t *testing.T) {
	env := newStakingScanEnv(t)
	v1, pk1 := env.validator("idem-v1")
	env.putBlock(1, orderStakeTx(v1, pk1, stakingTestQAU(32)))
	env.putBlock(2, orderUnstakeTx(v1, stakingTestQAU(64)))
	env.putBlock(3, orderStakeTx(v1, pk1, stakingTestQAU(32)))

	n := newClassifyNode(env.store, env.dataDir)
	n.blockProducer = &BlockProducer{qpos: newClassifyQPOS(t)}
	if err := n.syncStakingFromChain(); err != nil {
		t.Fatalf("first scan: %v", err)
	}
	first := takeStakingSnapshot(t, n.stakingManager, v1)

	// A second full rescan over the same chain must not move anything.
	if err := n.syncStakingFromChain(); err != nil {
		t.Fatalf("second scan: %v", err)
	}
	second := takeStakingSnapshot(t, n.stakingManager, v1)
	requireEqualStates(t, first, second)
	wantStake(t, n, v1, stakingTestQAU(32))

	// A restart that resumes from the checkpoint reaches the same state as a
	// control node that always scans everything.
	restarted := newClassifyNode(env.store, env.dataDir)
	restarted.blockProducer = &BlockProducer{qpos: newClassifyQPOS(t)}
	if err := restarted.syncStakingFromChain(); err != nil {
		t.Fatalf("restart scan: %v", err)
	}
	control := newClassifyNode(env.store, t.TempDir())
	control.blockProducer = &BlockProducer{qpos: newClassifyQPOS(t)}
	if err := control.syncStakingFromChain(); err != nil {
		t.Fatalf("control scan: %v", err)
	}
	requireEqualStates(t,
		takeStakingSnapshot(t, control.stakingManager, v1),
		takeStakingSnapshot(t, restarted.stakingManager, v1))
	requireEqualStates(t, first, takeStakingSnapshot(t, restarted.stakingManager, v1))
}

// TestStakingRescanOrder_SameBlockStakeThenOverUnstake pins the sharpest
// single-block shape: [stake 32, unstake 64] in one block. The unstake
// executes while only 32 exist (its own block's stake already applied), so it
// is capped to 32 and leaves 0 active with a 32 request at height 1. An
// unordered replay (e.g. a map-shuffle that runs the unstake before the
// stake) would find no stake at all and take a different cap trajectory; the
// block-ordered replay must match live exactly.
func TestStakingRescanOrder_SameBlockStakeThenOverUnstake(t *testing.T) {
	env := newStakingScanEnv(t)
	v1, pk1 := env.validator("sblk-over-v1")
	env.putBlock(1,
		orderStakeTx(v1, pk1, stakingTestQAU(32)),
		orderUnstakeTx(v1, stakingTestQAU(64)),
	)

	live := newClassifyNode(env.store, t.TempDir())
	live.blockProducer = &BlockProducer{qpos: newClassifyQPOS(t)}
	replayBlocksLive(t, live, env.store, 1)

	rescanned := newClassifyNode(env.store, env.dataDir)
	rescanned.blockProducer = &BlockProducer{qpos: newClassifyQPOS(t)}
	if err := rescanned.syncStakingFromChain(); err != nil {
		t.Fatalf("syncStakingFromChain: %v", err)
	}
	rescanned.syncQPOSValidatorsFromStaking()

	requireEqualStates(t,
		takeStakingSnapshot(t, live.stakingManager, v1),
		takeStakingSnapshot(t, rescanned.stakingManager, v1))
	// Headline numbers: 0 active, request capped to the 32 that existed when
	// the unstake executed, requested in the same block.
	for label, n := range map[string]*Node{"live": live, "rescan": rescanned} {
		info, err := n.stakingManager.GetStake(v1)
		if err != nil {
			t.Fatalf("%s: stake record missing: %v", label, err)
		}
		if info.Amount.Sign() != 0 || info.Active {
			t.Fatalf("%s: stake = %s active=%v, want 0 inactive", label, info.Amount, info.Active)
		}
		req, err := n.stakingManager.GetUnstakeRequest(v1)
		if err != nil {
			t.Fatalf("%s: unstake request missing: %v", label, err)
		}
		if req.Amount.Cmp(stakingTestQAU(32)) != 0 || req.RequestHeight != 1 {
			t.Fatalf("%s: unstake request = %+v, want amount 32 at height 1", label, req)
		}
	}
	if got := live.stakingManager.GetTotalStaked().String(); got != "0" {
		t.Fatalf("live total staked = %s, want 0", got)
	}
	// The full unstake removed the validator from the consensus set on both
	// sides (live at unstake time, rescan via the final rebuild).
	if liveQ := live.blockProducer.QPOS().GetValidatorSet().GetValidator(v1); liveQ != nil {
		t.Fatalf("live QPOS kept fully unstaked validator: %+v", liveQ)
	}
	if rescanQ := rescanned.blockProducer.QPOS().GetValidatorSet().GetValidator(v1); rescanQ != nil {
		t.Fatalf("rescan QPOS kept fully unstaked validator: %+v", rescanQ)
	}
}

// TestStakingRescanOrder_FourOpInterleaveWithMidBlockClaim drives a block
// whose transaction order interleaves all three operation kinds:
// [unstake 30, stake 100, unstake 50, reward claim], with a trailing full
// unstake in the next block. In this shape the claim itself is not
// position-observable: the top-up pins StakeHeight at the block height and
// the claim early-returns at currentHeight <= StakeHeight (tracking nothing
// for a zero reward), so order sensitivity here is observable through the
// unstake-cap trajectory, not the claim. The field-by-field comparison below
// pins that trajectory.
func TestStakingRescanOrder_FourOpInterleaveWithMidBlockClaim(t *testing.T) {
	env := newStakingScanEnv(t)
	v1, pk1 := env.validator("interleave-v1")
	env.putBlock(1, orderStakeTx(v1, pk1, stakingTestQAU(50)))
	env.putBlock(2,
		orderUnstakeTx(v1, stakingTestQAU(30)),
		orderStakeTx(v1, pk1, stakingTestQAU(100)),
		orderUnstakeTx(v1, stakingTestQAU(50)),
		mkRewardTx(v1),
	)
	env.putBlock(3, orderUnstakeTx(v1, stakingTestQAU(70)))

	live := newClassifyNode(env.store, t.TempDir())
	live.blockProducer = &BlockProducer{qpos: newClassifyQPOS(t)}
	replayBlocksLive(t, live, env.store, 3)

	rescanned := newClassifyNode(env.store, env.dataDir)
	rescanned.blockProducer = &BlockProducer{qpos: newClassifyQPOS(t)}
	if err := rescanned.syncStakingFromChain(); err != nil {
		t.Fatalf("syncStakingFromChain: %v", err)
	}
	rescanned.syncQPOSValidatorsFromStaking()

	// Full field-by-field parity: Amount, Commission, StakeHeight (pinned at
	// the block height by the top-up; the claim early-returns), Active,
	// PendingRewards, TotalStaked, and the cumulative unstake request
	// (30 + 50 + 70 = 150, first requested at height 2, last extended at
	// height 3).
	requireEqualStates(t,
		takeStakingSnapshot(t, live.stakingManager, v1),
		takeStakingSnapshot(t, rescanned.stakingManager, v1))
	for label, n := range map[string]*Node{"live": live, "rescan": rescanned} {
		info, err := n.stakingManager.GetStake(v1)
		if err != nil {
			t.Fatalf("%s: stake record missing: %v", label, err)
		}
		if info.Amount.Sign() != 0 || info.Active {
			t.Fatalf("%s: stake = %s active=%v, want 0 inactive", label, info.Amount, info.Active)
		}
		req, err := n.stakingManager.GetUnstakeRequest(v1)
		if err != nil {
			t.Fatalf("%s: unstake request missing: %v", label, err)
		}
		if req.Amount.Cmp(stakingTestQAU(150)) != 0 || req.RequestHeight != 2 {
			t.Fatalf("%s: unstake request = %+v, want cumulative 150 first requested at height 2", label, req)
		}
		if got := n.stakingManager.GetTotalStaked().String(); got != "0" {
			t.Fatalf("%s: total staked = %s, want 0", label, got)
		}
	}
	if liveQ := live.blockProducer.QPOS().GetValidatorSet().GetValidator(v1); liveQ != nil {
		t.Fatalf("live QPOS kept fully unstaked validator: %+v", liveQ)
	}
	if rescanQ := rescanned.blockProducer.QPOS().GetValidatorSet().GetValidator(v1); rescanQ != nil {
		t.Fatalf("rescan QPOS kept fully unstaked validator: %+v", rescanQ)
	}
}

// TestStakingRescanOrder_MaxValidatorsCapacityMatchesLive pins the capacity
// corner: with MaxValidators=1 the second staker would be rejected IF the
// transaction-mirroring path enforced capacity. It does not — AddStakeFromTx
// (the function the live block path calls) has no capacity gate; capacity is
// enforced at the staking state-transition entry Stake(), reached via the
// RPC/executor adapter, so the replay inherits exactly the live behavior:
// both stakers are accounted. The assertion of record is that observed live
// behavior, NOT a fabricated rejection; because both paths call the same
// function, any future capacity gate added to AddStakeFromTx reaches live and
// rescan simultaneously and this test tracks it.
func TestStakingRescanOrder_MaxValidatorsCapacityMatchesLive(t *testing.T) {
	env := newStakingScanEnv(t)
	v1, pk1 := env.validator("cap-v1")
	v2, pk2 := env.validator("cap-v2")
	env.putBlock(1, orderStakeTx(v1, pk1, stakingTestQAU(32)))
	env.putBlock(2, orderStakeTx(v2, pk2, stakingTestQAU(40)))

	cfg := economics.DefaultStakingConfig()
	cfg.MaxValidators = 1

	live := newClassifyNode(env.store, t.TempDir())
	live.stakingManager = economics.NewStakingManager(cfg)
	live.blockProducer = &BlockProducer{qpos: newClassifyQPOS(t)}
	replayBlocksLive(t, live, env.store, 2)

	rescanned := newClassifyNode(env.store, env.dataDir)
	rescanned.stakingManager = economics.NewStakingManager(cfg)
	rescanned.blockProducer = &BlockProducer{qpos: newClassifyQPOS(t)}
	if err := rescanned.syncStakingFromChain(); err != nil {
		t.Fatalf("syncStakingFromChain: %v", err)
	}
	rescanned.syncQPOSValidatorsFromStaking()

	// Both stakers are accounted on both sides: capacity is not a property of
	// the mirroring path, and live behavior is the contract.
	requireEqualStates(t,
		takeStakingSnapshot(t, live.stakingManager, v1, v2),
		takeStakingSnapshot(t, rescanned.stakingManager, v1, v2))
	wantStake(t, live, v1, stakingTestQAU(32))
	wantStake(t, live, v2, stakingTestQAU(40))
	wantStake(t, rescanned, v1, stakingTestQAU(32))
	wantStake(t, rescanned, v2, stakingTestQAU(40))
	if got := live.stakingManager.GetTotalStaked().String(); got != stakingTestQAU(72).String() {
		t.Fatalf("live total staked = %s, want 72 QAU (both admitted)", got)
	}
	if got := rescanned.stakingManager.GetTotalStaked().String(); got != stakingTestQAU(72).String() {
		t.Fatalf("rescan total staked = %s, want 72 QAU (both admitted)", got)
	}
	// The consensus set mirrors both stakers on both sides.
	for _, tc := range []struct {
		label string
		qpos  *consensus.QPOS
		addr  types.Address
		want  *big.Int
	}{
		{"live", live.blockProducer.QPOS(), v1, stakingTestQAU(32)},
		{"live", live.blockProducer.QPOS(), v2, stakingTestQAU(40)},
		{"rescan", rescanned.blockProducer.QPOS(), v1, stakingTestQAU(32)},
		{"rescan", rescanned.blockProducer.QPOS(), v2, stakingTestQAU(40)},
	} {
		v := tc.qpos.GetValidatorSet().GetValidator(tc.addr)
		if v == nil || v.Stake.Cmp(tc.want) != 0 {
			t.Fatalf("%s QPOS for %x = %+v, want stake %s", tc.label, tc.addr[:8], v, tc.want)
		}
	}
}

// TestStakingRescanOrder_FullUnstakeRestakeQPOSParity pins the validator-set
// lifecycle across a full unstake and a re-stake: block 1 stakes 32 (added to
// QPOS), block 2 unstakes everything (removed from QPOS, deactivated), block 3
// re-stakes 45 (re-added to QPOS with the new weight). A rebuilt node must
// land on the identical manager state and the identical consensus-set view.
func TestStakingRescanOrder_FullUnstakeRestakeQPOSParity(t *testing.T) {
	env := newStakingScanEnv(t)
	v1, pk1 := env.validator("restake-v1")
	env.putBlock(1, orderStakeTx(v1, pk1, stakingTestQAU(32)))
	env.putBlock(2, orderUnstakeTx(v1, stakingTestQAU(32)))
	env.putBlock(3, orderStakeTx(v1, pk1, stakingTestQAU(45)))

	live := newClassifyNode(env.store, t.TempDir())
	live.blockProducer = &BlockProducer{qpos: newClassifyQPOS(t)}
	replayBlocksLive(t, live, env.store, 3)

	rescanned := newClassifyNode(env.store, env.dataDir)
	rescanned.blockProducer = &BlockProducer{qpos: newClassifyQPOS(t)}
	if err := rescanned.syncStakingFromChain(); err != nil {
		t.Fatalf("syncStakingFromChain: %v", err)
	}
	rescanned.syncQPOSValidatorsFromStaking()

	requireEqualStates(t,
		takeStakingSnapshot(t, live.stakingManager, v1),
		takeStakingSnapshot(t, rescanned.stakingManager, v1))
	// The re-stake re-activated the same stake record: 45 active, and the
	// full-unstake request from block 2 is still on file.
	wantStake(t, live, v1, stakingTestQAU(45))
	wantStake(t, rescanned, v1, stakingTestQAU(45))
	for label, n := range map[string]*Node{"live": live, "rescan": rescanned} {
		info, err := n.stakingManager.GetStake(v1)
		if err != nil || !info.Active {
			t.Fatalf("%s: re-stake did not reactivate: %+v err=%v", label, info, err)
		}
		req, err := n.stakingManager.GetUnstakeRequest(v1)
		if err != nil {
			t.Fatalf("%s: unstake request missing: %v", label, err)
		}
		if req.Amount.Cmp(stakingTestQAU(32)) != 0 || req.RequestHeight != 2 {
			t.Fatalf("%s: unstake request = %+v, want amount 32 at height 2", label, req)
		}
	}
	// The validator is back in the consensus set with the new weight on both
	// sides (live re-added at the block-3 stake, rescan via the final rebuild).
	liveQ := live.blockProducer.QPOS().GetValidatorSet().GetValidator(v1)
	rescanQ := rescanned.blockProducer.QPOS().GetValidatorSet().GetValidator(v1)
	if liveQ == nil || liveQ.Stake.Cmp(stakingTestQAU(45)) != 0 {
		t.Fatalf("live QPOS after re-stake = %+v, want validator with 45 QAU", liveQ)
	}
	if rescanQ == nil || rescanQ.Stake.Cmp(stakingTestQAU(45)) != 0 {
		t.Fatalf("rescan QPOS after re-stake = %+v, want validator with 45 QAU", rescanQ)
	}
}
