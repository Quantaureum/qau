// Quantaureum Node source, version 1.0.0.
package node

// Regression tests for GHSA-j5w9-9p4p-64p2: failed stake transactions created
// unbacked validator weight. The staking mirror now gates every ledger side
// effect on the execution receipt (Status=1 only), on BOTH the live per-block
// path (syncStakingFromBlock) and the full-chain rescan path
// (syncStakingFromChain), so the two paths converge on the same ledger.

import (
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/quantaureum/qau/consensus"
	"github.com/quantaureum/qau/crypto"
	"github.com/quantaureum/qau/economics"
	"github.com/quantaureum/qau/encoding"
	"github.com/quantaureum/qau/qaudb/block"
	"github.com/quantaureum/qau/qaudb/db"
	"github.com/quantaureum/qau/qaudb/state"
	"github.com/quantaureum/qau/txpool"
	"github.com/quantaureum/qau/types"
)

var (
	gateStakeUnit   = new(big.Int).Mul(big.NewInt(32), big.NewInt(1e18))
	gateStakingAddr = economics.StakingContractAddress
	gateUnstakeAddr = economics.UnstakeContractAddress
	gateRewardsAddr = economics.RewardsContractAddress
	gateGasLimit    = uint64(100000)
	gateGasPrice    = big.NewInt(1)
)

// gateKeyPair generates a deterministic-ish keypair for the gate tests.
func gateKeyPair(t *testing.T) *crypto.KeyPair {
	t.Helper()
	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	return kp
}

// gateStakeTx builds a signed stake transaction using the same construction
// the GHSA-j5w9 advisory PoC used: a V2 stake authorization over the staking
// nonce, bound to the staking contract sink.
func gateStakeTx(t *testing.T, kp *crypto.KeyPair, nonce uint64, value *big.Int, tag string) *encoding.Transaction {
	t.Helper()
	from := kp.Public.Address()
	stakingNonce := "gate-" + tag + "-" + strconv.FormatUint(nonce, 10)
	data := make([]byte, 6+len(stakingNonce))
	data[4], data[5] = byte(len(stakingNonce)>>8), byte(len(stakingNonce))
	copy(data[6:], stakingNonce)
	// GHSA-gfjj-g22q-2rq8: the v3 digest binds the gas envelope, the account
	// nonce and the exact Data payload; sign over exactly the fields the
	// returned tx carries (same construction as the updated r124 fixture).
	digest, err := types.ComputeStakeAuthorizationHash(
		1, from, gateStakingAddr, types.StakeAuthTypeStake,
		value, 0, stakingNonce,
		new(big.Int).Set(gateGasPrice), gateGasLimit, nonce, data,
	)
	if err != nil {
		t.Fatalf("ComputeStakeAuthorizationHash: %v", err)
	}
	signature, err := crypto.Sign(kp.Private, digest[:])
	if err != nil {
		t.Fatalf("crypto.Sign: %v", err)
	}
	return &encoding.Transaction{
		Type:      encoding.TxTypeStake,
		Nonce:     nonce,
		ChainID:   1,
		From:      from,
		To:        &gateStakingAddr,
		Value:     new(big.Int).Set(value),
		Data:      data,
		GasLimit:  gateGasLimit,
		GasPrice:  new(big.Int).Set(gateGasPrice),
		PublicKey: kp.Public.Bytes(),
		Signature: signature,
	}
}

// gateContractTx builds a minimal transaction to a system contract with an
// explicit type (unstake carriers use TxTypeUnstake so the live strict-AND
// classifier and the scan's legacy-OR classifier agree on it; reward claims
// are classified by To alone on both paths). The executor treats unstake and
// reward carriers as value-less no-ops with intrinsic gas.
func gateContractTx(t *testing.T, kp *crypto.KeyPair, nonce uint64, txType encoding.TxType, to types.Address, value *big.Int) *encoding.Transaction {
	t.Helper()
	return &encoding.Transaction{
		Type:     txType,
		Nonce:    nonce,
		ChainID:  1,
		From:     kp.Public.Address(),
		To:       &to,
		Value:    new(big.Int).Set(value),
		GasLimit: gateGasLimit,
		GasPrice: new(big.Int).Set(gateGasPrice),
	}
}

// gateExecute runs the transactions sequentially against one state and
// returns their receipts, mirroring how a producer or syncing validator would
// execute a block.
func gateExecute(t *testing.T, txs []*encoding.Transaction, db *state.StateDB, firstHeight uint64) []*txpool.Receipt {
	t.Helper()
	adapter := &stateDBAdapter{stateDB: db}
	executor := txpool.NewTxExecutor()
	receipts := make([]*txpool.Receipt, 0, len(txs))
	for i, tx := range txs {
		blockCtx := &txpool.BlockContext{
			BlockNumber: firstHeight,
			GasLimit:    30000000,
			Coinbase:    types.Address{19: 0x77},
		}
		r := executor.Execute(tx, adapter, blockCtx)
		if r == nil {
			t.Fatalf("executor returned nil receipt for tx %d", i)
		}
		receipts = append(receipts, r)
	}
	return receipts
}

// gateStoreReceipts persists receipts for a block exactly like the producer
// and the syncing validator paths do (R35-P0-09).
func gateStoreReceipts(t *testing.T, bs *block.BlockStore, blk *encoding.Block, receipts []*txpool.Receipt) {
	t.Helper()
	stored := make([]*encoding.StoredReceipt, 0, len(receipts))
	blkHash := block.ComputeBlockHash(blk)
	for i, r := range receipts {
		if r == nil {
			continue
		}
		stored = append(stored, &encoding.StoredReceipt{
			TxHash:      r.TxHash,
			BlockHash:   blkHash,
			BlockNumber: blk.Header.Height,
			TxIndex:     uint32(i), //nolint:gosec,G115
			Status:      r.Status,
			GasUsed:     r.GasUsed,
			Error:       r.Error,
			Logs:        make([]*encoding.StoredLog, 0),
		})
	}
	if err := bs.StoreReceipts(stored); err != nil {
		t.Fatalf("StoreReceipts: %v", err)
	}
}

// gateNewBlockStore returns an in-memory block store.
func gateNewBlockStore(t *testing.T) *block.BlockStore {
	t.Helper()
	return block.NewBlockStore(db.NewMemDB())
}

// gatePutBlocks stores the blocks and points the latest-block pointer at the
// highest one, so GetLatestHeight/GetBlockByHeight work for the rescan.
func gatePutBlocks(t *testing.T, bs *block.BlockStore, blks ...*encoding.Block) {
	t.Helper()
	for _, blk := range blks {
		if err := bs.PutBlock(blk); err != nil {
			t.Fatalf("PutBlock height %d: %v", blk.Header.Height, err)
		}
	}
	bs.SetLatestBlock(blks[len(blks)-1])
}

// gateNewNode returns a minimal node wired for the staking mirror: staking
// manager, QPOS-backed producer, block store, and a temp data dir for the
// scan checkpoint.
func gateNewNode(t *testing.T, bs *block.BlockStore) (*Node, *consensus.QPOS) {
	t.Helper()
	baseValidators := make([]*consensus.Validator, 4)
	for i := range baseValidators {
		baseValidators[i] = &consensus.Validator{
			Address: types.Address{19: byte(0x90 + i)},
			Stake:   big.NewInt(1000000),
			Active:  true,
		}
	}
	validatorSet, err := consensus.NewValidatorSet(baseValidators)
	if err != nil {
		t.Fatalf("NewValidatorSet: %v", err)
	}
	qpos, err := consensus.NewQPOS(validatorSet)
	if err != nil {
		t.Fatalf("NewQPOS: %v", err)
	}
	n := &Node{
		config:         &Config{DataDir: t.TempDir()},
		stakingManager: economics.NewStakingManager(nil),
		blockProducer:  &BlockProducer{qpos: qpos},
		blockStore:     bs,
	}
	return n, qpos
}

// gateLedgerDump renders the mirror state that must agree between the live
// and rescan paths: every stake record, every unstake request, and the
// staking total. Comparing the dumps is the byte-for-byte parity check.
func gateLedgerDump(t *testing.T, sm *economics.StakingManager, addrs []types.Address) string {
	t.Helper()
	out := fmt.Sprintf("totalStaked=%s\n", sm.GetTotalStaked().String())
	for _, addr := range addrs {
		info, err := sm.GetStake(addr)
		if err != nil || info == nil {
			out += fmt.Sprintf("stake[%x]=<nil>\n", addr[:8])
			continue
		}
		out += fmt.Sprintf("stake[%x]=amount:%s commission:%d height:%d active:%t pending:%s\n",
			addr[:8], info.Amount.String(), info.Commission, info.StakeHeight, info.Active, info.PendingRewards.String())
		req, err := sm.GetUnstakeRequest(addr)
		if err != nil || req == nil {
			out += fmt.Sprintf("unstake[%x]=<nil>\n", addr[:8])
			continue
		}
		out += fmt.Sprintf("unstake[%x]=amount:%s requestHeight:%d unlockHeight:%d\n",
			addr[:8], req.Amount.String(), req.RequestHeight, req.UnlockHeight)
	}
	return out
}

// TestStakingMirrorGatesOnFailedStakeReceipt is the GHSA-j5w9 regression:
// one account submits two individually affordable stake transactions funded
// for one. The first succeeds; the second fails at execution (Status=0, gas
// and nonce consumed, transfer reverted). The mirror must credit only the
// first — before the fix both were credited, minting 2x unbacked weight.
func TestStakingMirrorGatesOnFailedStakeReceipt(t *testing.T) {
	kp := gateKeyPair(t)
	from := kp.Public.Address()
	initial := new(big.Int).Add(gateStakeUnit, big.NewInt(200000))

	st := state.NewStateDB()
	st.SetBalance(from, initial)

	first := gateStakeTx(t, kp, 0, gateStakeUnit, "poc")
	second := gateStakeTx(t, kp, 1, gateStakeUnit, "poc")

	receipts := gateExecute(t, []*encoding.Transaction{first, second}, st, 1)
	if receipts[0].Status != 1 || receipts[0].GasUsed == 0 {
		t.Fatalf("precondition: first stake must succeed, got status=%d gas=%d", receipts[0].Status, receipts[0].GasUsed)
	}
	if receipts[1].Status != 0 || receipts[1].GasUsed == 0 {
		t.Fatalf("precondition: second stake must fail with gas burned, got status=%d gas=%d", receipts[1].Status, receipts[1].GasUsed)
	}
	// The failed execution moved no value: the contract holds one unit only.
	if got := st.GetBalance(gateStakingAddr); got.Cmp(gateStakeUnit) != 0 {
		t.Fatalf("precondition: contract balance %s, want %s", got, gateStakeUnit)
	}

	bs := gateNewBlockStore(t)
	blk := &encoding.Block{
		Header:       &encoding.BlockHeader{Height: 1, Timestamp: 1700000000, ProposerAddr: types.Address{19: 0x77}},
		Transactions: []*encoding.Transaction{first, second},
	}
	gateStoreReceipts(t, bs, blk, receipts)

	n, qpos := gateNewNode(t, bs)
	n.syncStakingFromBlock(blk)

	info, err := n.stakingManager.GetStake(from)
	if err != nil || info == nil {
		t.Fatalf("GetStake: %v", err)
	}
	if info.Amount.Cmp(gateStakeUnit) != 0 {
		t.Fatalf("ledger counted %s; want exactly one unit %s (failed stake must not mint weight)", info.Amount, gateStakeUnit)
	}
	if n.stakingManager.GetTotalStaked().Cmp(gateStakeUnit) != 0 {
		t.Fatalf("totalStaked %s; want %s", n.stakingManager.GetTotalStaked(), gateStakeUnit)
	}
	rec := qpos.GetValidatorSet().GetValidator(from)
	if rec == nil || rec.Stake.Cmp(gateStakeUnit) != 0 {
		t.Fatalf("QPOS weight %v; want %s (unbacked weight must not enter consensus)", rec, gateStakeUnit)
	}
}

// TestStakingMirrorLiveMatchesRescan proves the live per-block mirror and the
// full-chain rescan apply the same receipt gate and produce identical ledger
// state (the divergence class that historically forked this chain).
func TestStakingMirrorLiveMatchesRescan(t *testing.T) {
	kpA := gateKeyPair(t)
	kpB := gateKeyPair(t)
	addrA, addrB := kpA.Public.Address(), kpB.Public.Address()
	// A funds one stake plus gas for a second doomed attempt; B funds two
	// honest operations.
	st := state.NewStateDB()
	st.SetBalance(addrA, new(big.Int).Add(gateStakeUnit, big.NewInt(300000)))
	st.SetBalance(addrB, new(big.Int).Add(new(big.Int).Mul(gateStakeUnit, big.NewInt(2)), big.NewInt(300000)))

	// Block 1: A stakes (success), B stakes (success).
	b1txs := []*encoding.Transaction{
		gateStakeTx(t, kpA, 0, gateStakeUnit, "parity"),
		gateStakeTx(t, kpB, 0, gateStakeUnit, "parity"),
	}
	// Block 2: A's second stake FAILS (balance spent), A claims rewards, and
	// B unstakes its full stake (explicit amount per the R11 rule).
	b2txs := []*encoding.Transaction{
		gateStakeTx(t, kpA, 1, gateStakeUnit, "parity"),
		gateContractTx(t, kpA, 2, encoding.TxTypeTransfer, gateRewardsAddr, big.NewInt(0)),
		gateContractTx(t, kpB, 1, encoding.TxTypeUnstake, gateUnstakeAddr, gateStakeUnit),
	}

	r1 := gateExecute(t, b1txs, st, 1)
	r2 := gateExecute(t, b2txs, st, 2)
	if r1[0].Status != 1 || r1[1].Status != 1 {
		t.Fatalf("precondition: block1 stakes must succeed: %+v", r1)
	}
	if r2[0].Status != 0 || r2[0].GasUsed == 0 {
		t.Fatalf("precondition: A's second stake must fail with gas burned: %+v", r2[0])
	}
	if r2[1].Status != 1 {
		t.Fatalf("precondition: A's reward claim must succeed: %+v", r2[1])
	}
	if r2[2].Status != 1 {
		t.Fatalf("precondition: B's unstake must succeed: %+v", r2[2])
	}

	blk1 := &encoding.Block{Header: &encoding.BlockHeader{Height: 1, Timestamp: 1700000000, ProposerAddr: types.Address{19: 0x77}}, Transactions: b1txs}
	blk2 := &encoding.Block{Header: &encoding.BlockHeader{Height: 2, Timestamp: 1700000060, ProposerAddr: types.Address{19: 0x77}}, Transactions: b2txs}

	bs := gateNewBlockStore(t)
	gatePutBlocks(t, bs, blk1, blk2)
	gateStoreReceipts(t, bs, blk1, r1)
	gateStoreReceipts(t, bs, blk2, r2)

	// Live path: per-block mirror on a fresh manager.
	live, _ := gateNewNode(t, bs)
	live.syncStakingFromBlock(blk1)
	live.syncStakingFromBlock(blk2)

	// Rescan path: fresh manager, full chain scan.
	rescan, _ := gateNewNode(t, bs)
	if err := rescan.syncStakingFromChain(); err != nil {
		t.Fatalf("syncStakingFromChain: %v", err)
	}

	wantLive := gateLedgerDump(t, live.stakingManager, []types.Address{addrA, addrB})
	wantRescan := gateLedgerDump(t, rescan.stakingManager, []types.Address{addrA, addrB})
	if wantLive != wantRescan {
		t.Fatalf("live and rescan ledgers diverge:\nlive:\n%s\nrescan:\n%s", wantLive, wantRescan)
	}
	// The failed stake must be absent from the converged ledger; A keeps
	// exactly one unit, B is fully unstaked with a pending request.
	if !containsLine(wantLive, fmt.Sprintf("stake[%x]=amount:%s", addrA[:8], gateStakeUnit.String())) {
		t.Fatalf("A's ledger line missing or wrong in dump:\n%s", wantLive)
	}
	if !containsLine(wantLive, fmt.Sprintf("unstake[%x]=amount:%s", addrB[:8], gateStakeUnit.String())) {
		t.Fatalf("B's unstake request line missing or wrong in dump:\n%s", wantLive)
	}

	// P3-5.2 (review round 1): the two paths must also agree on the QPOS
	// consensus set — membership and weights item by item. The rescan flow
	// syncs QPOS from the rebuilt ledger exactly as runPendingStakingResync
	// does after syncStakingFromChain.
	rescan.syncQPOSValidatorsFromStaking()
	liveVS := live.blockProducer.QPOS().GetValidatorSet()
	rescanVS := rescan.blockProducer.QPOS().GetValidatorSet()
	if liveVS == nil || rescanVS == nil {
		t.Fatalf("QPOS validator sets must exist (live=%v rescan=%v)", liveVS, rescanVS)
	}
	if liveVS.Size() != rescanVS.Size() {
		t.Fatalf("QPOS set sizes diverge: live=%d rescan=%d", liveVS.Size(), rescanVS.Size())
	}
	for _, v := range liveVS.Validators() {
		other := rescanVS.GetValidator(v.Address)
		if other == nil {
			t.Fatalf("QPOS member %x present on live but missing on rescan", v.Address[:8])
		}
		if v.Stake == nil || other.Stake == nil || v.Stake.Cmp(other.Stake) != 0 {
			t.Fatalf("QPOS weight for %x diverges: live=%v rescan=%v", v.Address[:8], v.Stake, other.Stake)
		}
	}
}

// TestStakingMirrorHonestPathUnchanged proves the gate does not alter the
// honest path: two successful stakes from one account still count both.
func TestStakingMirrorHonestPathUnchanged(t *testing.T) {
	kp := gateKeyPair(t)
	from := kp.Public.Address()
	initial := new(big.Int).Add(new(big.Int).Mul(gateStakeUnit, big.NewInt(2)), big.NewInt(300000))

	st := state.NewStateDB()
	st.SetBalance(from, initial)

	txs := []*encoding.Transaction{
		gateStakeTx(t, kp, 0, gateStakeUnit, "honest"),
		gateStakeTx(t, kp, 1, gateStakeUnit, "honest"),
	}
	receipts := gateExecute(t, txs, st, 1)
	if receipts[0].Status != 1 || receipts[1].Status != 1 {
		t.Fatalf("precondition: both stakes must succeed: %d %d", receipts[0].Status, receipts[1].Status)
	}

	blk := &encoding.Block{
		Header:       &encoding.BlockHeader{Height: 1, Timestamp: 1700000000, ProposerAddr: types.Address{19: 0x77}},
		Transactions: txs,
	}
	bs := gateNewBlockStore(t)
	gatePutBlocks(t, bs, blk)
	gateStoreReceipts(t, bs, blk, receipts)

	want := new(big.Int).Mul(gateStakeUnit, big.NewInt(2))

	live, qpos := gateNewNode(t, bs)
	live.syncStakingFromBlock(blk)
	liveInfo, err := live.stakingManager.GetStake(from)
	if err != nil || liveInfo == nil {
		t.Fatalf("live GetStake: %v", err)
	}
	if got := liveInfo.Amount; got.Cmp(want) != 0 {
		t.Fatalf("live ledger %s; want %s", got, want)
	}
	if rec := qpos.GetValidatorSet().GetValidator(from); rec == nil || rec.Stake.Cmp(want) != 0 {
		t.Fatalf("live QPOS weight %v; want %s", rec, want)
	}

	rescan, qposR := gateNewNode(t, bs)
	if err := rescan.syncStakingFromChain(); err != nil {
		t.Fatalf("syncStakingFromChain: %v", err)
	}
	// The R79 rescan flow syncs QPOS weights from the rebuilt ledger.
	rescan.syncQPOSValidatorsFromStaking()
	rescanInfo, err := rescan.stakingManager.GetStake(from)
	if err != nil || rescanInfo == nil {
		t.Fatalf("rescan GetStake: %v", err)
	}
	if got := rescanInfo.Amount; got.Cmp(want) != 0 {
		t.Fatalf("rescan ledger %s; want %s", got, want)
	}
	if rec := qposR.GetValidatorSet().GetValidator(from); rec == nil || rec.Stake.Cmp(want) != 0 {
		t.Fatalf("rescan QPOS weight %v; want %s", rec, want)
	}
}

// TestStakingMirrorDefersOnMissingReceipt proves the live path fails closed
// when the block has not been executed locally (no persisted receipt): the
// mirror stays empty and the R79 rescan is queued.
func TestStakingMirrorDefersOnMissingReceipt(t *testing.T) {
	kp := gateKeyPair(t)
	from := kp.Public.Address()

	tx := gateStakeTx(t, kp, 0, gateStakeUnit, "defer")
	blk := &encoding.Block{
		Header:       &encoding.BlockHeader{Height: 1, Timestamp: 1700000000, ProposerAddr: types.Address{19: 0x77}},
		Transactions: []*encoding.Transaction{tx},
	}
	bs := gateNewBlockStore(t)
	gatePutBlocks(t, bs, blk)
	// No receipts stored: the fast-sync staging shape.

	n, _ := gateNewNode(t, bs)
	n.syncStakingFromBlock(blk)

	if info, _ := n.stakingManager.GetStake(from); info != nil {
		t.Fatalf("mirror must stay empty without a receipt, got %v", info)
	}
	if !n.stakingResyncPending.Load() {
		t.Fatal("missing-receipt deferral must queue the R79 rescan")
	}
}

// TestStakingMirrorPartialBlockDefersMissingReceipt is the P3-5.1 (review
// round 1) live-side negative: within ONE block, a stake whose receipt is
// persisted is credited while a stake whose receipt is missing is skipped
// fail-closed (per-tx continue) and the R79 rescan is queued. Both
// transactions executed successfully — only the receipt presence differs.
func TestStakingMirrorPartialBlockDefersMissingReceipt(t *testing.T) {
	kp := gateKeyPair(t)
	from := kp.Public.Address()
	initial := new(big.Int).Add(new(big.Int).Mul(gateStakeUnit, big.NewInt(2)), big.NewInt(300000))

	st := state.NewStateDB()
	st.SetBalance(from, initial)

	first := gateStakeTx(t, kp, 0, gateStakeUnit, "partial")
	second := gateStakeTx(t, kp, 1, gateStakeUnit, "partial")

	receipts := gateExecute(t, []*encoding.Transaction{first, second}, st, 1)
	if receipts[0].Status != 1 || receipts[1].Status != 1 {
		t.Fatalf("precondition: both stakes must execute successfully: %d %d", receipts[0].Status, receipts[1].Status)
	}

	blk := &encoding.Block{
		Header:       &encoding.BlockHeader{Height: 1, Timestamp: 1700000000, ProposerAddr: types.Address{19: 0x77}},
		Transactions: []*encoding.Transaction{first, second},
	}
	bs := gateNewBlockStore(t)
	gatePutBlocks(t, bs, blk)
	// Only the first transaction's receipt is persisted: the second one's
	// receipt is missing (fast-sync staging shape within one block).
	gateStoreReceipts(t, bs, blk, receipts[:1])

	n, qpos := gateNewNode(t, bs)
	n.syncStakingFromBlock(blk)

	// The receipt-backed stake is credited exactly once; the missing-receipt
	// stake contributed nothing.
	if info, _ := n.stakingManager.GetStake(from); info == nil || info.Amount.Cmp(gateStakeUnit) != 0 {
		t.Fatalf("receipt-backed stake must be credited once, got %v", info)
	}
	if n.stakingManager.GetTotalStaked().Cmp(gateStakeUnit) != 0 {
		t.Fatalf("totalStaked %s; want %s", n.stakingManager.GetTotalStaked(), gateStakeUnit)
	}
	if rec := qpos.GetValidatorSet().GetValidator(from); rec == nil || rec.Stake.Cmp(gateStakeUnit) != 0 {
		t.Fatalf("QPOS weight %v; want %s (deferred tx must not mint weight)", rec, gateStakeUnit)
	}
	if !n.stakingResyncPending.Load() {
		t.Fatal("missing-receipt stake in the same block must queue the R79 rescan")
	}
}

// TestStakingScanTruncatesAtMissingReceiptAndConverges proves the rescan
// stops at the receipt frontier, checkpoints only the fully gated prefix, and
// completes once the receipts appear (the state-rebuild convergence shape).
func TestStakingScanTruncatesAtMissingReceiptAndConverges(t *testing.T) {
	kpA := gateKeyPair(t)
	kpB := gateKeyPair(t)
	addrA, addrB := kpA.Public.Address(), kpB.Public.Address()
	st := state.NewStateDB()
	st.SetBalance(addrA, new(big.Int).Add(new(big.Int).Mul(gateStakeUnit, big.NewInt(2)), big.NewInt(300000)))
	st.SetBalance(addrB, new(big.Int).Add(gateStakeUnit, big.NewInt(300000)))

	txs1 := []*encoding.Transaction{gateStakeTx(t, kpA, 0, gateStakeUnit, "trunc")}
	txs2 := []*encoding.Transaction{gateStakeTx(t, kpB, 0, gateStakeUnit, "trunc")}
	txs3 := []*encoding.Transaction{gateStakeTx(t, kpA, 1, gateStakeUnit, "trunc")}
	r1 := gateExecute(t, txs1, st, 1)
	r2 := gateExecute(t, txs2, st, 2)
	r3 := gateExecute(t, txs3, st, 3)

	blk1 := &encoding.Block{Header: &encoding.BlockHeader{Height: 1, Timestamp: 1700000000, ProposerAddr: types.Address{19: 0x77}}, Transactions: txs1}
	blk2 := &encoding.Block{Header: &encoding.BlockHeader{Height: 2, Timestamp: 1700000060, ProposerAddr: types.Address{19: 0x77}}, Transactions: txs2}
	blk3 := &encoding.Block{Header: &encoding.BlockHeader{Height: 3, Timestamp: 1700000120, ProposerAddr: types.Address{19: 0x77}}, Transactions: txs3}

	bs := gateNewBlockStore(t)
	gatePutBlocks(t, bs, blk1, blk2, blk3)
	gateStoreReceipts(t, bs, blk1, r1)
	gateStoreReceipts(t, bs, blk3, r3)
	// blk2's receipt is deliberately NOT stored: the frontier shape.

	n, _ := gateNewNode(t, bs)
	err := n.syncStakingFromChain()
	if err == nil {
		t.Fatal("rescan must report pending receipts when a staking block was not executed locally")
	}
	if !isReceiptsPending(err) {
		t.Fatalf("expected errStakingReceiptsPending, got %v", err)
	}
	// Only block 1's stake is mirrored so far.
	if info, _ := n.stakingManager.GetStake(addrA); info == nil || info.Amount.Cmp(gateStakeUnit) != 0 {
		t.Fatalf("frontier prefix must be applied: A stake = %v", info)
	}
	if info, _ := n.stakingManager.GetStake(addrB); info != nil {
		t.Fatalf("block above the frontier must not be mirrored, got %v", info)
	}

	// The state rebuild completes: block 2's receipt appears.
	gateStoreReceipts(t, bs, blk2, r2)
	if err := n.syncStakingFromChain(); err != nil {
		t.Fatalf("rescan after receipts appear: %v", err)
	}
	dump := gateLedgerDump(t, n.stakingManager, []types.Address{addrA, addrB})
	if !containsLine(dump, fmt.Sprintf("stake[%x]=amount:%s", addrA[:8], new(big.Int).Mul(gateStakeUnit, big.NewInt(2)).String())) {
		t.Fatalf("A must hold two units after convergence:\n%s", dump)
	}
	if !containsLine(dump, fmt.Sprintf("stake[%x]=amount:%s", addrB[:8], gateStakeUnit.String())) {
		t.Fatalf("B must hold one unit after convergence:\n%s", dump)
	}
}

// TestStakingCheckpointV1Discarded proves pre-fix v1 checkpoints (records
// without the receipt-gate fields) are discarded so the first boot after the
// fix reruns the full scan under the gating rule.
func TestStakingCheckpointV1Discarded(t *testing.T) {
	bs := gateNewBlockStore(t)
	blk := &encoding.Block{Header: &encoding.BlockHeader{Height: 1, Timestamp: 1700000000, ProposerAddr: types.Address{19: 0x77}}}
	gatePutBlocks(t, bs, blk)

	n, _ := gateNewNode(t, bs)
	v1 := `{"version":1,"last_height":1,"last_block_hash":"` + block.ComputeBlockHash(blk).String() + `",` +
		`"stakes":[{"from":"` + types.Address{0xab}.ToHexAddress() + `","value":"32000000000000000000","block_height":1}]}`
	if err := writeTestFile(filepathJoin(n.config.DataDir, stakingScanCheckpointFile), v1); err != nil {
		t.Fatalf("write v1 checkpoint: %v", err)
	}
	if cp := n.loadValidatedStakingScanCheckpoint(1); cp != nil {
		t.Fatalf("v1 checkpoint must be discarded, got %+v", cp)
	}
}

// TestStakingRescanDropsFailedStakeRecord proves the rescan replay drops a
// record whose receipt reports failure (the checkpoint-poisoning defense in
// depth: even a checkpoint that recorded a failed execution cannot mint
// weight).
func TestStakingRescanDropsFailedStakeRecord(t *testing.T) {
	kp := gateKeyPair(t)
	from := kp.Public.Address()
	st := state.NewStateDB()
	st.SetBalance(from, new(big.Int).Add(gateStakeUnit, big.NewInt(200000)))

	txs := []*encoding.Transaction{
		gateStakeTx(t, kp, 0, gateStakeUnit, "drop"),
		gateStakeTx(t, kp, 1, gateStakeUnit, "drop"),
	}
	receipts := gateExecute(t, txs, st, 1)
	if receipts[1].Status != 0 {
		t.Fatalf("precondition: second stake must fail: %+v", receipts[1])
	}
	blk := &encoding.Block{
		Header:       &encoding.BlockHeader{Height: 1, Timestamp: 1700000000, ProposerAddr: types.Address{19: 0x77}},
		Transactions: txs,
	}
	bs := gateNewBlockStore(t)
	gatePutBlocks(t, bs, blk)
	gateStoreReceipts(t, bs, blk, receipts)

	n, _ := gateNewNode(t, bs)
	if err := n.syncStakingFromChain(); err != nil {
		t.Fatalf("syncStakingFromChain: %v", err)
	}
	if info, _ := n.stakingManager.GetStake(from); info == nil || info.Amount.Cmp(gateStakeUnit) != 0 {
		t.Fatalf("rescan must credit only the successful stake, got %v", info)
	}
}

// isReceiptsPending reports whether err wraps errStakingReceiptsPending.
func isReceiptsPending(err error) bool {
	return errors.Is(err, errStakingReceiptsPending)
}

// containsLine reports whether the ledger dump contains the exact line.
func containsLine(dump, prefix string) bool {
	for _, line := range strings.Split(dump, "\n") {
		if strings.HasPrefix(line, prefix) {
			return true
		}
	}
	return false
}

// writeTestFile writes content to path (test helper for checkpoint files).
func writeTestFile(path, content string) error {
	return os.WriteFile(path, []byte(content), 0600)
}

// filepathJoin joins path elements (test helper mirroring the checkpoint
// path construction).
func filepathJoin(elem ...string) string {
	return filepath.Join(elem...)
}
