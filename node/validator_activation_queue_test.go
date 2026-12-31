package node

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/quantaureum/qau/consensus"
	"github.com/quantaureum/qau/crypto"
	"github.com/quantaureum/qau/encoding"
	"github.com/quantaureum/qau/params"
	"github.com/quantaureum/qau/qaudb/block"
	"github.com/quantaureum/qau/qaudb/state"
	"github.com/quantaureum/qau/txpool"
	"github.com/quantaureum/qau/types"
)

func queueTestBlock(height, epoch uint64, txs ...*encoding.Transaction) *encoding.Block {
	return &encoding.Block{
		Header: &encoding.BlockHeader{
			Height:       height,
			Slot:         epoch*consensus.SlotsPerEpoch + (height % consensus.SlotsPerEpoch),
			Epoch:        epoch,
			Timestamp:    1700000000 + int64(height*12),
			ProposerAddr: types.Address{19: 0x77},
		},
		Transactions: txs,
	}
}

func queueTestNode(t *testing.T, bs *block.BlockStore, gate uint64) (*Node, *consensus.QPOS) {
	t.Helper()
	n, qpos := gateNewNode(t, bs)
	n.config.ValidatorQueueActivationEpoch = gate
	n.validatorManager = consensus.NewValidatorManager()
	return n, qpos
}

func TestQueuedValidatorActivation_LivePath(t *testing.T) {
	kp := gateKeyPair(t)
	from := kp.Public.Address()
	st := state.NewStateDB()
	st.SetBalance(from, new(big.Int).Add(gateStakeUnit, big.NewInt(300000)))
	stakeTx := gateStakeTx(t, kp, 0, gateStakeUnit, "queue-live")
	receipts := gateExecute(t, []*encoding.Transaction{stakeTx}, st, 1)
	if receipts[0].Status != 1 {
		t.Fatalf("precondition: stake tx must succeed, status=%d", receipts[0].Status)
	}
	bs := gateNewBlockStore(t)
	blkStake := queueTestBlock(1, 10, stakeTx)
	gateStoreReceipts(t, bs, blkStake, receipts)

	n, qpos := queueTestNode(t, bs, 1)
	n.syncStakingFromBlock(blkStake)

	// Registration at epoch 10 must leave the validator out of QPOS and
	// inactive in ValidatorManager until epoch 14 (10 + 4).
	if qpos.GetValidatorSet().GetValidator(from) != nil {
		t.Fatal("new validator entered QPOS before the 4-epoch activation delay")
	}
	info, err := n.validatorManager.GetValidator(from)
	if err != nil {
		t.Fatalf("validator not registered: %v", err)
	}
	if info.Active || !info.ActivationPending || info.ActivationEpoch != 14 {
		t.Fatalf("unexpected queued state: active=%v pending=%v epoch=%d", info.Active, info.ActivationPending, info.ActivationEpoch)
	}
	if due := n.validatorManager.ListPendingActivations(13); len(due) != 0 {
		t.Fatalf("validator should not be due at epoch 13: %v", due)
	}
	if due := n.validatorManager.ListPendingActivations(14); len(due) != 1 || due[0] != from {
		t.Fatalf("validator should be due at epoch 14: %v", due)
	}

	// Epoch 13 block: still waiting.
	n.syncStakingFromBlock(queueTestBlock(2, 13))
	if qpos.GetValidatorSet().GetValidator(from) != nil {
		t.Fatal("validator activated before its activation epoch")
	}
	info, _ = n.validatorManager.GetValidator(from)
	if info.Active || !info.ActivationPending {
		t.Fatalf("epoch 13 mutated pending state: active=%v pending=%v", info.Active, info.ActivationPending)
	}

	// Epoch 14 block: activation sweep adds it to VM and QPOS with its key.
	n.syncStakingFromBlock(queueTestBlock(3, 14))
	info, _ = n.validatorManager.GetValidator(from)
	if !info.Active || !info.EverActivated || info.ActivationPending {
		t.Fatalf("validator not activated at epoch 14: active=%v ever=%v pending=%v", info.Active, info.EverActivated, info.ActivationPending)
	}
	qv := qpos.GetValidatorSet().GetValidator(from)
	if qv == nil {
		t.Fatal("validator missing from QPOS after queued activation")
	}
	if qv.Stake.Cmp(gateStakeUnit) != 0 {
		t.Fatalf("QPOS stake=%s want %s", qv.Stake, gateStakeUnit)
	}
	if !bytes.Equal(qv.PublicKeyBytes, kp.Public.Bytes()) {
		t.Fatalf("QPOS validator public key not attached (len=%d want %d)", len(qv.PublicKeyBytes), len(kp.Public.Bytes()))
	}
}

func TestQueuedValidatorActivation_LegacyBeforeGate(t *testing.T) {
	kp := gateKeyPair(t)
	from := kp.Public.Address()
	st := state.NewStateDB()
	st.SetBalance(from, new(big.Int).Add(gateStakeUnit, big.NewInt(300000)))
	stakeTx := gateStakeTx(t, kp, 0, gateStakeUnit, "queue-legacy")
	receipts := gateExecute(t, []*encoding.Transaction{stakeTx}, st, 1)
	bs := gateNewBlockStore(t)
	blk := queueTestBlock(1, 10, stakeTx)
	gateStoreReceipts(t, bs, blk, receipts)

	// Gate at epoch 11: a registration at epoch 10 keeps legacy immediate
	// activation for historical compatibility.
	n, qpos := queueTestNode(t, bs, 11)
	n.syncStakingFromBlock(blk)
	if qpos.GetValidatorSet().GetValidator(from) == nil {
		t.Fatal("pre-gate registration must use legacy immediate QPOS admission")
	}
	info, err := n.validatorManager.GetValidator(from)
	if err != nil || !info.Active || info.ActivationPending {
		t.Fatalf("pre-gate registration must be immediately active: err=%v info=%+v", err, info)
	}
}

func TestQueuedValidatorActivation_CancelOnFullUnstake(t *testing.T) {
	kp := gateKeyPair(t)
	from := kp.Public.Address()
	st := state.NewStateDB()
	st.SetBalance(from, new(big.Int).Add(gateStakeUnit, big.NewInt(400000)))
	stakeTx := gateStakeTx(t, kp, 0, gateStakeUnit, "queue-cancel")
	unstakeTx := gateContractTx(t, kp, 1, encoding.TxTypeUnstake, gateUnstakeAddr, gateStakeUnit)
	r1 := gateExecute(t, []*encoding.Transaction{stakeTx}, st, 1)
	r2 := gateExecute(t, []*encoding.Transaction{unstakeTx}, st, 2)
	if r1[0].Status != 1 || r2[0].Status != 1 {
		t.Fatalf("precondition: stake/unstake must succeed: %d/%d", r1[0].Status, r2[0].Status)
	}
	bs := gateNewBlockStore(t)
	blkStake := queueTestBlock(1, 10, stakeTx)
	blkUnstake := queueTestBlock(2, 11, unstakeTx)
	gateStoreReceipts(t, bs, blkStake, r1)
	gateStoreReceipts(t, bs, blkUnstake, r2)

	n, qpos := queueTestNode(t, bs, 1)
	n.syncStakingFromBlock(blkStake)
	n.syncStakingFromBlock(blkUnstake)

	info, err := n.validatorManager.GetValidator(from)
	if err != nil {
		t.Fatalf("validator missing after unstake: %v", err)
	}
	if info.Active || info.ActivationPending || info.ActivationEpoch != 0 {
		t.Fatalf("full unstake must cancel pending activation: active=%v pending=%v epoch=%d",
			info.Active, info.ActivationPending, info.ActivationEpoch)
	}
	n.syncStakingFromBlock(queueTestBlock(3, 14))
	if qpos.GetValidatorSet().GetValidator(from) != nil {
		t.Fatal("cancelled validator entered QPOS at its old activation epoch")
	}
}

func TestQueuedValidatorActivation_LiveRescanParity(t *testing.T) {
	kpA, kpB, kpC := gateKeyPair(t), gateKeyPair(t), gateKeyPair(t)
	addrA, addrB, addrC := kpA.Public.Address(), kpB.Public.Address(), kpC.Public.Address()
	topUp := new(big.Int).Mul(big.NewInt(5), big.NewInt(1e18))

	st := state.NewStateDB()
	st.SetBalance(addrA, new(big.Int).Add(new(big.Int).Add(gateStakeUnit, topUp), big.NewInt(500000)))
	st.SetBalance(addrB, new(big.Int).Add(gateStakeUnit, big.NewInt(300000)))
	st.SetBalance(addrC, new(big.Int).Add(gateStakeUnit, big.NewInt(300000)))

	// Block 1 (epoch 10): A and B stake. Block 2 (epoch 11): A tops up.
	// Block 3 (epoch 12): C stakes. Block 4 (epoch 14): A and B activate.
	// Block 5 (epoch 16): C activates.
	b1txs := []*encoding.Transaction{
		gateStakeTx(t, kpA, 0, gateStakeUnit, "parity-q"),
		gateStakeTx(t, kpB, 0, gateStakeUnit, "parity-q"),
	}
	b2txs := []*encoding.Transaction{
		gateStakeTx(t, kpA, 1, topUp, "parity-q"),
	}
	b3txs := []*encoding.Transaction{
		gateStakeTx(t, kpC, 0, gateStakeUnit, "parity-q"),
	}
	r1 := gateExecute(t, b1txs, st, 1)
	r2 := gateExecute(t, b2txs, st, 2)
	r3 := gateExecute(t, b3txs, st, 3)
	for i, rs := range [][]*txpool.Receipt{r1, r2, r3} {
		for j, r := range rs {
			if r.Status != 1 {
				t.Fatalf("precondition: block %d tx %d status=%d", i+1, j, r.Status)
			}
		}
	}

	bs := gateNewBlockStore(t)
	blk1 := queueTestBlock(1, 10, b1txs...)
	blk2 := queueTestBlock(2, 11, b2txs...)
	blk3 := queueTestBlock(3, 12, b3txs...)
	blk4 := queueTestBlock(4, 14)
	blk5 := queueTestBlock(5, 16)
	gatePutBlocks(t, bs, blk1, blk2, blk3, blk4, blk5)
	gateStoreReceipts(t, bs, blk1, r1)
	gateStoreReceipts(t, bs, blk2, r2)
	gateStoreReceipts(t, bs, blk3, r3)

	// Live path.
	live, liveQPOS := queueTestNode(t, bs, 1)
	for _, blk := range []*encoding.Block{blk1, blk2, blk3, blk4} {
		live.syncStakingFromBlock(blk)
	}
	if liveQPOS.GetValidatorSet().GetValidator(addrC) != nil {
		t.Fatal("C activated before epoch 16")
	}
	live.syncStakingFromBlock(blk5)

	// Intermediate head (before C's activation epoch): a restarted/rescanning
	// node must keep C out of QPOS while still hydrating the matured A and B.
	bs14 := gateNewBlockStore(t)
	gatePutBlocks(t, bs14, blk1, blk2, blk3, blk4)
	gateStoreReceipts(t, bs14, blk1, r1)
	gateStoreReceipts(t, bs14, blk2, r2)
	gateStoreReceipts(t, bs14, blk3, r3)
	mid, midQPOS := queueTestNode(t, bs14, 1)
	if err := mid.syncStakingFromChain(); err != nil {
		t.Fatalf("syncStakingFromChain (mid): %v", err)
	}
	mid.syncQPOSValidatorsFromStaking()
	if midQPOS.GetValidatorSet().GetValidator(addrC) != nil {
		t.Fatal("rescan at epoch 14 admitted pending validator C into QPOS")
	}
	if infoC, err := mid.validatorManager.GetValidator(addrC); err != nil || !infoC.ActivationPending {
		t.Fatalf("rescan at epoch 14 should keep C pending: err=%v info=%+v", err, infoC)
	}
	if midQPOS.GetValidatorSet().GetValidator(addrA) == nil || midQPOS.GetValidatorSet().GetValidator(addrB) == nil {
		t.Fatal("rescan at epoch 14 did not activate matured validators A and B")
	}

	// Rescan path: full replay from the same chain, then QPOS hydration.
	rescan, rescanQPOS := queueTestNode(t, bs, 1)
	if err := rescan.syncStakingFromChain(); err != nil {
		t.Fatalf("syncStakingFromChain: %v", err)
	}
	rescan.syncQPOSValidatorsFromStaking()

	wantStakeA := new(big.Int).Add(gateStakeUnit, topUp)
	for _, addr := range []types.Address{addrA, addrB, addrC} {
		li, lerr := live.validatorManager.GetValidator(addr)
		ri, rerr := rescan.validatorManager.GetValidator(addr)
		if lerr != nil || rerr != nil {
			t.Fatalf("validator %x missing live=%v rescan=%v", addr[:8], lerr, rerr)
		}
		if !li.Active || !ri.Active || li.ActivationEpoch != ri.ActivationEpoch || li.ActivationPending || ri.ActivationPending {
			t.Fatalf("activation state diverges for %x: live=%+v rescan=%+v", addr[:8], li, ri)
		}
	}
	if info, _ := live.validatorManager.GetValidator(addrA); info.Stake.Cmp(wantStakeA) != 0 {
		t.Fatalf("top-up while queued not reflected at activation: live stake=%s want %s", info.Stake, wantStakeA)
	}

	liveVS := liveQPOS.GetValidatorSet()
	rescanVS := rescanQPOS.GetValidatorSet()
	if liveVS.Size() != rescanVS.Size() {
		t.Fatalf("QPOS size diverges: live=%d rescan=%d", liveVS.Size(), rescanVS.Size())
	}
	liveVals := liveVS.Validators()
	rescanVals := rescanVS.Validators()
	for i := range liveVals {
		if liveVals[i].Address != rescanVals[i].Address {
			t.Fatalf("QPOS order diverges at index %d: live=%x rescan=%x", i, liveVals[i].Address[:8], rescanVals[i].Address[:8])
		}
		if liveVals[i].Stake.Cmp(rescanVals[i].Stake) != 0 {
			t.Fatalf("QPOS stake diverges for %x: live=%s rescan=%s", liveVals[i].Address[:8], liveVals[i].Stake, rescanVals[i].Stake)
		}
	}
}

// TestQueuedValidatorActivation_MainnetDefaultGate verifies that a mainnet
// node uses the compiled-in activation-queue epoch without extra config, and
// that registrations before the gate keep legacy immediate admission.
func TestQueuedValidatorActivation_MainnetDefaultGate(t *testing.T) {
	gate := params.MainnetValidatorQueueActivationEpoch

	mkStake := func(tag string) (*crypto.KeyPair, *encoding.Block, *block.BlockStore, []*txpool.Receipt) {
		kp := gateKeyPair(t)
		from := kp.Public.Address()
		st := state.NewStateDB()
		st.SetBalance(from, new(big.Int).Add(gateStakeUnit, big.NewInt(300000)))
		tx := gateStakeTx(t, kp, 0, gateStakeUnit, tag)
		receipts := gateExecute(t, []*encoding.Transaction{tx}, st, 1)
		if receipts[0].Status != 1 {
			t.Fatalf("precondition: stake tx status=%d", receipts[0].Status)
		}
		bs := gateNewBlockStore(t)
		blk := queueTestBlock(1, 0, tx)
		return kp, blk, bs, receipts
	}

	// Pre-gate block: legacy immediate admission.
	kpPre, blkPre, bsPre, rPre := mkStake("mainnet-pre-gate")
	blkPre.Header.Epoch = gate - 1
	gateStoreReceipts(t, bsPre, blkPre, rPre)
	nPre, qposPre := queueTestNode(t, bsPre, 0)
	nPre.chainID = params.MainnetChainID
	nPre.syncStakingFromBlock(blkPre)
	if qposPre.GetValidatorSet().GetValidator(kpPre.Public.Address()) == nil {
		t.Fatal("pre-gate mainnet registration must keep legacy immediate QPOS admission")
	}

	// Gate block: queued admission (activation at gate-1 + 4).
	kpQueued, blkQ, bsQ, rQ := mkStake("mainnet-gate")
	blkQ.Header.Epoch = gate
	gateStoreReceipts(t, bsQ, blkQ, rQ)
	nQ, qposQ := queueTestNode(t, bsQ, 0)
	nQ.chainID = params.MainnetChainID
	nQ.syncStakingFromBlock(blkQ)
	if qposQ.GetValidatorSet().GetValidator(kpQueued.Public.Address()) != nil {
		t.Fatal("mainnet default gate: registration at gate epoch entered QPOS immediately")
	}
	info, err := nQ.validatorManager.GetValidator(kpQueued.Public.Address())
	if err != nil || !info.ActivationPending || info.ActivationEpoch != gate+consensus.ValidatorActivationDelay {
		t.Fatalf("mainnet default gate did not schedule activation: err=%v info=%+v", err, info)
	}
}

func TestQueuedValidatorActivation_RestakeGoesThroughQueue(t *testing.T) {
	kp := gateKeyPair(t)
	from := kp.Public.Address()
	st := state.NewStateDB()
	st.SetBalance(from, new(big.Int).Add(new(big.Int).Mul(gateStakeUnit, big.NewInt(2)), big.NewInt(800000)))

	stake1 := gateStakeTx(t, kp, 0, gateStakeUnit, "queue-restake")
	unstake := gateContractTx(t, kp, 1, encoding.TxTypeUnstake, gateUnstakeAddr, gateStakeUnit)
	stake2 := gateStakeTx(t, kp, 2, gateStakeUnit, "queue-restake")
	r1 := gateExecute(t, []*encoding.Transaction{stake1}, st, 1)
	r2 := gateExecute(t, []*encoding.Transaction{unstake}, st, 2)
	r3 := gateExecute(t, []*encoding.Transaction{stake2}, st, 3)
	if r1[0].Status != 1 || r2[0].Status != 1 || r3[0].Status != 1 {
		t.Fatalf("precondition statuses: %d/%d/%d", r1[0].Status, r2[0].Status, r3[0].Status)
	}
	bs := gateNewBlockStore(t)
	blk1 := queueTestBlock(1, 10, stake1)
	blk2 := queueTestBlock(2, 11, unstake)
	blk3 := queueTestBlock(3, 12, stake2)
	gateStoreReceipts(t, bs, blk1, r1)
	gateStoreReceipts(t, bs, blk2, r2)
	gateStoreReceipts(t, bs, blk3, r3)

	n, qpos := queueTestNode(t, bs, 1)
	n.syncStakingFromBlock(blk1)
	n.syncStakingFromBlock(blk2)
	n.syncStakingFromBlock(blk3)

	info, err := n.validatorManager.GetValidator(from)
	if err != nil {
		t.Fatalf("validator missing after re-stake: %v", err)
	}
	if info.Active || !info.ActivationPending || info.ActivationEpoch != 16 {
		t.Fatalf("re-stake must re-enter the activation queue at epoch 16: active=%v pending=%v epoch=%d",
			info.Active, info.ActivationPending, info.ActivationEpoch)
	}
	if qpos.GetValidatorSet().GetValidator(from) != nil {
		t.Fatal("re-staked validator entered QPOS before the queue delay")
	}
	n.syncStakingFromBlock(queueTestBlock(4, 15))
	if qpos.GetValidatorSet().GetValidator(from) != nil {
		t.Fatal("re-staked validator activated before epoch 16")
	}
	n.syncStakingFromBlock(queueTestBlock(5, 16))
	if qpos.GetValidatorSet().GetValidator(from) == nil {
		t.Fatal("re-staked validator not activated at epoch 16")
	}
	info, _ = n.validatorManager.GetValidator(from)
	if !info.Active || info.ActivationPending {
		t.Fatalf("re-staked validator not active at epoch 16: %+v", info)
	}
}
