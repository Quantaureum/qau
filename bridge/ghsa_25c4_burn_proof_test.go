// Quantaureum Node source, version 1.0.0.
package bridge

// GHSA-25c4-j9gm-8pf8 (QNT-06) regression tests: burn-proof refund hardening.
//
// Two defects fixed by the GHSA-25c4 change:
//
//  1. No confirmation depth: RefundFailedLockWithBurnProof accepted a burn
//     receipt with status=0x1 and any non-zero block (one confirmation) and
//     released the source-chain refund — a reorged-out burn left the wrapped
//     asset spendable on the target chain AND the refund on the source chain.
//     Fix: the same HasSufficientConfirmations gate UnlockAsset uses, fed by
//     the adapter's GetTransactionBlockNumber for the burn tx.
//
//  2. No global consumption: the per-lock idempotency only prevented proof
//     swapping on the SAME lock, so one genuine burn tx of amount X could be
//     attached to many distinct Failed locks of amount X (one burn, many
//     refunds — a bridge-reserve drain). Fix: a global one-time-consumption
//     registry keyed by (chainID, txHash), atomic under a dedicated mutex,
//     persisted through the bridge MessageStore when it implements the
//     burnProofConsumptionStore extension (restart protection).
//
// Note on refund completion (updated for the GHSA-gmm8 internal lane — the
// post-integration canonical behavior): lifecycle messages, including the
// refund submission, travel on the bridge's internal lane and no longer
// fail at the quantum-signature gate, so a refund whose GHSA-25c4 gates
// open now COMPLETES: the lock transitions to Refunded. "Gate opened" in
// these tests means: no GHSA-25c4 gate error, proof attached, consumption
// recorded, lock Refunded. Rejections therefore come from the GHSA-25c4
// gates themselves (or, for an already-refunded lock, the only-Failed-
// locks guard), never from the submission step.

import (
	"context"
	"errors"
	"math/big"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quantaureum/qau/types"
)

// qnt06BurnAdapter is a fully controlled ChainAdapter stub for the GHSA-25c4
// refund-path tests. VerifyBurnTransaction, GetTransactionBlockNumber and
// HasSufficientConfirmations are knob-driven so each test can place the burn
// tx at an arbitrary depth (or make the lookup fail) without any RPC.
type qnt06BurnAdapter struct {
	chainID ChainID

	// burnVerified / burnErr control VerifyBurnTransaction.
	burnVerified bool
	burnErr      error

	// blockNumber / blockErr control GetTransactionBlockNumber. blockNumber
	// is the (simulated) inclusion block of the burn tx on this chain.
	blockNumber uint64
	blockErr    error

	// hasConf / confErr control HasSufficientConfirmations.
	hasConf bool
	confErr error

	// call counters (atomic — the concurrency test runs parallel refunds).
	burnCalls  atomic.Int64
	blockCalls atomic.Int64
	confCalls  atomic.Int64
}

func (a *qnt06BurnAdapter) ChainID() ChainID { return a.chainID }

func (a *qnt06BurnAdapter) SubmitMessage(ctx context.Context, msg *BridgeMessage) (string, error) {
	return "", nil
}

func (a *qnt06BurnAdapter) VerifyMessage(ctx context.Context, msg *BridgeMessage) (bool, error) {
	return true, nil
}

func (a *qnt06BurnAdapter) ExecuteMessage(ctx context.Context, msg *BridgeMessage) (bool, error) {
	return true, nil
}

func (a *qnt06BurnAdapter) HasSufficientConfirmations(ctx context.Context, blockNumber uint64) (bool, error) {
	a.confCalls.Add(1)
	return a.hasConf, a.confErr
}

func (a *qnt06BurnAdapter) GetTransactionBlockNumber(ctx context.Context, txHash string) (uint64, error) {
	a.blockCalls.Add(1)
	return a.blockNumber, a.blockErr
}

func (a *qnt06BurnAdapter) GetMessageProof(ctx context.Context, msgID string) ([]byte, error) {
	return nil, nil
}

func (a *qnt06BurnAdapter) WatchEvents(ctx context.Context, callback func(*BridgeMessage) error) error {
	return nil
}

func (a *qnt06BurnAdapter) FetchMerkleRootFromChain(ctx context.Context) (types.Hash, error) {
	return types.Hash{}, nil
}

func (a *qnt06BurnAdapter) VerifyBurnTransaction(ctx context.Context, req *BurnVerificationRequest) (bool, error) {
	a.burnCalls.Add(1)
	return a.burnVerified, a.burnErr
}

// qnt06Setup builds a QuantumBridge + AssetLockManager whose target-chain
// adapter is the supplied stub. The source adapter is a trackingAdapter.
// The refund submission travels the internal lifecycle lane (GHSA-gmm8) and
// completes without validator keys, as documented in the file header.
func qnt06Setup(t *testing.T, target *qnt06BurnAdapter) (*QuantumBridge, *AssetLockManager) {
	t.Helper()
	cfg := DefaultBridgeConfig()
	cfg.ConfirmationsRequired = 0
	b := NewQuantumBridge(cfg).(*QuantumBridge)
	t.Cleanup(func() { b.Stop(context.Background()) })
	b.adapters["source-chain"] = &trackingAdapter{chainID: "source-chain"}
	b.adapters["target-chain"] = target
	alm := NewAssetLockManager(b, types.Address{})

	op := types.Address{0xAA}
	alm.mu.Lock()
	alm.authorizedOperators[op] = true
	alm.mu.Unlock()
	return b, alm
}

// qnt06InsertFailedLock inserts a Failed lock with a Minted failure hint so
// the refund requires a burn proof (BRIDGE-H06 path under test).
func qnt06InsertFailedLock(alm *AssetLockManager, id string, source, target ChainID) *AssetLock {
	alm.mu.Lock()
	defer alm.mu.Unlock()
	lock := &AssetLock{
		ID:           id,
		SourceChain:  source,
		TargetChain:  target,
		AssetType:    AssetTypeQRC20,
		TokenAddress: types.Address{0x11},
		Amount:       big.NewInt(1000),
		Owner:        types.Address{0xAA},
		Recipient:    types.Address{0xBB},
		Status:       LockStatusFailed,
		LockTxHash:   "0xmocktxhash",
		CreatedAt:    time.Now().Unix(),
		LockedAt:     time.Now().Unix(),
		FailedAt:     time.Now().Unix(),
		FailedReason: "burn submit failed: simulated (was Minted)",
	}
	alm.locks[id] = lock
	alm.locksByOwner[lock.Owner] = append(alm.locksByOwner[lock.Owner], id)
	if alm.locksByStatus[LockStatusFailed] == nil {
		alm.locksByStatus[LockStatusFailed] = make(map[string]bool)
	}
	alm.locksByStatus[LockStatusFailed][id] = true
	return lock
}

func qnt06Proof(txHash string) *BurnProof {
	return &BurnProof{
		TxHash:  txHash,
		ChainID: "target-chain",
		Amount:  big.NewInt(1000),
	}
}

// qnt06AssertGateOpened fails the test when the error carries any GHSA-25c4
// gate marker — i.e., the depth/consumption gates must have OPENED.
func qnt06AssertGateOpened(t *testing.T, err error, phase string) {
	t.Helper()
	if err == nil {
		return
	}
	for _, marker := range []string{"GHSA-25c4", "already consumed"} {
		if containsStr(err.Error(), marker) {
			t.Fatalf("%s: refund must pass the GHSA-25c4 gates (gate opened), but got gate error: %v", phase, err)
		}
	}
}

// TestGHSA25c4_OneBurnCannotRefundTwoLocks pins the core consumption fix:
// two distinct Failed locks with the same (chain, amount) cannot both be
// refunded with the same burn tx. The first refund consumes the proof
// globally; the second is rejected fail-closed with the consuming lock
// recorded and NO proof attached to the second lock.
func TestGHSA25c4_OneBurnCannotRefundTwoLocks(t *testing.T) {
	target := &qnt06BurnAdapter{chainID: "target-chain", burnVerified: true, blockNumber: 100, hasConf: true}
	_, alm := qnt06Setup(t, target)

	op := types.Address{0xAA}
	qnt06InsertFailedLock(alm, "qnt06-lock-a", "source-chain", "target-chain")
	qnt06InsertFailedLock(alm, "qnt06-lock-b", "source-chain", "target-chain")

	proof := qnt06Proof("0xqnt06-burn-tx")

	// First refund: gates open, the proof is claimed and attached, and the
	// refund message submits on the internal lifecycle lane (GHSA-gmm8) —
	// the lock completes to Refunded. The consumption was recorded BEFORE
	// the submission, so the completion cannot re-open the gate.
	errA := alm.RefundFailedLockWithBurnProof(context.Background(), "qnt06-lock-a", op, proof)
	qnt06AssertGateOpened(t, errA, "first refund")
	lockA, ok := alm.GetLock("qnt06-lock-a")
	if !ok || lockA.BurnProof == nil {
		t.Fatal("GHSA-25c4: first refund must attach the burn proof after the gates opened")
	}
	if lockA.Status != LockStatusRefunded {
		t.Fatalf("lock A must complete to Refunded when the internal-lane submission succeeds (QNT-04 lane is canonical), got %d", lockA.Status)
	}

	// Second refund, same burn tx, different lock: MUST be rejected as
	// already consumed (one burn justifies exactly one refund) — the claim
	// runs before any submission, so the lane's success on the first refund
	// changes nothing here.
	errB := alm.RefundFailedLockWithBurnProof(context.Background(), "qnt06-lock-b", op, proof)
	if errB == nil {
		t.Fatal("GHSA-25c4: second refund with the same burn tx must be rejected, but succeeded")
	}
	var consumed *BurnProofAlreadyConsumedError
	if !errors.As(errB, &consumed) {
		t.Fatalf("GHSA-25c4: second refund must fail with BurnProofAlreadyConsumedError, got: %v", errB)
	}
	if consumed.ConsumedByLockID != "qnt06-lock-a" {
		t.Fatalf("GHSA-25c4: rejection must record the consuming lock (qnt06-lock-a), got %q", consumed.ConsumedByLockID)
	}
	lockB, ok := alm.GetLock("qnt06-lock-b")
	if !ok {
		t.Fatal("lock B must still exist after the rejected refund")
	}
	if lockB.BurnProof != nil {
		t.Fatal("GHSA-25c4: rejected refund must NOT attach the burn proof to the second lock")
	}
	if lockB.Status != LockStatusFailed {
		t.Fatalf("lock B should remain Failed after rejection, got %d", lockB.Status)
	}
	if owner, exists := alm.burnRegistry.consumedBy("target-chain", proof.TxHash); !exists || owner != "qnt06-lock-a" {
		t.Fatalf("GHSA-25c4: registry must record the burn tx as consumed by qnt06-lock-a, got owner=%q exists=%v", owner, exists)
	}
}

// TestGHSA25c4_CaseVariantTxHashCannotDoubleRefund pins the R1 tx-hash
// normalization fix: the adapters compare hex case-insensitively
// (strings.EqualFold), so the SAME burn tx submitted as 0xAbC... for one
// lock and 0xabc... for another must resolve to ONE registry key — the
// second submission is rejected as already consumed. Also pins that the
// attached proof and the registry entry store the canonical lowercase form,
// and that a same-lock retry with a case variant stays idempotent.
func TestGHSA25c4_CaseVariantTxHashCannotDoubleRefund(t *testing.T) {
	target := &qnt06BurnAdapter{chainID: "target-chain", burnVerified: true, blockNumber: 100, hasConf: true}
	_, alm := qnt06Setup(t, target)

	op := types.Address{0xAA}
	qnt06InsertFailedLock(alm, "qnt06-case-a", "source-chain", "target-chain")
	qnt06InsertFailedLock(alm, "qnt06-case-b", "source-chain", "target-chain")

	// Same burn tx, two case renderings.
	mixed := &BurnProof{TxHash: "0xAbCDEF1234567890", ChainID: "target-chain", Amount: big.NewInt(1000)}
	lower := &BurnProof{TxHash: "0xabcdef1234567890", ChainID: "target-chain", Amount: big.NewInt(1000)}
	canonical := "0xabcdef1234567890"

	// First refund with the mixed-case rendering: gates open.
	errA := alm.RefundFailedLockWithBurnProof(context.Background(), "qnt06-case-a", op, mixed)
	qnt06AssertGateOpened(t, errA, "mixed-case first refund")
	lockA, ok := alm.GetLock("qnt06-case-a")
	if !ok || lockA.BurnProof == nil {
		t.Fatal("GHSA-25c4: first refund must attach the burn proof")
	}
	if lockA.BurnProof.TxHash != canonical {
		t.Fatalf("GHSA-25c4: attached proof must store the canonical lowercase tx hash, got %q", lockA.BurnProof.TxHash)
	}
	if owner, exists := alm.burnRegistry.consumedBy("target-chain", canonical); !exists || owner != "qnt06-case-a" {
		t.Fatalf("GHSA-25c4: registry must record the canonical key for qnt06-case-a, got owner=%q exists=%v", owner, exists)
	}

	// Second lock, lowercase rendering of the SAME tx: must be rejected as
	// already consumed — the case variant must NOT mint a second key.
	errB := alm.RefundFailedLockWithBurnProof(context.Background(), "qnt06-case-b", op, lower)
	if errB == nil {
		t.Fatal("GHSA-25c4: case-variant submission of the same burn tx for another lock must be rejected")
	}
	var consumed *BurnProofAlreadyConsumedError
	if !errors.As(errB, &consumed) {
		t.Fatalf("GHSA-25c4: case-variant second refund must fail with BurnProofAlreadyConsumedError, got: %v", errB)
	}
	if consumed.ConsumedByLockID != "qnt06-case-a" {
		t.Fatalf("GHSA-25c4: rejection must name the first consumer qnt06-case-a, got %q", consumed.ConsumedByLockID)
	}
	lockB, _ := alm.GetLock("qnt06-case-b")
	if lockB.BurnProof != nil {
		t.Fatal("GHSA-25c4: case-variant double refund must not attach the proof to the second lock")
	}

	// Same lock retry with the case variant: idempotent (canonical form
	// matches the attached proof — no swap, no new claim).
	errRetry := alm.RefundFailedLockWithBurnProof(context.Background(), "qnt06-case-a", op, lower)
	qnt06AssertGateOpened(t, errRetry, "case-variant same-lock retry")
	if owner, exists := alm.burnRegistry.consumedBy("target-chain", canonical); !exists || owner != "qnt06-case-a" {
		t.Fatalf("GHSA-25c4: retry must keep the claim with qnt06-case-a, got owner=%q exists=%v", owner, exists)
	}
}

// TestGHSA25c4_InsufficientDepthRejected pins the confirmation-depth gate:
// a burn tx closer to the chain head than the adapter's required depth is
// rejected (reorg exposure), with no claim recorded and no proof attached.
func TestGHSA25c4_InsufficientDepthRejected(t *testing.T) {
	target := &qnt06BurnAdapter{chainID: "target-chain", burnVerified: true, blockNumber: 100, hasConf: false}
	_, alm := qnt06Setup(t, target)

	op := types.Address{0xAA}
	qnt06InsertFailedLock(alm, "qnt06-shallow", "source-chain", "target-chain")

	err := alm.RefundFailedLockWithBurnProof(context.Background(), "qnt06-shallow", op, qnt06Proof("0xqnt06-shallow-burn"))
	if err == nil {
		t.Fatal("GHSA-25c4: refund with insufficient burn confirmations must be rejected")
	}
	if !containsStr(err.Error(), "GHSA-25c4") || !containsStr(err.Error(), "insufficient confirmations") {
		t.Fatalf("GHSA-25c4: rejection must carry the audit tag and reason, got: %v", err)
	}
	if target.blockCalls.Load() == 0 || target.confCalls.Load() == 0 {
		t.Fatal("GHSA-25c4: depth gate was not reached — GetTransactionBlockNumber and HasSufficientConfirmations must both be called")
	}
	lock, _ := alm.GetLock("qnt06-shallow")
	if lock.BurnProof != nil {
		t.Fatal("GHSA-25c4: rejected refund must not attach the burn proof")
	}
	if _, exists := alm.burnRegistry.consumedBy("target-chain", "0xqnt06-shallow-burn"); exists {
		t.Fatal("GHSA-25c4: a depth-rejected burn tx must NOT be recorded as consumed (the operator may retry once the tx deepens)")
	}
}

// TestGHSA25c4_SufficientDepthOpensGateAndConsumes pins the positive depth
// gate: a sufficiently deep burn passes the gate, the proof is attached and
// the burn tx is globally registered as consumed by this lock.
func TestGHSA25c4_SufficientDepthOpensGateAndConsumes(t *testing.T) {
	target := &qnt06BurnAdapter{chainID: "target-chain", burnVerified: true, blockNumber: 100, hasConf: true}
	_, alm := qnt06Setup(t, target)

	op := types.Address{0xAA}
	qnt06InsertFailedLock(alm, "qnt06-deep", "source-chain", "target-chain")

	err := alm.RefundFailedLockWithBurnProof(context.Background(), "qnt06-deep", op, qnt06Proof("0xqnt06-deep-burn"))
	qnt06AssertGateOpened(t, err, "sufficient-depth refund")

	if target.blockCalls.Load() == 0 || target.confCalls.Load() == 0 {
		t.Fatal("GHSA-25c4: depth gate was not reached on the happy path")
	}
	lock, ok := alm.GetLock("qnt06-deep")
	if !ok || lock.BurnProof == nil {
		t.Fatal("GHSA-25c4: sufficiently deep burn must attach the proof")
	}
	if owner, exists := alm.burnRegistry.consumedBy("target-chain", "0xqnt06-deep-burn"); !exists || owner != "qnt06-deep" {
		t.Fatalf("GHSA-25c4: proof must be registered as consumed by qnt06-deep, got owner=%q exists=%v", owner, exists)
	}
}

// TestGHSA25c4_UnknownBlockNumberFailClosed pins UnlockAsset parity: a burn
// tx whose block number cannot be determined (block 0, no error) fails
// closed — "unknown" is never treated as "deep enough".
func TestGHSA25c4_UnknownBlockNumberFailClosed(t *testing.T) {
	target := &qnt06BurnAdapter{chainID: "target-chain", burnVerified: true, blockNumber: 0, hasConf: true}
	_, alm := qnt06Setup(t, target)

	op := types.Address{0xAA}
	qnt06InsertFailedLock(alm, "qnt06-unknown-block", "source-chain", "target-chain")

	err := alm.RefundFailedLockWithBurnProof(context.Background(), "qnt06-unknown-block", op, qnt06Proof("0xqnt06-unknown-burn"))
	if err == nil {
		t.Fatal("GHSA-25c4: unknown burn block number must fail closed")
	}
	if !containsStr(err.Error(), "unknown block number") {
		t.Fatalf("GHSA-25c4: rejection must mention the unknown block number, got: %v", err)
	}
	lock, _ := alm.GetLock("qnt06-unknown-block")
	if lock.BurnProof != nil {
		t.Fatal("GHSA-25c4: rejected refund must not attach the burn proof")
	}
}

// TestGHSA25c4_DepthLookupErrorFailClosed pins fail-closed behavior when the
// block lookup errors (RPC unreachable / tx not confirmed): the refund is
// rejected, nothing recorded.
func TestGHSA25c4_DepthLookupErrorFailClosed(t *testing.T) {
	target := &qnt06BurnAdapter{
		chainID:      "target-chain",
		burnVerified: true,
		blockErr:     errors.New("simulated RPC unreachable"),
		hasConf:      true,
	}
	_, alm := qnt06Setup(t, target)

	op := types.Address{0xAA}
	qnt06InsertFailedLock(alm, "qnt06-lookup-err", "source-chain", "target-chain")

	err := alm.RefundFailedLockWithBurnProof(context.Background(), "qnt06-lookup-err", op, qnt06Proof("0xqnt06-lookup-err-burn"))
	if err == nil {
		t.Fatal("GHSA-25c4: depth lookup error must fail closed")
	}
	if !containsStr(err.Error(), "cannot locate burn tx") || !containsStr(err.Error(), "simulated RPC unreachable") {
		t.Fatalf("GHSA-25c4: rejection must wrap the lookup error, got: %v", err)
	}
	if _, exists := alm.burnRegistry.consumedBy("target-chain", "0xqnt06-lookup-err-burn"); exists {
		t.Fatal("GHSA-25c4: a lookup-failed burn tx must not be recorded as consumed")
	}
}

// TestGHSA25c4_SameProofRetrySameLockIdempotent pins that the consumption
// registry preserves the pre-existing idempotency semantics: retrying the
// SAME lock with the SAME proof after a downstream failure is allowed (the
// claim belongs to that lock), while the proof stays bound.
func TestGHSA25c4_SameProofRetrySameLockIdempotent(t *testing.T) {
	target := &qnt06BurnAdapter{chainID: "target-chain", burnVerified: true, blockNumber: 100, hasConf: true}
	_, alm := qnt06Setup(t, target)

	op := types.Address{0xAA}
	qnt06InsertFailedLock(alm, "qnt06-retry", "source-chain", "target-chain")
	proof := qnt06Proof("0xqnt06-retry-burn")

	err1 := alm.RefundFailedLockWithBurnProof(context.Background(), "qnt06-retry", op, proof)
	qnt06AssertGateOpened(t, err1, "first attempt")

	// Retry the SAME lock with the SAME proof: must NOT be rejected as
	// already consumed (idempotent retry — the claim is held by this lock).
	err2 := alm.RefundFailedLockWithBurnProof(context.Background(), "qnt06-retry", op, proof)
	qnt06AssertGateOpened(t, err2, "same-lock retry")

	lock, _ := alm.GetLock("qnt06-retry")
	if lock.BurnProof == nil || lock.BurnProof.TxHash != proof.TxHash {
		t.Fatal("GHSA-25c4: proof must stay attached across idempotent retries")
	}
	if owner, exists := alm.burnRegistry.consumedBy("target-chain", proof.TxHash); !exists || owner != "qnt06-retry" {
		t.Fatalf("GHSA-25c4: claim must stay with qnt06-retry, got owner=%q exists=%v", owner, exists)
	}
}

// TestGHSA25c4_ConcurrentRefundsElectExactlyOneWinner pins the concurrency
// contract: many parallel refunds of DIFFERENT locks competing for the same
// burn tx elect exactly one winner; every loser gets the already-consumed
// rejection with no proof attached.
func TestGHSA25c4_ConcurrentRefundsElectExactlyOneWinner(t *testing.T) {
	const numLocks = 10
	target := &qnt06BurnAdapter{chainID: "target-chain", burnVerified: true, blockNumber: 100, hasConf: true}
	_, alm := qnt06Setup(t, target)

	op := types.Address{0xAA}
	ids := make([]string, numLocks)
	for i := range ids {
		ids[i] = "qnt06-race-" + string(rune('a'+i))
		qnt06InsertFailedLock(alm, ids[i], "source-chain", "target-chain")
	}

	proof := qnt06Proof("0xqnt06-race-burn")
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make([]error, numLocks)
	for i := 0; i < numLocks; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start // maximize contention: all refunds released together
			errs[idx] = alm.RefundFailedLockWithBurnProof(context.Background(), ids[idx], op, proof)
		}(i)
	}
	close(start)
	wg.Wait()

	// Exactly one lock may carry the attached proof (the claim winner).
	attached := 0
	winner := ""
	for _, id := range ids {
		lock, _ := alm.GetLock(id)
		if lock.BurnProof != nil {
			attached++
			winner = id
		}
	}
	if attached != 1 {
		t.Fatalf("GHSA-25c4: exactly one lock may consume the burn tx, got %d attached", attached)
	}
	if owner, exists := alm.burnRegistry.consumedBy("target-chain", proof.TxHash); !exists || owner != winner {
		t.Fatalf("GHSA-25c4: registry owner (%q, exists=%v) must match the proof-attached lock %q", owner, exists, winner)
	}
	// Exactly one refund may complete: the claim winner submits on the
	// internal lifecycle lane (GHSA-gmm8) and its lock becomes Refunded;
	// every loser is rejected with the already-consumed error and stays
	// Failed with no proof attached (the claim runs before any submission).
	completed := 0
	rejected := 0
	for i, err := range errs {
		lock, _ := alm.GetLock(ids[i])
		if err == nil {
			completed++
			if lock.Status != LockStatusRefunded {
				t.Fatalf("GHSA-25c4: the winning refund of %s must leave the lock Refunded, got %d", ids[i], lock.Status)
			}
			if lock.BurnProof == nil {
				t.Fatalf("GHSA-25c4: the winning refund of %s must attach the burn proof", ids[i])
			}
			continue
		}
		var consumed *BurnProofAlreadyConsumedError
		if !errors.As(err, &consumed) {
			t.Fatalf("GHSA-25c4: losing refund of %s must fail with BurnProofAlreadyConsumedError, got: %v", ids[i], err)
		}
		rejected++
		if consumed.ConsumedByLockID != winner {
			t.Fatalf("GHSA-25c4: loser rejection must name the winner %q, got %q", winner, consumed.ConsumedByLockID)
		}
		if lock.Status != LockStatusFailed {
			t.Fatalf("GHSA-25c4: rejected refund of %s must leave the lock Failed, got %d", ids[i], lock.Status)
		}
		if lock.BurnProof != nil {
			t.Fatalf("GHSA-25c4: rejected refund of %s must not attach the burn proof", ids[i])
		}
	}
	if completed != 1 {
		t.Fatalf("GHSA-25c4: exactly one refund may complete (one burn justifies one refund), got %d", completed)
	}
	if rejected != numLocks-1 {
		t.Fatalf("GHSA-25c4: expected %d already-consumed rejections, got %d", numLocks-1, rejected)
	}
	// Belt and braces over the whole set: exactly one lock Refunded.
	refundedCount := 0
	for _, id := range ids {
		lock, _ := alm.GetLock(id)
		if lock.Status == LockStatusRefunded {
			refundedCount++
		}
	}
	if refundedCount != 1 {
		t.Fatalf("GHSA-25c4: exactly one lock may be Refunded, got %d", refundedCount)
	}
}

// TestGHSA25c4_ConsumptionSurvivesRestart pins the persistence semantics:
// a claim written through the BoltMessageStore is hydrated by a fresh
// AssetLockManager over the same store file, so the same burn tx cannot be
// reused for another lock after a restart.
func TestGHSA25c4_ConsumptionSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	dbPath := dir + "/qnt06-bridge.bbolt"

	newStack := func() (*QuantumBridge, *AssetLockManager, *BoltMessageStore, *qnt06BurnAdapter) {
		store, err := NewBoltMessageStore(dbPath)
		if err != nil {
			t.Fatalf("open bolt store: %v", err)
		}
		cfg := DefaultBridgeConfig()
		cfg.ConfirmationsRequired = 0
		b := NewQuantumBridge(cfg).(*QuantumBridge)
		b.SetStore(store)
		target := &qnt06BurnAdapter{chainID: "target-chain", burnVerified: true, blockNumber: 100, hasConf: true}
		b.adapters["source-chain"] = &trackingAdapter{chainID: "source-chain"}
		b.adapters["target-chain"] = target
		alm := NewAssetLockManager(b, types.Address{})
		op := types.Address{0xAA}
		alm.mu.Lock()
		alm.authorizedOperators[op] = true
		alm.mu.Unlock()
		return b, alm, store, target
	}

	proof := qnt06Proof("0xqnt06-restart-burn")

	// Process 1: claim the burn tx for lock 1.
	b1, alm1, store1, _ := newStack()
	qnt06InsertFailedLock(alm1, "qnt06-restart-1", "source-chain", "target-chain")
	err1 := alm1.RefundFailedLockWithBurnProof(context.Background(), "qnt06-restart-1", types.Address{0xAA}, proof)
	qnt06AssertGateOpened(t, err1, "pre-restart refund")
	if owner, exists := alm1.burnRegistry.consumedBy("target-chain", proof.TxHash); !exists || owner != "qnt06-restart-1" {
		t.Fatalf("GHSA-25c4: pre-restart claim missing (owner=%q exists=%v)", owner, exists)
	}
	// Simulate the restart: stop the bridge and release the bbolt file lock
	// (QuantumBridge.Stop does not close the injected store — the owner is
	// responsible for that) so the second stack can open the same file.
	b1.Stop(context.Background())
	if err := store1.Close(); err != nil {
		t.Fatalf("close store 1: %v", err)
	}

	// Process 2 (post-restart): fresh bridge + manager over the same file.
	// A FRESH lock with the same (chain, amount) is present (e.g., recreated
	// after lock persistence lands); the same burn tx must stay consumed.
	b2, alm2, store2, _ := newStack()
	t.Cleanup(func() { store2.Close() })
	defer b2.Stop(context.Background())
	qnt06InsertFailedLock(alm2, "qnt06-restart-2", "source-chain", "target-chain")

	err2 := alm2.RefundFailedLockWithBurnProof(context.Background(), "qnt06-restart-2", types.Address{0xAA}, proof)
	if err2 == nil {
		t.Fatal("GHSA-25c4: burn tx consumed before the restart must stay consumed after it")
	}
	var consumed *BurnProofAlreadyConsumedError
	if !errors.As(err2, &consumed) {
		t.Fatalf("GHSA-25c4: post-restart reuse must fail with BurnProofAlreadyConsumedError, got: %v", err2)
	}
	if consumed.ConsumedByLockID != "qnt06-restart-1" {
		t.Fatalf("GHSA-25c4: hydrated claim must name the pre-restart consumer, got %q", consumed.ConsumedByLockID)
	}
	lock2, _ := alm2.GetLock("qnt06-restart-2")
	if lock2.BurnProof != nil {
		t.Fatal("GHSA-25c4: post-restart reuse must not attach the proof")
	}
}

// TestGHSA25c4_SwappedProofNotClaimed pins the claim ordering: a proof
// presented in a rejected proof-swapping attempt (different proof on a lock
// that already has one) must NOT be recorded as consumed — it remains
// available for its rightful lock.
func TestGHSA25c4_SwappedProofNotClaimed(t *testing.T) {
	target := &qnt06BurnAdapter{chainID: "target-chain", burnVerified: true, blockNumber: 100, hasConf: true}
	_, alm := qnt06Setup(t, target)

	op := types.Address{0xAA}
	qnt06InsertFailedLock(alm, "qnt06-swap", "source-chain", "target-chain")
	first := qnt06Proof("0xqnt06-swap-burn-1")

	// First refund: gates open, the proof is claimed and attached, and the
	// refund completes on the internal lifecycle lane (GHSA-gmm8) — the
	// lock transitions to Refunded.
	err1 := alm.RefundFailedLockWithBurnProof(context.Background(), "qnt06-swap", op, first)
	qnt06AssertGateOpened(t, err1, "first refund")

	// Swapping attempt: DIFFERENT burn tx on the same lock. The lock is now
	// Refunded, so the attempt is rejected by the only-Failed-locks guard —
	// a strictly stronger bar than the attached-proof mismatch check (which
	// still guards Failed locks carrying a proof from an earlier, submission-
	// failed attempt; see TestBRIDGE_H06_DifferentBurnProofOnRetryRejected).
	// Either way, the swapped proof must NOT be claimed.
	swapped := qnt06Proof("0xqnt06-swap-burn-2")
	err2 := alm.RefundFailedLockWithBurnProof(context.Background(), "qnt06-swap", op, swapped)
	if err2 == nil {
		t.Fatal("BRIDGE-H06: refunding a lock that already completed must be rejected")
	}
	if containsStr(err2.Error(), "GHSA-25c4") {
		t.Fatalf("BRIDGE-H06: rejection must come from the lock-state guard before any gate claim, got: %v", err2)
	}
	if _, exists := alm.burnRegistry.consumedBy("target-chain", swapped.TxHash); exists {
		t.Fatal("GHSA-25c4: a swap-rejected proof must NOT be recorded as consumed — it stays available for its rightful lock")
	}
	// The refunded lock keeps its original proof; no swap occurred.
	lockSwapped, _ := alm.GetLock("qnt06-swap")
	if lockSwapped.Status != LockStatusRefunded {
		t.Fatalf("GHSA-25c4: the refunded lock must stay Refunded after the swap attempt, got %d", lockSwapped.Status)
	}
	if lockSwapped.BurnProof == nil || lockSwapped.BurnProof.TxHash != first.TxHash {
		t.Fatal("GHSA-25c4: the refunded lock must keep its original burn proof (no swap)")
	}

	// The unclaimed swapped burn tx remains usable by another lock.
	qnt06InsertFailedLock(alm, "qnt06-swap-other", "source-chain", "target-chain")
	err3 := alm.RefundFailedLockWithBurnProof(context.Background(), "qnt06-swap-other", op, swapped)
	qnt06AssertGateOpened(t, err3, "rightful lock uses the swap-rejected proof")
	lockOther, _ := alm.GetLock("qnt06-swap-other")
	if lockOther.BurnProof == nil || lockOther.BurnProof.TxHash != swapped.TxHash {
		t.Fatal("GHSA-25c4: the rightful lock must be able to consume the proof the swap attempt could not claim")
	}
}

// TestGHSA25c4_ClaimRejectsPipeInChainID pins the R1 aliasing defense: the
// persisted key joins chainID and txHash with "|", so a chain ID containing
// that separator could alias (chain="a|b", tx="c") with (chain="a",
// tx="b|c"). The claim rejects such chain IDs fail-closed at the
// key-construction point.
func TestGHSA25c4_ClaimRejectsPipeInChainID(t *testing.T) {
	target := &qnt06BurnAdapter{chainID: "target-chain", burnVerified: true, blockNumber: 100, hasConf: true}
	_, alm := qnt06Setup(t, target)

	err := alm.burnRegistry.claim("evil|chain", "0xqnt06-pipe-tx", "qnt06-pipe-lock", time.Now())
	if err == nil {
		t.Fatal("GHSA-25c4: claim with a '|' inside the chain ID must be rejected (key-aliasing defense)")
	}
	if !containsStr(err.Error(), "key separator") {
		t.Fatalf("GHSA-25c4: rejection must mention the key separator, got: %v", err)
	}
	if _, exists := alm.burnRegistry.consumedBy("evil|chain", "0xqnt06-pipe-tx"); exists {
		t.Fatal("GHSA-25c4: a rejected claim must not be recorded")
	}
}

// qnt06BrokenStore is a MessageStore whose burn-proof consumption extension
// always fails to persist (simulated disk failure). Everything else is
// memory-only defaults.
type qnt06BrokenStore struct{}

func (s *qnt06BrokenStore) SaveMessage(ctx context.Context, msg *BridgeMessage) error { return nil }
func (s *qnt06BrokenStore) LoadMessage(ctx context.Context, id string) (*BridgeMessage, error) {
	return nil, ErrMessageNotFound
}
func (s *qnt06BrokenStore) LoadMessagesByStatus(ctx context.Context, status BridgeMessageStatus) ([]*BridgeMessage, error) {
	return nil, nil
}
func (s *qnt06BrokenStore) UpdateMessageStatus(ctx context.Context, id string, oldStatus, newStatus BridgeMessageStatus) error {
	return nil
}
func (s *qnt06BrokenStore) SaveHighestUsedNonce(ctx context.Context, sourceChain, sourceAddress string, nonce uint64) error {
	return nil
}
func (s *qnt06BrokenStore) LoadAllHighestUsedNonces(ctx context.Context) (map[NonceKey]uint64, error) {
	return map[NonceKey]uint64{}, nil
}
func (s *qnt06BrokenStore) SaveConsumedBurnProof(key ConsumedBurnProofKey, entry burnProofConsumptionEntry) error {
	return errors.New("simulated disk failure")
}
func (s *qnt06BrokenStore) LoadConsumedBurnProofs() (map[ConsumedBurnProofKey]burnProofConsumptionEntry, error) {
	return map[ConsumedBurnProofKey]burnProofConsumptionEntry{}, nil
}

// TestGHSA25c4_PersistFailureFailsClosed pins that a burn-proof claim whose
// persistence write fails rejects the refund and records nothing: neither
// the in-memory registry nor the store may show a consumption, so no lock
// gets a half-recorded advantage and the operator retries cleanly.
func TestGHSA25c4_PersistFailureFailsClosed(t *testing.T) {
	cfg := DefaultBridgeConfig()
	cfg.ConfirmationsRequired = 0
	b := NewQuantumBridge(cfg).(*QuantumBridge)
	t.Cleanup(func() { b.Stop(context.Background()) })
	b.SetStore(&qnt06BrokenStore{})
	target := &qnt06BurnAdapter{chainID: "target-chain", burnVerified: true, blockNumber: 100, hasConf: true}
	b.adapters["source-chain"] = &trackingAdapter{chainID: "source-chain"}
	b.adapters["target-chain"] = target
	alm := NewAssetLockManager(b, types.Address{})
	op := types.Address{0xAA}
	alm.mu.Lock()
	alm.authorizedOperators[op] = true
	alm.mu.Unlock()

	qnt06InsertFailedLock(alm, "qnt06-persist-fail", "source-chain", "target-chain")

	err := alm.RefundFailedLockWithBurnProof(context.Background(), "qnt06-persist-fail", op, qnt06Proof("0xqnt06-persist-fail-burn"))
	if err == nil {
		t.Fatal("GHSA-25c4: refund must be rejected when the consumption claim cannot be persisted")
	}
	if !containsStr(err.Error(), "failed to persist burn-proof consumption") {
		t.Fatalf("GHSA-25c4: rejection must mention the persistence failure, got: %v", err)
	}
	lock, _ := alm.GetLock("qnt06-persist-fail")
	if lock.BurnProof != nil {
		t.Fatal("GHSA-25c4: failed claim must not attach the proof to the lock")
	}
	if _, exists := alm.burnRegistry.consumedBy("target-chain", "0xqnt06-persist-fail-burn"); exists {
		t.Fatal("GHSA-25c4: failed claim must not record an in-memory consumption")
	}
}
