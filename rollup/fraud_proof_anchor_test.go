// Quantaureum Node source, version 1.0.0.
package rollup

// Regression tests for GHSA-r8g5-68x8-4fgq.
//
// verifyInvalidBatchFraud used to verify a challenge purely by re-simulating
// the batch's own (possibly tampered) transactions. A sequencer that tampers
// with a transaction's Value after BuildBatch produces a SELF-CONSISTENT
// batch — the tampered txs replay exactly to the recorded PostStateRoot — so
// the challenge was wrongly rejected and the value-tampered batch finalized.
//
// The fix binds the batch's local data to its L1 anchor commitment:
//   - the batch hash is recomputed from the batch's OWN transaction
//     CONTENTS (ComputeTxContentHash, ignoring the stored tx.Hash) and
//     compared against the anchored BatchHash;
//   - the recorded PostStateRoot is compared against the anchored one;
//   - a missing anchor record fails closed (the batch is treated as
//     fraudulent and cannot finalize);
//   - an honest, properly anchored batch still rejects bogus challenges.
//
// R1 re-review finding F2 (2026-12-14) extended the same
// anchor binding to the StateTransition route: verifyStateTransitionFraud
// locates the offending transaction by CONTENT hash within the LOCAL stored
// batch, so a tampered stored batch made the lookup miss and the challenge
// was wrongly rejected — the batch could finalize via the StateTransition
// path. The second half of this file pins the mirrored triple validation for
// that route.
//
// These tests pin that behavior.

import (
	"math/big"
	"testing"
	"time"

	"github.com/quantaureum/qau/types"
)

// setupAnchorFraudFixture builds a funded state, batch manager and fraud
// prover wired for invalid-batch verification, plus an in-memory L1 anchor
// already injected into the prover. Returns the pieces plus the genesis
// pre-root of the funded account.
func setupAnchorFraudFixture(t *testing.T) (*StateManager, *BatchManager, *FraudProver, L1Anchor, types.Address, types.Hash) {
	t.Helper()

	cfg := DefaultRollupConfig()
	from := types.Address{10}

	sm := NewStateManager(cfg)
	sm.getOrCreateAccount(from)
	sm.accountStates[from].Balance = new(big.Int).SetInt64(1_000_000)
	pre0 := sm.computeStateRoot()

	bm := NewBatchManager(cfg, pre0)
	fp := NewFraudProver(cfg, sm)
	fp.SetBatchLookup(bm)
	bm.SetFraudProver(fp)
	fp.SetRequireSignatureVerifier(false)

	anchor := NewMemoryL1Anchor(10)
	fp.SetAnchorLookup(anchor)

	return sm, bm, fp, anchor, from, pre0
}

// newInvalidBatchProof builds an invalid-batch challenge quoting the roots
// the (possibly tampered) batch recorded.
func newInvalidBatchProof(batchIndex uint64, preRoot, postRoot types.Hash) *FraudProof {
	return &FraudProof{
		Type:          FraudProofTypeInvalidBatch,
		BatchIndex:    batchIndex,
		Challenger:    types.Address{99},
		PreStateRoot:  preRoot,
		PostStateRoot: postRoot,
		ChallengerSig: []byte{0x01},
		Timestamp:     time.Now().Unix(),
	}
}

// TestVerifyInvalidBatchFraud_ValueTamperedBatchWithAnchor_Accepted is the
// GHSA-r8g5-68x8-4fgq regression test. The sequencer tampers with a
// transaction's Value AFTER BuildBatch (tx.Hash stays stale), replays the
// tampered batch to a self-consistent PostStateRoot, submits and anchors it
// with the BuildBatch-time BatchHash. The simulation-only verifier accepted
// this batch because its own tampered txs replay to the recorded root. The
// fixed verifier recomputes the batch hash from the tx CONTENTS, sees it
// diverge from the anchored commitment, and confirms the fraud.
func TestVerifyInvalidBatchFraud_ValueTamperedBatchWithAnchor_Accepted(t *testing.T) {
	sm, bm, fp, anchor, from, pre0 := setupAnchorFraudFixture(t)
	to := types.Address{20}

	t1 := &RollupTransaction{
		Nonce:    0,
		GasPrice: 1,
		GasLimit: 21000,
		Value:    big.NewInt(500),
		From:     from,
		To:       &to,
	}
	if err := bm.AddTransaction(t1); err != nil {
		t.Fatalf("AddTransaction: %v", err)
	}
	batch0, err := bm.BuildBatch()
	if err != nil {
		t.Fatalf("BuildBatch: %v", err)
	}

	// The attack: mutate the stored tx after BuildBatch. tx.Hash was set at
	// AddTransaction and is now stale relative to the tampered content.
	batch0.Transactions[0].Value = big.NewInt(499_999)

	// The tampered batch is self-consistent: its stored txs replay to the
	// root the sequencer records and submits.
	tamperedPostRoot, _, err := sm.ProcessBatch(batch0.Index, pre0, batch0.Transactions)
	if err != nil {
		t.Fatalf("ProcessBatch: %v", err)
	}
	if err := bm.SubmitBatch(batch0.Index, tamperedPostRoot, types.Hash{}); err != nil {
		t.Fatalf("SubmitBatch: %v", err)
	}

	// The sequencer anchors the batch. batch.BatchHash was computed at
	// BuildBatch from the PRE-tamper tx.Hash values, so the L1 commitment
	// pins the original content. The anchored txData is irrelevant for the
	// hash binding (the verifier compares hashes, not calldata).
	if _, err := anchor.AnchorBatch(batch0.BatchHash, tamperedPostRoot, nil); err != nil {
		t.Fatalf("AnchorBatch: %v", err)
	}

	proof := newInvalidBatchProof(batch0.Index, pre0, tamperedPostRoot)
	if err := fp.SubmitFraudProof(proof); err != nil {
		t.Fatalf("value-tampered batch must be challengeable, SubmitFraudProof rejected it: %v", err)
	}

	// The confirmed fraud lets the challenger block finalization.
	if err := bm.ChallengeBatch(batch0.Index); err != nil {
		t.Fatalf("ChallengeBatch: %v", err)
	}
	got, err := bm.GetBatch(batch0.Index)
	if err != nil {
		t.Fatalf("GetBatch: %v", err)
	}
	if got.Status != BatchStatusChallenged {
		t.Fatalf("expected batch status Challenged (%d), got %d", BatchStatusChallenged, got.Status)
	}
}

// TestVerifyInvalidBatchFraud_HonestBatchWithAnchor_Rejected keeps the honest
// challenger path working: an untampered, properly anchored batch must
// REJECT a bogus invalid-batch challenge (the anchor checks pass and the
// batch's transactions replay to the recorded root).
func TestVerifyInvalidBatchFraud_HonestBatchWithAnchor_Rejected(t *testing.T) {
	sm, bm, fp, anchor, from, pre0 := setupAnchorFraudFixture(t)
	to := types.Address{20}

	t1 := &RollupTransaction{
		Nonce:    0,
		GasPrice: 1,
		GasLimit: 21000,
		Value:    big.NewInt(500),
		From:     from,
		To:       &to,
	}
	if err := bm.AddTransaction(t1); err != nil {
		t.Fatalf("AddTransaction: %v", err)
	}
	batch0, err := bm.BuildBatch()
	if err != nil {
		t.Fatalf("BuildBatch: %v", err)
	}

	honestPostRoot, _, err := sm.ProcessBatch(batch0.Index, pre0, batch0.Transactions)
	if err != nil {
		t.Fatalf("ProcessBatch: %v", err)
	}
	if err := bm.SubmitBatch(batch0.Index, honestPostRoot, types.Hash{}); err != nil {
		t.Fatalf("SubmitBatch: %v", err)
	}
	if _, err := anchor.AnchorBatch(batch0.BatchHash, honestPostRoot, serializeBatchTxData(batch0.Transactions)); err != nil {
		t.Fatalf("AnchorBatch: %v", err)
	}

	// Bogus challenge: the batch is honest, so the prover must reject it.
	proof := newInvalidBatchProof(batch0.Index, pre0, honestPostRoot)
	err = fp.SubmitFraudProof(proof)
	if err == nil {
		t.Fatal("bogus challenge against an honest anchored batch must be rejected")
	}
	if err != ErrFraudProofInvalid {
		t.Fatalf("expected ErrFraudProofInvalid, got: %v", err)
	}
}

// TestVerifyInvalidBatchFraud_MissingAnchorRecord_FailsClosed pins the
// fail-closed behavior: when anchor access is configured but the batch has no
// L1 commitment record, the challenge is treated as valid (the batch becomes
// un-finalizable) instead of being silently accepted. An un-anchored batch
// has nothing external vouching for its contents.
func TestVerifyInvalidBatchFraud_MissingAnchorRecord_FailsClosed(t *testing.T) {
	sm, bm, fp, _, from, pre0 := setupAnchorFraudFixture(t)
	to := types.Address{20}

	t1 := &RollupTransaction{
		Nonce:    0,
		GasPrice: 1,
		GasLimit: 21000,
		Value:    big.NewInt(500),
		From:     from,
		To:       &to,
	}
	if err := bm.AddTransaction(t1); err != nil {
		t.Fatalf("AddTransaction: %v", err)
	}
	batch0, err := bm.BuildBatch()
	if err != nil {
		t.Fatalf("BuildBatch: %v", err)
	}

	postRoot, _, err := sm.ProcessBatch(batch0.Index, pre0, batch0.Transactions)
	if err != nil {
		t.Fatalf("ProcessBatch: %v", err)
	}
	if err := bm.SubmitBatch(batch0.Index, postRoot, types.Hash{}); err != nil {
		t.Fatalf("SubmitBatch: %v", err)
	}
	// NOTE: deliberately NO AnchorBatch call — the batch has no L1 commitment.

	// Even a self-consistent un-anchored batch must fail closed.
	proof := newInvalidBatchProof(batch0.Index, pre0, postRoot)
	if err := fp.SubmitFraudProof(proof); err != nil {
		t.Fatalf("un-anchored batch must fail closed (challenge accepted), got rejection: %v", err)
	}
	if err := bm.ChallengeBatch(batch0.Index); err != nil {
		t.Fatalf("ChallengeBatch: %v", err)
	}
}

// TestRollupEngine_SetL1Anchor_PropagatesToFraudProver verifies the injection
// path: configuring the engine's L1 anchor also gives the engine's fraud
// prover anchor access, so production nodes get the GHSA-r8g5-68x8-4fgq
// verification without extra wiring.
func TestRollupEngine_SetL1Anchor_PropagatesToFraudProver(t *testing.T) {
	engine, err := NewRollupEngine(DefaultRollupConfig())
	if err != nil {
		t.Fatalf("NewRollupEngine: %v", err)
	}

	anchor := NewMemoryL1Anchor(10)
	engine.SetL1Anchor(anchor)

	fp := engine.GetFraudProver()
	if fp == nil {
		t.Fatal("engine fraud prover is nil")
	}
	if fp.anchorLookup == nil {
		t.Fatal("SetL1Anchor must propagate anchor access to the fraud prover")
	}

	// The propagated lookup must resolve records from the engine's anchor.
	h := types.Hash{0xAA}
	if _, err := anchor.AnchorBatch(h, types.Hash{0xBB}, nil); err != nil {
		t.Fatalf("AnchorBatch: %v", err)
	}
	if _, ok := fp.anchorLookup.GetAnchor(h); !ok {
		t.Fatal("prover anchor lookup must read the engine's anchor records")
	}
}

// --- R1-F2: the same anchor binding for the StateTransition route ---

// newStateTransitionProof builds a state-transition challenge quoting the
// roots the (possibly tampered) batch recorded and pointing at the offending
// transaction by content.
func newStateTransitionProof(batchIndex uint64, preRoot, postRoot types.Hash, invalidTx *RollupTransaction) *FraudProof {
	return &FraudProof{
		Type:          FraudProofTypeStateTransition,
		BatchIndex:    batchIndex,
		Challenger:    types.Address{99},
		PreStateRoot:  preRoot,
		PostStateRoot: postRoot,
		InvalidTx:     invalidTx,
		ChallengerSig: []byte{0x01},
		Timestamp:     time.Now().Unix(),
	}
}

// TestVerifyStateTransitionFraud_TamperedStoredBatchWithAnchor_Accepted is the
// R1-F2 regression test. verifyStateTransitionFraud locates the offending
// transaction by CONTENT hash within the LOCAL stored batch, so a sequencer
// that tampers with a stored transaction after anchoring made the lookup miss
// and this route wrongly rejected the challenge — the tampered batch could
// finalize via the StateTransition path. With the anchor binding (mirroring
// verifyInvalidBatchFraud) the verifier recomputes the batch hash from the
// stored tx CONTENTS, sees it diverge from the anchored commitment, and
// confirms the fraud.
func TestVerifyStateTransitionFraud_TamperedStoredBatchWithAnchor_Accepted(t *testing.T) {
	sm, bm, fp, anchor, from, pre0 := setupAnchorFraudFixture(t)
	to := types.Address{20}

	t1 := &RollupTransaction{
		Nonce:    0,
		GasPrice: 1,
		GasLimit: 21000,
		Value:    big.NewInt(500),
		From:     from,
		To:       &to,
	}
	if err := bm.AddTransaction(t1); err != nil {
		t.Fatalf("AddTransaction: %v", err)
	}
	batch0, err := bm.BuildBatch()
	if err != nil {
		t.Fatalf("BuildBatch: %v", err)
	}

	// The challenger reconstructs the offending tx from the anchored
	// ORIGINAL content (e.g. L1 calldata), before the sequencer tampers
	// with the stored copy.
	original := rpcShapedTxCopy(t1)

	// The attack: mutate the stored tx after BuildBatch (same tamper as the
	// invalid-batch route's regression test). tx.Hash stays stale.
	batch0.Transactions[0].Value = big.NewInt(499_999)

	// The tampered batch is self-consistent: its stored txs replay to the
	// root the sequencer records and submits.
	tamperedPostRoot, _, err := sm.ProcessBatch(batch0.Index, pre0, batch0.Transactions)
	if err != nil {
		t.Fatalf("ProcessBatch: %v", err)
	}
	if err := bm.SubmitBatch(batch0.Index, tamperedPostRoot, types.Hash{}); err != nil {
		t.Fatalf("SubmitBatch: %v", err)
	}

	// The sequencer anchors the BuildBatch-time BatchHash; the commitment
	// pins the pre-tamper content. The anchored txData is irrelevant for
	// the hash binding (the verifier compares hashes, not calldata).
	if _, err := anchor.AnchorBatch(batch0.BatchHash, tamperedPostRoot, nil); err != nil {
		t.Fatalf("AnchorBatch: %v", err)
	}

	proof := newStateTransitionProof(batch0.Index, pre0, tamperedPostRoot, original)
	if err := fp.SubmitFraudProof(proof); err != nil {
		t.Fatalf("StateTransition challenge against a tampered stored batch must succeed, got rejection: %v", err)
	}

	// The confirmed fraud lets the challenger block finalization.
	if err := bm.ChallengeBatch(batch0.Index); err != nil {
		t.Fatalf("ChallengeBatch: %v", err)
	}
	got, err := bm.GetBatch(batch0.Index)
	if err != nil {
		t.Fatalf("GetBatch: %v", err)
	}
	if got.Status != BatchStatusChallenged {
		t.Fatalf("expected batch status Challenged (%d), got %d", BatchStatusChallenged, got.Status)
	}
}

// TestVerifyStateTransitionFraud_HonestBatchWithAnchor_Rejected keeps the
// honest challenger path working: an untampered, properly anchored batch must
// REJECT a bogus state-transition challenge (the anchor checks pass and the
// offending tx re-simulates to the recorded root).
func TestVerifyStateTransitionFraud_HonestBatchWithAnchor_Rejected(t *testing.T) {
	sm, bm, fp, anchor, from, pre0 := setupAnchorFraudFixture(t)
	to := types.Address{20}

	t1 := &RollupTransaction{
		Nonce:    0,
		GasPrice: 1,
		GasLimit: 21000,
		Value:    big.NewInt(500),
		From:     from,
		To:       &to,
	}
	if err := bm.AddTransaction(t1); err != nil {
		t.Fatalf("AddTransaction: %v", err)
	}
	batch0, err := bm.BuildBatch()
	if err != nil {
		t.Fatalf("BuildBatch: %v", err)
	}

	honestPostRoot, _, err := sm.ProcessBatch(batch0.Index, pre0, batch0.Transactions)
	if err != nil {
		t.Fatalf("ProcessBatch: %v", err)
	}
	if err := bm.SubmitBatch(batch0.Index, honestPostRoot, types.Hash{}); err != nil {
		t.Fatalf("SubmitBatch: %v", err)
	}
	if _, err := anchor.AnchorBatch(batch0.BatchHash, honestPostRoot, serializeBatchTxData(batch0.Transactions)); err != nil {
		t.Fatalf("AnchorBatch: %v", err)
	}

	// Bogus challenge: the batch is honest, so the prover must reject it.
	proof := newStateTransitionProof(batch0.Index, pre0, honestPostRoot, rpcShapedTxCopy(t1))
	err = fp.SubmitFraudProof(proof)
	if err == nil {
		t.Fatal("bogus state-transition challenge against an honest anchored batch must be rejected")
	}
	if err != ErrFraudProofInvalid {
		t.Fatalf("expected ErrFraudProofInvalid, got: %v", err)
	}
}

// TestVerifyStateTransitionFraud_MissingAnchorRecord_FailsClosed pins the
// fail-closed behavior for the state-transition route: when anchor access is
// configured but the batch has no L1 commitment record, the challenge is
// treated as valid (the batch becomes un-finalizable) instead of being
// silently accepted. An un-anchored batch has nothing external vouching for
// its contents.
func TestVerifyStateTransitionFraud_MissingAnchorRecord_FailsClosed(t *testing.T) {
	sm, bm, fp, _, from, pre0 := setupAnchorFraudFixture(t)
	to := types.Address{20}

	t1 := &RollupTransaction{
		Nonce:    0,
		GasPrice: 1,
		GasLimit: 21000,
		Value:    big.NewInt(500),
		From:     from,
		To:       &to,
	}
	if err := bm.AddTransaction(t1); err != nil {
		t.Fatalf("AddTransaction: %v", err)
	}
	batch0, err := bm.BuildBatch()
	if err != nil {
		t.Fatalf("BuildBatch: %v", err)
	}

	postRoot, _, err := sm.ProcessBatch(batch0.Index, pre0, batch0.Transactions)
	if err != nil {
		t.Fatalf("ProcessBatch: %v", err)
	}
	if err := bm.SubmitBatch(batch0.Index, postRoot, types.Hash{}); err != nil {
		t.Fatalf("SubmitBatch: %v", err)
	}
	// NOTE: deliberately NO AnchorBatch call — the batch has no L1 commitment.

	// Even a self-consistent un-anchored batch must fail closed.
	proof := newStateTransitionProof(batch0.Index, pre0, postRoot, rpcShapedTxCopy(t1))
	if err := fp.SubmitFraudProof(proof); err != nil {
		t.Fatalf("un-anchored batch must fail closed (challenge accepted), got rejection: %v", err)
	}
	if err := bm.ChallengeBatch(batch0.Index); err != nil {
		t.Fatalf("ChallengeBatch: %v", err)
	}
}

// --- R1-F5: per-field tamper variants on the invalid-batch route ---

// TestVerifyInvalidBatchFraud_TimestampTamperedAfterAnchor_Accepted pins the
// batch-hash recompute against a batch-LEVEL field: Timestamp is hashed into
// the batch commitment (Index || PrevStateRoot || Timestamp || txHashes) but
// is not part of any transaction, so tampering with it after anchoring leaves
// the stored txs and the recorded roots untouched. The legacy simulation-only
// verifier would accept such a batch (its txs still replay to the recorded
// PostStateRoot); the recomputed content hash diverges from the anchored
// BatchHash and the challenge is confirmed.
func TestVerifyInvalidBatchFraud_TimestampTamperedAfterAnchor_Accepted(t *testing.T) {
	sm, bm, fp, anchor, from, pre0 := setupAnchorFraudFixture(t)
	to := types.Address{20}

	t1 := &RollupTransaction{
		Nonce:    0,
		GasPrice: 1,
		GasLimit: 21000,
		Value:    big.NewInt(500),
		From:     from,
		To:       &to,
	}
	if err := bm.AddTransaction(t1); err != nil {
		t.Fatalf("AddTransaction: %v", err)
	}
	batch0, err := bm.BuildBatch()
	if err != nil {
		t.Fatalf("BuildBatch: %v", err)
	}

	postRoot, _, err := sm.ProcessBatch(batch0.Index, pre0, batch0.Transactions)
	if err != nil {
		t.Fatalf("ProcessBatch: %v", err)
	}
	if err := bm.SubmitBatch(batch0.Index, postRoot, types.Hash{}); err != nil {
		t.Fatalf("SubmitBatch: %v", err)
	}
	// The commitment pins the BuildBatch-time batch hash, which covers the
	// original Timestamp. The anchored txData is irrelevant for the hash
	// binding (the verifier compares hashes, not calldata).
	if _, err := anchor.AnchorBatch(batch0.BatchHash, postRoot, nil); err != nil {
		t.Fatalf("AnchorBatch: %v", err)
	}

	// The attack: rewrite the batch Timestamp AFTER the L1 commitment. The
	// stored tx contents and both recorded roots stay honest and
	// self-consistent; only the commitment no longer matches the local batch.
	batch0.Timestamp += 12345

	proof := newInvalidBatchProof(batch0.Index, pre0, postRoot)
	if err := fp.SubmitFraudProof(proof); err != nil {
		t.Fatalf("timestamp-tampered batch must be challengeable, SubmitFraudProof rejected it: %v", err)
	}

	// The confirmed fraud lets the challenger block finalization.
	if err := bm.ChallengeBatch(batch0.Index); err != nil {
		t.Fatalf("ChallengeBatch: %v", err)
	}
	got, err := bm.GetBatch(batch0.Index)
	if err != nil {
		t.Fatalf("GetBatch: %v", err)
	}
	if got.Status != BatchStatusChallenged {
		t.Fatalf("expected batch status Challenged (%d), got %d", BatchStatusChallenged, got.Status)
	}
}

// TestVerifyInvalidBatchFraud_RecordedPostRootTamperedWithAnchor_Accepted pins
// the recorded-vs-anchored PostStateRoot comparison in isolation: the batch
// hash layout does NOT cover PostStateRoot, so tampering with ONLY the
// recorded post-root (after anchoring) leaves the recomputed content hash
// equal to the anchored BatchHash. The legacy simulation path would also
// confirm this fraud (honest txs replay to the true root, not the forged
// recorded root); with the anchor wired the confirmation happens earlier
// and purely via the recorded-vs-anchored comparison before any simulation.
func TestVerifyInvalidBatchFraud_RecordedPostRootTamperedWithAnchor_Accepted(t *testing.T) {
	sm, bm, fp, anchor, from, pre0 := setupAnchorFraudFixture(t)
	to := types.Address{20}

	t1 := &RollupTransaction{
		Nonce:    0,
		GasPrice: 1,
		GasLimit: 21000,
		Value:    big.NewInt(500),
		From:     from,
		To:       &to,
	}
	if err := bm.AddTransaction(t1); err != nil {
		t.Fatalf("AddTransaction: %v", err)
	}
	batch0, err := bm.BuildBatch()
	if err != nil {
		t.Fatalf("BuildBatch: %v", err)
	}

	postRoot, _, err := sm.ProcessBatch(batch0.Index, pre0, batch0.Transactions)
	if err != nil {
		t.Fatalf("ProcessBatch: %v", err)
	}
	if err := bm.SubmitBatch(batch0.Index, postRoot, types.Hash{}); err != nil {
		t.Fatalf("SubmitBatch: %v", err)
	}
	if _, err := anchor.AnchorBatch(batch0.BatchHash, postRoot, nil); err != nil {
		t.Fatalf("AnchorBatch: %v", err)
	}

	// The attack: rewrite ONLY the recorded post-root after anchoring (tx
	// contents and the pre-root stay honest). The challenger quotes the
	// tampered recorded root, so the R36-P0-03 root binding and the content
	// hash check both pass and the divergence is caught by the
	// recorded-vs-anchored post-root comparison alone.
	fakeRoot := types.Hash{0xDE, 0xAD, 0xBE, 0xEF}
	batch0.PostStateRoot = fakeRoot

	proof := newInvalidBatchProof(batch0.Index, pre0, fakeRoot)
	if err := fp.SubmitFraudProof(proof); err != nil {
		t.Fatalf("post-root-tampered batch must be challengeable, SubmitFraudProof rejected it: %v", err)
	}

	// The confirmed fraud lets the challenger block finalization.
	if err := bm.ChallengeBatch(batch0.Index); err != nil {
		t.Fatalf("ChallengeBatch: %v", err)
	}
	got, err := bm.GetBatch(batch0.Index)
	if err != nil {
		t.Fatalf("GetBatch: %v", err)
	}
	if got.Status != BatchStatusChallenged {
		t.Fatalf("expected batch status Challenged (%d), got %d", BatchStatusChallenged, got.Status)
	}
}
