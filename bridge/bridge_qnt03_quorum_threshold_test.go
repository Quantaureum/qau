// Quantaureum Node source, version 1.0.0.
package bridge

// Regression tests for GHSA-fxqx-j8qg-vjfp (QNT-03, Dirga report): the
// bridge SignatureAggregator threshold was frozen at the startup validator
// count. Epoch validator-set syncs updated only the ValidatorSet, so after
// an expansion the old (too-low) quorum threshold remained in force — down
// to single-signature authorization when the set grew from N=1 — and after
// a shrink quorum became unreachable (bridge bricked).
//
// The fix makes the aggregator derive its quorum threshold from the live
// ValidatorSet on every quorum decision (single source of truth). These
// tests pin that behavior across expansion, shrinkage, unchanged-set
// refreshes, in-flight messages, and concurrent sync/quorum traffic.

import (
	"math/big"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quantaureum/qau/types"
)

// qnt03BFTThreshold mirrors the BFT quorum formula used by the validator
// refresh path (node.RefreshBridgeValidators / node.initBridge):
// ceil(2/3 * N) = (2*N + 2) / 3. The tests assert the aggregator tracks
// exactly this value — no independent constant is introduced here.
func qnt03BFTThreshold(n int) int {
	t := (2*n + 2) / 3
	if t < 1 {
		t = 1
	}
	return t
}

// qnt03Validators builds n distinct BridgeValidators (addresses 1..n).
func qnt03Validators(n int) []*BridgeValidator {
	vals := make([]*BridgeValidator, 0, n)
	for i := 0; i < n; i++ {
		vals = append(vals, &BridgeValidator{
			Address:   types.Address{byte(i + 1)},
			PublicKey: []byte{byte(i + 1)},
			Stake:     big.NewInt(1000),
			Active:    true,
		})
	}
	return vals
}

// qnt03SeedSet adds the given validators to the network's ValidatorSet,
// mirroring the startup injection path (node.initBridge).
func qnt03SeedSet(t *testing.T, vs *ValidatorSet, vals []*BridgeValidator) {
	t.Helper()
	for i, v := range vals {
		if err := vs.AddValidator(v); err != nil {
			t.Fatalf("AddValidator[%d]: %v", i, err)
		}
	}
}

// TestQNT03_ExpansionOldQuorumRejected covers acceptance criterion ①:
// startup with N=3 (threshold 2), then an epoch sync expands the set to
// N=100. The old 2-signature (and any minority) snapshot must no longer
// satisfy quorum; the aggregator must require qnt03BFTThreshold(100) = 67
// signatures, and reaching that count restores executability.
func TestQNT03_ExpansionOldQuorumRejected(t *testing.T) {
	vn := mustNewValidatorNetwork(t, 2, nil, &mockVerifier{allowAll: true}, "governance")
	sa := vn.GetSignatureAggregator()
	vs := vn.GetValidatorSet()

	initial := qnt03Validators(3)
	qnt03SeedSet(t, vs, initial)

	const msgID = "qnt03-expand"
	msgHash := []byte("qnt03-expand-hash")
	// Old-era quorum: 2 of 3 signatures meet the startup threshold 2.
	for i := 0; i < 2; i++ {
		if err := sa.AddSignature(msgID, msgHash, initial[i].Address, []byte{byte(i + 1)}); err != nil {
			t.Fatalf("AddSignature[%d]: %v", i, err)
		}
	}
	if !sa.HasQuorumForHash(msgID, msgHash) {
		t.Fatal("pre-sync: 2 signatures should meet the startup threshold 2")
	}

	// Epoch sync expands the set 3 -> 100 (refresh-path parity).
	expanded := qnt03Validators(100)
	wantThreshold := qnt03BFTThreshold(100) // 67
	result := vs.SyncFromQPOS(expanded, wantThreshold)
	if result.Threshold != wantThreshold {
		t.Fatalf("SyncFromQPOS threshold = %d, want %d", result.Threshold, wantThreshold)
	}
	if got := vs.GetThreshold(); got != wantThreshold {
		t.Fatalf("validator set threshold = %d, want %d", got, wantThreshold)
	}
	if got := sa.Threshold(); got != wantThreshold {
		t.Fatalf("aggregator threshold = %d, want %d (must track ValidatorSet)", got, wantThreshold)
	}

	// The old 2-signature snapshot must no longer satisfy quorum.
	if sa.HasQuorumForHash(msgID, msgHash) {
		t.Fatalf("post-expansion: 2 signatures must NOT meet threshold %d (GHSA-fxqx-j8qg-vjfp)", wantThreshold)
	}
	if sa.HasQuorum(msgID) {
		t.Fatal("post-expansion: HasQuorum must be false for a 2-signature snapshot")
	}
	if _, err := sa.GetAggregatedSignatureForHash(msgID, msgHash); err == nil {
		t.Fatal("post-expansion: GetAggregatedSignatureForHash must fail below the new threshold")
	}
	if _, err := sa.GetAggregatedSignature(msgID); err == nil {
		t.Fatal("post-expansion: GetAggregatedSignature must fail below the new threshold")
	}

	// Single-signature authorization stays impossible on the expanded set.
	const singleID = "qnt03-single"
	singleHash := []byte("qnt03-single-hash")
	if err := sa.AddSignature(singleID, singleHash, expanded[0].Address, []byte{1}); err != nil {
		t.Fatalf("AddSignature single: %v", err)
	}
	if sa.HasQuorumForHash(singleID, singleHash) {
		t.Fatal("single signature must never authorize on an expanded set")
	}

	// Reaching the new threshold restores executability: add 65 more
	// distinct new-set signatures (67 total).
	for i := 2; i < wantThreshold; i++ {
		if err := sa.AddSignature(msgID, msgHash, expanded[i].Address, []byte{byte(i + 1)}); err != nil {
			t.Fatalf("AddSignature[%d]: %v", i, err)
		}
	}
	if !sa.HasQuorumForHash(msgID, msgHash) {
		t.Fatalf("post-expansion: %d signatures should meet the new threshold", wantThreshold)
	}
	if _, err := sa.GetAggregatedSignatureForHash(msgID, msgHash); err != nil {
		t.Fatalf("GetAggregatedSignatureForHash at the new threshold: %v", err)
	}
}

// TestQNT03_SingleValidatorStartNoSingleSig covers the advisory's N=1
// scenario: a node that boots with N=1 (refresh path computes threshold 1)
// must never authorize a bridge message with a single signature — the BFT
// floor of 2 applies — and the threshold must follow later expansion.
func TestQNT03_SingleValidatorStartNoSingleSig(t *testing.T) {
	vn := mustNewValidatorNetwork(t, 1, nil, &mockVerifier{allowAll: true}, "governance")
	sa := vn.GetSignatureAggregator()
	vs := vn.GetValidatorSet()

	if got := sa.Threshold(); got != 2 {
		t.Fatalf("aggregator threshold at N=1 start = %d, want 2 (BFT floor)", got)
	}

	only := qnt03Validators(1)
	qnt03SeedSet(t, vs, only)

	msgHash := []byte("qnt03-n1-hash")
	if err := sa.AddSignature("qnt03-n1", msgHash, only[0].Address, []byte{1}); err != nil {
		t.Fatalf("AddSignature: %v", err)
	}
	if sa.HasQuorumForHash("qnt03-n1", msgHash) {
		t.Fatal("single signature must not authorize bridge messages (N=1 startup)")
	}

	// Expand 1 -> 4: threshold must become ceil(2*4/3) = 3.
	expanded := qnt03Validators(4)
	if result := vs.SyncFromQPOS(expanded, qnt03BFTThreshold(4)); result.Threshold != 3 {
		t.Fatalf("SyncFromQPOS threshold = %d, want 3", result.Threshold)
	}
	if got := sa.Threshold(); got != 3 {
		t.Fatalf("aggregator threshold after expansion = %d, want 3", got)
	}
	if sa.HasQuorumForHash("qnt03-n1", msgHash) {
		t.Fatal("stale single signature must not authorize after expansion")
	}
	// Three additional distinct signatures meet the new threshold
	// (address 1 already contributed the startup signature).
	for i := 1; i <= 3; i++ {
		if err := sa.AddSignature("qnt03-n1", msgHash, expanded[i].Address, []byte{byte(i + 1)}); err != nil {
			t.Fatalf("AddSignature[%d]: %v", i, err)
		}
	}
	if !sa.HasQuorumForHash("qnt03-n1", msgHash) {
		t.Fatal("4 distinct signatures should meet the expanded threshold 3")
	}
}

// TestQNT03_ShrinkKeepsBridgeReachable covers acceptance criterion ②:
// shrinking the validator set must lower the quorum threshold accordingly
// (the bridge must not brick), and in-flight signatures stay valid (no
// dead zone).
func TestQNT03_ShrinkKeepsBridgeReachable(t *testing.T) {
	vn := mustNewValidatorNetwork(t, 3, nil, &mockVerifier{allowAll: true}, "governance")
	sa := vn.GetSignatureAggregator()
	vs := vn.GetValidatorSet()

	initial := qnt03Validators(4)
	qnt03SeedSet(t, vs, initial)

	// In-flight message signed by 3 of 4 (startup threshold 3).
	const msgID = "qnt03-shrink"
	msgHash := []byte("qnt03-shrink-hash")
	for i := 0; i < 3; i++ {
		if err := sa.AddSignature(msgID, msgHash, initial[i].Address, []byte{byte(i + 1)}); err != nil {
			t.Fatalf("AddSignature[%d]: %v", i, err)
		}
	}
	if !sa.HasQuorumForHash(msgID, msgHash) {
		t.Fatal("pre-sync: 3 signatures should meet threshold 3")
	}

	// A second message with only 2 signatures — below the old threshold.
	const lowID = "qnt03-shrink-low"
	lowHash := []byte("qnt03-shrink-low-hash")
	for i := 0; i < 2; i++ {
		if err := sa.AddSignature(lowID, lowHash, initial[i].Address, []byte{byte(i + 1)}); err != nil {
			t.Fatalf("AddSignature low[%d]: %v", i, err)
		}
	}
	if sa.HasQuorumForHash(lowID, lowHash) {
		t.Fatal("pre-sync: 2 signatures must not meet threshold 3")
	}

	// Epoch sync shrinks the set 4 -> 2 (validators 1 and 2 remain).
	remaining := initial[:2]
	result := vs.SyncFromQPOS(remaining, qnt03BFTThreshold(2))
	if result.Threshold != 2 {
		t.Fatalf("SyncFromQPOS threshold = %d, want 2", result.Threshold)
	}
	if result.Deactivated != 2 {
		t.Fatalf("SyncFromQPOS deactivated = %d, want 2", result.Deactivated)
	}
	if got := sa.Threshold(); got != 2 {
		t.Fatalf("aggregator threshold after shrink = %d, want 2", got)
	}

	// The in-flight message stays executable: it holds 3 signatures but
	// only the 2 from validators remaining Active after the shrink count
	// toward quorum (R1-P2 active-member filtering), and 2 >= threshold 2
	// — no dead zone.
	if !sa.HasQuorumForHash(msgID, msgHash) {
		t.Fatal("post-shrink: in-flight message must remain executable (2 active-member signatures meet threshold 2)")
	}
	// The 2-signature message now meets the lowered threshold — the
	// bridge stays reachable with the honest remaining set.
	if !sa.HasQuorumForHash(lowID, lowHash) {
		t.Fatal("post-shrink: 2 signatures should meet threshold 2 (bridge reachable)")
	}
	if _, err := sa.GetAggregatedSignatureForHash(lowID, lowHash); err != nil {
		t.Fatalf("post-shrink: aggregation at lowered threshold failed: %v", err)
	}
}

// TestQNT03_NoDriftOnUnchangedSet covers acceptance criterion ③: repeated
// refreshes with the same validator set and threshold must not move the
// quorum threshold or disturb accumulated signatures.
func TestQNT03_NoDriftOnUnchangedSet(t *testing.T) {
	vn := mustNewValidatorNetwork(t, 3, nil, &mockVerifier{allowAll: true}, "governance")
	sa := vn.GetSignatureAggregator()
	vs := vn.GetValidatorSet()

	initial := qnt03Validators(4)
	qnt03SeedSet(t, vs, initial)

	const msgID = "qnt03-drift"
	msgHash := []byte("qnt03-drift-hash")
	for i := 0; i < 2; i++ {
		if err := sa.AddSignature(msgID, msgHash, initial[i].Address, []byte{byte(i + 1)}); err != nil {
			t.Fatalf("AddSignature[%d]: %v", i, err)
		}
	}

	for round := 0; round < 3; round++ {
		result := vs.SyncFromQPOS(initial, qnt03BFTThreshold(4))
		if result.Threshold != 3 {
			t.Fatalf("round %d: SyncFromQPOS threshold = %d, want 3", round, result.Threshold)
		}
		if result.Added != 0 || result.Updated != 0 || result.Deactivated != 0 {
			t.Fatalf("round %d: unchanged set produced drift: %+v", round, result)
		}
		if got := sa.Threshold(); got != 3 {
			t.Fatalf("round %d: aggregator threshold = %d, want 3", round, got)
		}
		if got := sa.GetSignatureCount(msgID); got != 2 {
			t.Fatalf("round %d: signature count = %d, want 2 (must not reset or grow)", round, got)
		}
		if sa.HasQuorumForHash(msgID, msgHash) {
			t.Fatalf("round %d: 2 signatures must not meet threshold 3", round)
		}
	}

	// The message remains completable after the repeated refreshes.
	if err := sa.AddSignature(msgID, msgHash, initial[2].Address, []byte{3}); err != nil {
		t.Fatalf("AddSignature[2]: %v", err)
	}
	if !sa.HasQuorumForHash(msgID, msgHash) {
		t.Fatal("3 signatures should meet threshold 3 after unchanged refreshes")
	}
}

// TestQNT03_InFlightNoDeadZone covers acceptance criterion ④: messages
// below the threshold keep their accumulated signatures across a
// threshold switch and can always be completed under the new threshold —
// there is no state where a message satisfies neither the old nor the new
// quorum, and no accumulated state is lost by the switch.
func TestQNT03_InFlightNoDeadZone(t *testing.T) {
	vn := mustNewValidatorNetwork(t, 2, nil, &mockVerifier{allowAll: true}, "governance")
	sa := vn.GetSignatureAggregator()
	vs := vn.GetValidatorSet()

	initial := qnt03Validators(3)
	qnt03SeedSet(t, vs, initial)

	// msgA: below the startup threshold (1 of 2).
	const msgA = "qnt03-inflight-a"
	hashA := []byte("qnt03-inflight-a-hash")
	if err := sa.AddSignature(msgA, hashA, initial[0].Address, []byte{1}); err != nil {
		t.Fatalf("AddSignature A: %v", err)
	}
	// msgB: exactly at the startup threshold (2 of 2, executable).
	const msgB = "qnt03-inflight-b"
	hashB := []byte("qnt03-inflight-b-hash")
	for i := 0; i < 2; i++ {
		if err := sa.AddSignature(msgB, hashB, initial[i].Address, []byte{byte(i + 1)}); err != nil {
			t.Fatalf("AddSignature B[%d]: %v", i, err)
		}
	}
	if !sa.HasQuorumForHash(msgB, hashB) {
		t.Fatal("pre-sync: msgB should meet the startup threshold 2")
	}

	// Epoch sync expands 3 -> 6: threshold becomes ceil(2*6/3) = 4.
	expanded := qnt03Validators(6)
	if result := vs.SyncFromQPOS(expanded, qnt03BFTThreshold(6)); result.Threshold != 4 {
		t.Fatalf("SyncFromQPOS threshold = %d, want 4", result.Threshold)
	}
	if got := sa.Threshold(); got != 4 {
		t.Fatalf("aggregator threshold after expansion = %d, want 4", got)
	}

	// No accumulated state is lost by the switch.
	if got := sa.GetSignatureCount(msgA); got != 1 {
		t.Fatalf("post-sync: msgA signature count = %d, want 1 (no reset/loss)", got)
	}
	if got := sa.GetSignatureCount(msgB); got != 2 {
		t.Fatalf("post-sync: msgB signature count = %d, want 2 (no reset/loss)", got)
	}
	// msgB no longer passes on its own (2 < 4) but is NOT in a dead zone:
	// it can be completed by adding new-set signatures.
	if sa.HasQuorumForHash(msgB, hashB) {
		t.Fatal("post-sync: msgB must require the expanded threshold 4")
	}
	for i := 2; i < 4; i++ {
		if err := sa.AddSignature(msgB, hashB, expanded[i].Address, []byte{byte(i + 1)}); err != nil {
			t.Fatalf("AddSignature B[%d]: %v", i, err)
		}
	}
	if !sa.HasQuorumForHash(msgB, hashB) {
		t.Fatal("post-sync: msgB should reach quorum after accumulating 4 signatures")
	}
	// msgA likewise remains completable under the new threshold.
	for i := 1; i < 4; i++ {
		if err := sa.AddSignature(msgA, hashA, expanded[i].Address, []byte{byte(i + 1)}); err != nil {
			t.Fatalf("AddSignature A[%d]: %v", i, err)
		}
	}
	if !sa.HasQuorumForHash(msgA, hashA) {
		t.Fatal("post-sync: msgA should reach quorum after accumulating 4 signatures")
	}
}

// TestQNT03_ConcurrentSyncVsQuorum covers acceptance criterion ⑤:
// concurrent epoch syncs against quorum checks must not panic, deadlock,
// or report quorum below the lowest synced threshold.
//
// Limitation: this host has no gcc, so CGO_ENABLED=1 is unavailable and
// `go test -race` cannot run locally. This pressure test is a
// deadlock/torn-state smoke test, NOT a substitute for the race detector;
// the authoritative TSan run belongs to the CI Linux pipeline.
//
// Sound invariants under concurrency (signature counts are monotone, and
// every synced threshold is >= floorThreshold = 3):
//  1. If HasQuorumForHash returns true at t1, then count(t1) >= 3; a
//     count sampled later lower-bounds count(t1), so observing
//     GetSignatureCount < floorThreshold after a true quorum check is a
//     violation (catches threshold underflow / torn threshold reads).
//  2. Bounded completion time (no lock-order deadlock between sa.mu and
//     vs.mu — the aggregator always takes sa.mu before vs.mu and the
//     ValidatorSet never calls back into the aggregator).
//  3. After writers quiesce, the threshold and quorum decisions match the
//     last synced configuration exactly.
func TestQNT03_ConcurrentSyncVsQuorum(t *testing.T) {
	vn := mustNewValidatorNetwork(t, 2, nil, &mockVerifier{allowAll: true}, "governance")
	vs := vn.GetValidatorSet()
	sa := vn.GetSignatureAggregator()

	const totalValidators = 8
	all := qnt03Validators(totalValidators)
	qnt03SeedSet(t, vs, all)

	// In-flight message signed by 3 validators — above the smaller synced
	// threshold (3) and below the larger one (6).
	const msgID = "qnt03-race"
	msgHash := []byte("qnt03-race-hash")
	for i := 0; i < 3; i++ {
		if err := sa.AddSignature(msgID, msgHash, all[i].Address, []byte{byte(i + 1)}); err != nil {
			t.Fatalf("AddSignature[%d]: %v", i, err)
		}
	}

	// Synced configurations: 4-validator subset (threshold 3) and the
	// full 8-validator set (threshold 6).
	subset := all[:4]
	full := all
	thresholdSubset := qnt03BFTThreshold(4) // 3
	thresholdFull := qnt03BFTThreshold(8)   // 6
	floorThreshold := thresholdSubset       // min of the two synced thresholds

	const syncRounds = 200
	const readRounds = 2000
	const readerCount = 4

	var wg sync.WaitGroup
	var violations atomic.Int32

	// Writer: alternates the synced configuration (epoch expansions and
	// shrinkages, mirroring RefreshBridgeValidators at epoch boundaries).
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < syncRounds; i++ {
			if i%2 == 0 {
				vs.SyncFromQPOS(subset, thresholdSubset)
			} else {
				vs.SyncFromQPOS(full, thresholdFull)
			}
		}
	}()

	// Readers: hammer the quorum paths while the set flips.
	for r := 0; r < readerCount; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < readRounds; i++ {
				if sa.HasQuorumForHash(msgID, msgHash) {
					if sa.GetSignatureCount(msgID) < floorThreshold {
						violations.Add(1)
					}
				}
				_ = sa.Threshold()
				_ = sa.HasQuorum(msgID)
				_, _ = sa.GetAggregatedSignatureForHash(msgID, msgHash)
			}
		}()
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("concurrent sync/quorum traffic did not settle within 30s (possible deadlock)")
	}
	if n := violations.Load(); n != 0 {
		t.Fatalf("quorum-below-floor violations observed: %d", n)
	}

	// Final consistency after quiescing: re-sync to the full set and
	// verify threshold and quorum decisions match exactly.
	vs.SyncFromQPOS(full, thresholdFull)
	if got := sa.Threshold(); got != thresholdFull {
		t.Fatalf("final aggregator threshold = %d, want %d", got, thresholdFull)
	}
	if got := sa.GetSignatureCount(msgID); got != 3 {
		t.Fatalf("final signature count = %d, want 3 (no loss under concurrency)", got)
	}
	if sa.HasQuorumForHash(msgID, msgHash) {
		t.Fatalf("final: 3 signatures must not meet threshold %d", thresholdFull)
	}
	vs.SyncFromQPOS(subset, thresholdSubset)
	if got := sa.Threshold(); got != thresholdSubset {
		t.Fatalf("final aggregator threshold (subset) = %d, want %d", got, thresholdSubset)
	}
	if !sa.HasQuorumForHash(msgID, msgHash) {
		t.Fatalf("final: 3 signatures should meet threshold %d", thresholdSubset)
	}
}

// TestQNT03_FallbackThresholdWithoutSet: an aggregator constructed without
// a ValidatorSet keeps the (clamped) constructor threshold — the fallback
// for standalone/test mode without membership tracking.
func TestQNT03_FallbackThresholdWithoutSet(t *testing.T) {
	sa := mustNewSignatureAggregator(t, 3, &mockVerifier{allowAll: true}, nil)
	if got := sa.Threshold(); got != 3 {
		t.Fatalf("fallback threshold = %d, want 3", got)
	}
	saClamped := mustNewSignatureAggregator(t, 1, &mockVerifier{allowAll: true}, nil)
	if got := saClamped.Threshold(); got != 2 {
		t.Fatalf("fallback threshold below floor = %d, want 2 (clamped)", got)
	}
}

// TestQNT03_R2_StaleInactiveSignaturesNotCounted is the R1-P2 regression:
// after a shrink, signatures left behind by DEACTIVATED validators must
// not count toward the lowered threshold. Counterexample shape from the
// review: N_old=12 (T_old=8) shrinks to N_new=6 (T_new=4); 3 stale
// (deactivated) signatures + 1 new-set signature = 4 = T_new must be
// REJECTED, while the same message completed by 4 Active-member
// signatures must pass (proving the filter is not over-rejecting).
func TestQNT03_R2_StaleInactiveSignaturesNotCounted(t *testing.T) {
	vn := mustNewValidatorNetwork(t, 8, nil, &mockVerifier{allowAll: true}, "governance")
	sa := vn.GetSignatureAggregator()
	vs := vn.GetValidatorSet()

	all := qnt03Validators(12)
	qnt03SeedSet(t, vs, all)

	const msgID = "qnt03-r2-stale"
	msgHash := []byte("qnt03-r2-stale-hash")
	// Three soon-to-be-deactivated validators sign below T_old=8.
	for i := 0; i < 3; i++ {
		if err := sa.AddSignature(msgID, msgHash, all[i].Address, []byte{byte(i + 1)}); err != nil {
			t.Fatalf("AddSignature[%d]: %v", i, err)
		}
	}
	if sa.HasQuorumForHash(msgID, msgHash) {
		t.Fatal("pre-sync: 3 signatures must not meet threshold 8")
	}

	// Epoch sync shrinks 12 -> 6 (validators at addresses 4..9 remain;
	// addresses 1..3 and 10..12 are deactivated, their signatures stay
	// stored but must lose quorum credit).
	remaining := all[3:9]
	result := vs.SyncFromQPOS(remaining, qnt03BFTThreshold(6))
	if result.Threshold != 4 {
		t.Fatalf("SyncFromQPOS threshold = %d, want 4", result.Threshold)
	}
	if result.Deactivated != 6 {
		t.Fatalf("SyncFromQPOS deactivated = %d, want 6", result.Deactivated)
	}
	if got := sa.Threshold(); got != 4 {
		t.Fatalf("aggregator threshold after shrink = %d, want 4", got)
	}

	// One new-set (corrupted) validator signs: raw count reaches T_new=4,
	// but only 1 signer is Active — quorum must be REJECTED.
	if err := sa.AddSignature(msgID, msgHash, all[3].Address, []byte{4}); err != nil {
		t.Fatalf("AddSignature new-set: %v", err)
	}
	if got := sa.GetSignatureCount(msgID); got != 4 {
		t.Fatalf("raw signature count = %d, want 4 (stale signatures remain stored)", got)
	}
	if sa.HasQuorumForHash(msgID, msgHash) {
		t.Fatal("R1-P2: 3 deactivated-member + 1 active signature must NOT meet threshold 4")
	}
	if sa.HasQuorum(msgID) {
		t.Fatal("R1-P2: HasQuorum must be false for a 1-active-signer message")
	}
	if _, err := sa.GetAggregatedSignatureForHash(msgID, msgHash); err == nil {
		t.Fatal("R1-P2: GetAggregatedSignatureForHash must fail below the active-member quorum")
	}
	if _, err := sa.GetAggregatedSignature(msgID); err == nil {
		t.Fatal("R1-P2: GetAggregatedSignature must fail below the active-member quorum")
	}

	// Replacing the stale weight with Active-member signatures completes
	// the message: 4 Active signers meet T_new=4 (not over-rejecting).
	for i := 4; i < 7; i++ {
		if err := sa.AddSignature(msgID, msgHash, all[i].Address, []byte{byte(i + 1)}); err != nil {
			t.Fatalf("AddSignature active[%d]: %v", i, err)
		}
	}
	if !sa.HasQuorumForHash(msgID, msgHash) {
		t.Fatal("4 Active-member signatures should meet threshold 4")
	}
	agg, err := sa.GetAggregatedSignatureForHash(msgID, msgHash)
	if err != nil {
		t.Fatalf("GetAggregatedSignatureForHash at active-member quorum: %v", err)
	}
	if len(agg) == 0 {
		t.Fatal("aggregated signature must not be empty")
	}
}

// TestQNT03_R2_FallbackQuorumWithoutSet pins the nil-set fallback quorum
// behavior (acceptance ④ of the R1-P2 round): without membership tracking
// there is no Active filtering, and the clamped BFT floor of 2 governs —
// 1 signature rejected, 2 signatures accepted.
func TestQNT03_R2_FallbackQuorumWithoutSet(t *testing.T) {
	sa := mustNewSignatureAggregator(t, 2, &mockVerifier{allowAll: true}, nil)
	if got := sa.Threshold(); got != 2 {
		t.Fatalf("fallback threshold = %d, want 2 (clamped floor)", got)
	}

	const msgID = "qnt03-r2-fallback"
	msgHash := []byte("qnt03-r2-fallback-hash")
	if err := sa.AddSignature(msgID, msgHash, types.Address{1}, []byte{1}); err != nil {
		t.Fatalf("AddSignature[1]: %v", err)
	}
	if sa.HasQuorumForHash(msgID, msgHash) {
		t.Fatal("1 signature must not meet the clamped floor threshold 2")
	}
	if sa.HasQuorum(msgID) {
		t.Fatal("HasQuorum: 1 signature must not meet the clamped floor threshold 2")
	}
	if _, err := sa.GetAggregatedSignatureForHash(msgID, msgHash); err == nil {
		t.Fatal("GetAggregatedSignatureForHash must fail with 1 signature")
	}

	if err := sa.AddSignature(msgID, msgHash, types.Address{2}, []byte{2}); err != nil {
		t.Fatalf("AddSignature[2]: %v", err)
	}
	if !sa.HasQuorumForHash(msgID, msgHash) {
		t.Fatal("2 signatures should meet the fallback threshold 2")
	}
	if _, err := sa.GetAggregatedSignatureForHash(msgID, msgHash); err != nil {
		t.Fatalf("GetAggregatedSignatureForHash at fallback quorum: %v", err)
	}
}

// TestQNT03_R3_HeartbeatDeactivationExcludedFromQuorum is the R2-F2
// regression: heartbeat-driven deactivation (checkValidatorHealth) must
// immediately exclude the deactivated member's stored signatures from
// the quorum count, without touching the threshold, and the message must
// remain completable by remaining active members (not over-rejecting).
func TestQNT03_R3_HeartbeatDeactivationExcludedFromQuorum(t *testing.T) {
	vn := mustNewValidatorNetwork(t, 2, nil, &mockVerifier{allowAll: true}, "governance")
	sa := vn.GetSignatureAggregator()
	vs := vn.GetValidatorSet()

	vals := qnt03Validators(3)
	qnt03SeedSet(t, vs, vals)

	const msgID = "qnt03-r3-heartbeat"
	msgHash := []byte("qnt03-r3-heartbeat-hash")
	for i := 0; i < 2; i++ {
		if err := sa.AddSignature(msgID, msgHash, vals[i].Address, []byte{byte(i + 1)}); err != nil {
			t.Fatalf("AddSignature[%d]: %v", i, err)
		}
	}
	if !sa.HasQuorumForHash(msgID, msgHash) {
		t.Fatal("pre-heartbeat: 2 active-member signatures should meet threshold 2")
	}

	// Simulate heartbeat staleness for vals[0] and run the health check.
	vn.mu.Lock()
	vals[0].LastSeen = time.Now().Unix() - 301
	vn.mu.Unlock()
	vn.checkValidatorHealth()

	v, ok := vs.GetValidator(vals[0].Address)
	if !ok || v.Active {
		t.Fatal("heartbeat must deactivate the stale validator")
	}
	if v.MissedCount != 1 {
		t.Fatalf("MissedCount = %d, want 1", v.MissedCount)
	}

	// The deactivated member's stored signature loses quorum credit
	// immediately (intersection counting over Active members).
	if sa.HasQuorumForHash(msgID, msgHash) {
		t.Fatal("R2-F2: deactivated member's signature must not count toward quorum")
	}
	if got := sa.Threshold(); got != 2 {
		t.Fatalf("threshold = %d, want 2 (heartbeat must not move the threshold)", got)
	}

	// Remaining active member + fresh signature from another active
	// member complete the message (not over-rejecting).
	if err := sa.AddSignature(msgID, msgHash, vals[2].Address, []byte{3}); err != nil {
		t.Fatalf("AddSignature[2]: %v", err)
	}
	if !sa.HasQuorumForHash(msgID, msgHash) {
		t.Fatal("2 active-member signatures should meet threshold 2 after heartbeat")
	}
}

// TestQNT03_R3_HeartbeatVsQuorumConcurrent is the R2-F2 concurrency
// pressure test: heartbeat deactivation (DeactivateStale under vs.mu) and
// epoch re-activation (SyncFromQPOS) run concurrently with quorum readers
// (HasQuorumForHash / Threshold / ActiveQuorumState).
//
// Limitation: this host has no gcc, so `go test -race` cannot run locally
// (CGO unavailable). This test is a deadlock/torn-state smoke test, NOT a
// substitute for the race detector; the authoritative TSan run belongs to
// the CI Linux pipeline. Sound post-quiesce invariants are asserted after
// the writers stop.
func TestQNT03_R3_HeartbeatVsQuorumConcurrent(t *testing.T) {
	vn := mustNewValidatorNetwork(t, 2, nil, &mockVerifier{allowAll: true}, "governance")
	sa := vn.GetSignatureAggregator()
	vs := vn.GetValidatorSet()

	const totalValidators = 4
	all := qnt03Validators(totalValidators)
	qnt03SeedSet(t, vs, all)

	const msgID = "qnt03-r3-race"
	msgHash := []byte("qnt03-r3-race-hash")
	// Two signatures from members that the heartbeat writer will keep
	// deactivating and the re-activation sync keeps restoring.
	for i := 0; i < 2; i++ {
		if err := sa.AddSignature(msgID, msgHash, all[i].Address, []byte{byte(i + 1)}); err != nil {
			t.Fatalf("AddSignature[%d]: %v", i, err)
		}
	}

	const rounds = 300
	const readerCount = 4

	// Fresh source objects for re-activation: AddValidator stores the
	// seeded pointers themselves, so syncing with `all` would compare the
	// stored objects against themselves (a no-op that could never clear a
	// heartbeat deactivation). Production refreshes pass newly
	// materialized BridgeValidator values from the QPOS query — `rejoin`
	// models that.
	rejoin := qnt03Validators(totalValidators)

	var wg sync.WaitGroup
	done := make(chan struct{})

	// Writer: alternates heartbeat deactivation of one member and epoch
	// re-activation of the full set (mirroring production heartbeat +
	// epoch sync interleave).
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < rounds; i++ {
			vn.mu.Lock()
			all[0].LastSeen = time.Now().Unix() - 301
			vn.mu.Unlock()
			vn.checkValidatorHealth()  // deactivates all[0] under vs.mu
			vs.SyncFromQPOS(rejoin, 2) // re-activates everyone under vs.mu
		}
	}()

	// Readers: hammer the quorum gates while membership flags flip.
	for r := 0; r < readerCount; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 2000; i++ {
				_ = sa.HasQuorumForHash(msgID, msgHash)
				_ = sa.Threshold()
				active, threshold := vs.ActiveQuorumState()
				if threshold < 2 || len(active) > totalValidators {
					// Torn/impossible snapshot (would indicate a gate
					// read outside the vs.mu critical section).
					panic("impossible quorum state observed")
				}
			}
		}()
	}

	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("heartbeat/quorum traffic did not settle within 30s (possible deadlock)")
	}

	// Post-quiesce exactness: a final re-activation sync makes all
	// members active again, so the 2-signature message must meet the
	// threshold; a final heartbeat pass with everyone stale must
	// deactivate all members and revoke quorum credit.
	vs.SyncFromQPOS(rejoin, 2)
	if !sa.HasQuorumForHash(msgID, msgHash) {
		t.Fatal("post-quiesce: 2 active-member signatures should meet threshold 2")
	}
	vn.mu.Lock()
	for _, v := range all {
		v.LastSeen = time.Now().Unix() - 301
	}
	vn.mu.Unlock()
	vn.checkValidatorHealth()
	if sa.HasQuorumForHash(msgID, msgHash) {
		t.Fatal("post-quiesce: fully deactivated set must yield zero quorum credit")
	}
	if _, threshold := vs.ActiveQuorumState(); threshold != 2 {
		t.Fatalf("post-quiesce threshold = %d, want 2", threshold)
	}
}

// TestQNT03_R4_TouchValidatorBookkeepingUnderSetLock is the R3-F2
// regression: SignMessage's LastSeen/SignedCount bookkeeping now runs
// under vs.mu (ValidatorSet.TouchValidator), so a just-signed validator
// is immediately protected from heartbeat staleness, and a
// heartbeat-deactivated validator is immediately rejected by the signing
// path.
func TestQNT03_R4_TouchValidatorBookkeepingUnderSetLock(t *testing.T) {
	vn := mustNewValidatorNetwork(t, 2, nil, &mockVerifier{allowAll: true}, "governance")
	vs := vn.GetValidatorSet()

	vals := qnt03Validators(3)
	qnt03SeedSet(t, vs, vals)

	// Reset LastSeen so the refresh is observable deterministically.
	vn.mu.Lock()
	vals[0].LastSeen = 0
	vn.mu.Unlock()

	const msgID = "qnt03-r4-touch"
	msgHash := []byte("qnt03-r4-touch-hash")
	if err := vn.SignMessage(msgID, msgHash, vals[0].Address, []byte{1}); err != nil {
		t.Fatalf("SignMessage: %v", err)
	}

	v, ok := vs.GetValidator(vals[0].Address)
	if !ok {
		t.Fatal("validator missing")
	}
	if v.SignedCount != 1 {
		t.Fatalf("SignedCount = %d, want 1 (TouchValidator via SignMessage)", v.SignedCount)
	}
	if v.LastSeen == 0 {
		t.Fatal("LastSeen not refreshed by TouchValidator")
	}

	// The freshly touched validator survives the heartbeat pass.
	vn.checkValidatorHealth()
	if !v.Active {
		t.Fatal("freshly signed validator must not be heartbeat-deactivated")
	}

	// A stale validator is deactivated and the signing path immediately
	// rejects it (deactivation determination effective at once).
	vn.mu.Lock()
	vals[1].LastSeen = time.Now().Unix() - 301
	vn.mu.Unlock()
	vn.checkValidatorHealth()
	if v2, _ := vs.GetValidator(vals[1].Address); v2.Active {
		t.Fatal("stale validator must be heartbeat-deactivated")
	}
	if err := vn.SignMessage(msgID, msgHash, vals[1].Address, []byte{2}); err == nil {
		t.Fatal("SignMessage must reject a deactivated validator")
	}

	// TouchValidator on an unknown address fails without mutation.
	if err := vs.TouchValidator(types.Address{0xAA}); err == nil {
		t.Fatal("TouchValidator must fail for a non-member address")
	}
}
