// Quantaureum Node source, version 1.0.0.
// Package bridge — QNT-08 (GHSA-2g5j-q4cq-xr4j) regression tests for
// OwnerAuth signature binding to lock.ID and lock.CreatedAt.
//
// AUDIT (2026-12-13 Voxy/GitHub security advisory triage) QNT-08: the
// canonical lock message did not include lock.ID or lock.CreatedAt, so a
// single OwnerAuth signature could be replayed to authorize an unbounded
// number of distinct AssetLocks with identical fields (one authorization
// => unlimited locks). The fix binds both fields into the signed body,
// matching the format already documented on the OwnerAuth struct, and
// makes the empty-ID server-generation path fail closed.
package bridge

import (
	"context"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/quantaureum/qau/types"
)

// TestQNT08_SignatureReplayToDistinctLockRejected is the GHSA-2g5j
// regression: a valid OwnerAuth signature for lock A must NOT authorize
// lock B (same fields, different ID). Before the fix the canonical message
// excluded lock.ID, so replaying A's signature on B succeeded and every
// replay created another lock.
func TestQNT08_SignatureReplayToDistinctLockRejected(t *testing.T) {
	alm := setupAssetLockManagerForR15M(t)

	recipient := types.BytesToAddress([]byte{0x02})
	tokenAddr := types.BytesToAddress([]byte{0x03})

	// Lock A: signed legitimately by its owner.
	lockA := &AssetLock{
		ID:           "qnt08-lock-a",
		Recipient:    recipient,
		TokenAddress: tokenAddr,
		Amount:       big.NewInt(100),
		SourceChain:  "source-chain",
		TargetChain:  "target-chain",
		AssetType:    AssetTypeQRC20,
		CreatedAt:    time.Now().Unix(),
	}
	signLockForOwnerAuth(t, lockA)
	if err := alm.LockAsset(context.Background(), lockA); err != nil {
		t.Fatalf("LockAsset (lock A) failed: %v", err)
	}

	// Lock B: attacker replays A's OwnerAuth with a different ID. The
	// signature must not verify because the signed body binds the ID.
	lockB := &AssetLock{
		ID:           "qnt08-lock-b",
		Recipient:    recipient,
		TokenAddress: tokenAddr,
		Amount:       big.NewInt(100),
		SourceChain:  "source-chain",
		TargetChain:  "target-chain",
		AssetType:    AssetTypeQRC20,
		CreatedAt:    lockA.CreatedAt,
		OwnerAuth:    lockA.OwnerAuth,
		Owner:        lockA.Owner,
	}
	err := alm.LockAsset(context.Background(), lockB)
	if err == nil {
		t.Fatal("QNT-08: replayed OwnerAuth signature authorized a second lock with a different ID — signature must bind lock.ID")
	}
	if !strings.Contains(err.Error(), "R41-BRIDGE-03") {
		t.Errorf("expected R41-BRIDGE-03 verification failure, got: %v", err)
	}
	if _, exists := alm.GetLock("qnt08-lock-b"); exists {
		t.Error("replayed lock B must not be registered")
	}
}

// TestQNT08_EmptyIDRejected verifies fail-closed handling of empty lock
// IDs: the signature cannot cover an ID that does not exist at signing
// time, so the server no longer generates one. Callers MUST supply a
// non-empty (preferably high-entropy) lock ID.
func TestQNT08_EmptyIDRejected(t *testing.T) {
	alm := setupAssetLockManagerForR15M(t)

	lock := &AssetLock{
		// ID intentionally empty — must be rejected, not server-generated.
		Recipient:    types.BytesToAddress([]byte{0x02}),
		TokenAddress: types.BytesToAddress([]byte{0x03}),
		Amount:       big.NewInt(100),
		SourceChain:  "source-chain",
		TargetChain:  "target-chain",
		AssetType:    AssetTypeQRC20,
		CreatedAt:    time.Now().Unix(),
	}
	signLockForOwnerAuth(t, lock)
	if err := alm.LockAsset(context.Background(), lock); err == nil {
		t.Fatal("QNT-08: empty lock ID with OwnerAuth must be rejected (fail-closed)")
	}
	if strings.HasPrefix(lock.ID, "lock-") {
		t.Errorf("server must not generate a lock ID anymore, got %q", lock.ID)
	}
}

// TestQNT08_ZeroCreatedAtRejected verifies that a lock with a zero
// CreatedAt is rejected: the timestamp is part of the signed body per the
// documented OwnerAuth format and must be set by the signer, not the server.
func TestQNT08_ZeroCreatedAtRejected(t *testing.T) {
	alm := setupAssetLockManagerForR15M(t)

	lock := &AssetLock{
		ID:           "qnt08-lock-zero-ts",
		Recipient:    types.BytesToAddress([]byte{0x02}),
		TokenAddress: types.BytesToAddress([]byte{0x03}),
		Amount:       big.NewInt(100),
		SourceChain:  "source-chain",
		TargetChain:  "target-chain",
		AssetType:    AssetTypeQRC20,
		// CreatedAt intentionally zero.
	}
	signLockForOwnerAuth(t, lock)
	if err := alm.LockAsset(context.Background(), lock); err == nil {
		t.Fatal("QNT-08: zero CreatedAt with OwnerAuth must be rejected (fail-closed)")
	}
}

// TestQNT08_CreatedAtFreshnessWindow verifies the QNT-08 R1 audit P2 fix:
// LockAsset rejects a caller-supplied CreatedAt further than
// maxCreatedAtSkew (5 minutes) in the future, while tolerating small clock
// skew and reasonable past timestamps. Without this upper bound, a
// far-future CreatedAt keeps (now - CreatedAt) deeply negative in
// scanStaleLocks, so a Pending lock would never reach the BRIDGE-R13-H02
// 24h auto-fail and the funds could be held in Pending indefinitely.
func TestQNT08_CreatedAtFreshnessWindow(t *testing.T) {
	now := time.Now().Unix()

	cases := []struct {
		name      string
		createdAt int64
		wantErr   bool
	}{
		{"future 10 years rejected", now + 10*365*24*60*60, true},
		{"future 6 minutes rejected beyond skew", now + 360, true},
		{"future 1 minute accepted within skew", now + 60, false},
		{"recent past accepted", now - 3600, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			alm := setupAssetLockManagerForR15M(t)

			lock := &AssetLock{
				ID:           "qnt08-lock-fresh-" + strings.ReplaceAll(tc.name, " ", "-"),
				Recipient:    types.BytesToAddress([]byte{0x02}),
				TokenAddress: types.BytesToAddress([]byte{0x03}),
				Amount:       big.NewInt(100),
				SourceChain:  "source-chain",
				TargetChain:  "target-chain",
				AssetType:    AssetTypeQRC20,
				CreatedAt:    tc.createdAt,
			}
			// Sign AFTER CreatedAt is set: the timestamp is part of the
			// signed body, so the signature must be computed on the final
			// value to isolate the freshness gate from signature failures.
			signLockForOwnerAuth(t, lock)

			err := alm.LockAsset(context.Background(), lock)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("CreatedAt %d must be rejected by the freshness window", tc.createdAt)
				}
				if !strings.Contains(err.Error(), "too far in the future") {
					t.Errorf("expected diagnostic freshness error, got: %v", err)
				}
				if _, exists := alm.GetLock(lock.ID); exists {
					t.Error("rejected lock must not be registered")
				}
				return
			}
			if err != nil {
				t.Fatalf("CreatedAt %d should be accepted, got: %v", tc.createdAt, err)
			}
			if got, exists := alm.GetLock(lock.ID); !exists || got.CreatedAt != tc.createdAt {
				t.Errorf("accepted lock missing or CreatedAt altered: exists=%v createdAt=%d", exists, got.CreatedAt)
			}
		})
	}
}
