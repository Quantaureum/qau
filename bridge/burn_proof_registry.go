// Quantaureum Node source, version 1.0.0.
package bridge

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

// GHSA-25c4-j9gm-8pf8 (QNT-06, reported by Dirga, 2026-12-01) FIX: one-time
// consumption registry for target-chain burn proofs used by the
// RefundFailedLockWithBurnProof refund path.
//
// Defect being fixed: a burn proof was bound to the lock only by
// (chain, amount), and the per-lock idempotency check in asset_lock.go only
// prevented swapping the proof attached to the SAME lock. A single genuine
// burn transaction of amount X could therefore be attached to many distinct
// Failed locks of amount X on the same target chain, releasing a source-chain
// refund for each — a direct drain of bridge reserves by a malicious or
// compromised authorized operator.
//
// Fix: every burn proof (chainID, txHash) may be claimed exactly once,
// globally, across all locks. The claim is atomic under a dedicated mutex
// and survives restarts when the bridge's MessageStore implements the
// optional burnProofConsumptionStore extension (BoltMessageStore does).

// ConsumedBurnProofKey identifies a burn transaction globally. A tx hash
// uniquely identifies one burn transaction on one chain; a single burn
// destroys exactly one minted batch of lock.Amount and each refund releases
// the full lock.Amount from source reserves, so one burn can justify at most
// one refund — ever. The key deliberately carries ONLY (chainID, txHash):
// adding fields such as beneficiary or amount would let one burn tx be
// consumed once per distinct field value, which is exactly the multi-refund
// attack this registry exists to prevent.
type ConsumedBurnProofKey struct {
	ChainID ChainID
	TxHash  string
}

// burnProofConsumptionEntry records which lock consumed a burn proof and when.
// lockID is surfaced in rejection errors so operators can diagnose which lock
// already used the burn evidence.
type burnProofConsumptionEntry struct {
	LockID     string `json:"lock_id"`
	ConsumedAt int64  `json:"consumed_at"`
}

// burnProofConsumptionStore is an OPTIONAL persistence extension of
// MessageStore. AssetLockManager type-asserts the bridge's MessageStore to
// this interface at construction; when the assertion fails (memory-only
// bridges, test stores) the registry runs in-memory only. Kept unexported —
// it is an internal extension point of this package, not an API contract.
type burnProofConsumptionStore interface {
	// SaveConsumedBurnProof durably records a burn-proof claim. Implementations
	// must persist synchronously before returning (bbolt Update commits are
	// synchronous), so a claim that returned nil is durable across restarts.
	SaveConsumedBurnProof(key ConsumedBurnProofKey, entry burnProofConsumptionEntry) error
	// LoadConsumedBurnProofs returns all persisted claims keyed by
	// (chainID, txHash). Implementations must tolerate a missing bucket
	// (legacy db file) and return an empty map.
	LoadConsumedBurnProofs() (map[ConsumedBurnProofKey]burnProofConsumptionEntry, error)
}

// BurnProofAlreadyConsumedError is returned by RefundFailedLockWithBurnProof
// when the presented burn tx has already been consumed by a DIFFERENT lock.
// It carries the consuming lock ID so operators can audit which lock used the
// burn evidence. One genuine burn releases exactly one refund; every further
// attempt with the same tx is rejected fail-closed.
type BurnProofAlreadyConsumedError struct {
	ChainID ChainID
	TxHash  string
	// ConsumedByLockID is the lock that consumed the burn tx first.
	ConsumedByLockID string
}

// Error implements the error interface with the GHSA-25c4 audit tag so log
// aggregators can grep rejections of this gate (house pattern: R38-P1-11).
func (e *BurnProofAlreadyConsumedError) Error() string {
	return fmt.Sprintf("GHSA-25c4: burn tx %s on chain %s is already consumed by lock %s (one burn justifies exactly one refund)",
		e.TxHash, e.ChainID, e.ConsumedByLockID)
}

// burnProofRegistry is the in-memory, mutex-guarded one-time-consumption
// registry for burn proofs. The in-memory map is the authoritative concurrency
// gate for the lifetime of the process; the optional store is a write-through
// durability layer hydrated at AssetLockManager construction (restart
// protection). A dedicated mutex (not alm.mu) keeps the registry usable from
// contexts that do not hold the manager lock; the documented lock order is
// alm.mu → burnRegistry.mu, never the reverse.
type burnProofRegistry struct {
	mu    sync.Mutex
	used  map[ConsumedBurnProofKey]burnProofConsumptionEntry
	store burnProofConsumptionStore // optional; nil = in-memory only
}

// newBurnProofRegistry builds a registry. store may be nil (in-memory only).
func newBurnProofRegistry(store burnProofConsumptionStore) *burnProofRegistry {
	return &burnProofRegistry{
		used:  make(map[ConsumedBurnProofKey]burnProofConsumptionEntry),
		store: store,
	}
}

// hydrate loads persisted claims into the in-memory map. Call once at
// construction, before any claim can race. In-memory claims always win over
// persisted values (they are newer or equal); persisted claims for keys not
// held in memory are inserted.
func (r *burnProofRegistry) hydrate() error {
	if r == nil || r.store == nil {
		return nil
	}
	persisted, err := r.store.LoadConsumedBurnProofs()
	if err != nil {
		return fmt.Errorf("burn proof registry: load persisted claims: %w", err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for key, entry := range persisted {
		if _, exists := r.used[key]; !exists {
			r.used[key] = entry
		}
	}
	return nil
}

// claim atomically claims the burn proof identified by (chainID, txHash) for
// lockID. Semantics:
//
//   - key absent            → new claim: entry written through to the store
//     (when configured) and recorded in memory. A store write failure returns
//     an error (fail-closed) and records NOTHING: the operator retries the
//     same lock once persistence recovers; no other lock can observe or use
//     the unrecorded proof.
//   - key held by lockID    → nil (idempotent retry by the same lock).
//   - key held by another   → *BurnProofAlreadyConsumedError (fail-closed).
//
// Claims are never released: once a burn tx has been presented and bound to a
// lock it stays consumed for that lock, even if the downstream refund message
// submission fails — the operator retries the SAME lock.
func (r *burnProofRegistry) claim(chainID ChainID, txHash, lockID string, now time.Time) error {
	if txHash == "" {
		return fmt.Errorf("GHSA-25c4: burn proof claim requires a non-empty tx hash")
	}
	if lockID == "" {
		return fmt.Errorf("GHSA-25c4: burn proof claim requires a non-empty lock ID")
	}
	// R1 (GHSA-25c4) aliasing defense: the persisted key joins chainID and
	// txHash with the "|" separator, so a chain ID containing "|" could make
	// (chain="a|b", tx="c") and (chain="a", tx="b|c") collide into the same
	// bucket key. Reject such chain IDs fail-closed at the key-construction
	// point — the single choke point every claim passes through.
	if strings.Contains(string(chainID), "|") {
		return fmt.Errorf("GHSA-25c4: burn proof claim rejected: chain ID %q contains the %q key separator (fail-closed)", chainID, statusKeySep)
	}
	key := ConsumedBurnProofKey{ChainID: chainID, TxHash: txHash}

	r.mu.Lock()
	defer r.mu.Unlock()

	if existing, exists := r.used[key]; exists {
		if existing.LockID != lockID {
			return &BurnProofAlreadyConsumedError{
				ChainID:          chainID,
				TxHash:           txHash,
				ConsumedByLockID: existing.LockID,
			}
		}
		// Same lock — idempotent retry, allowed.
		return nil
	}

	entry := burnProofConsumptionEntry{LockID: lockID, ConsumedAt: now.Unix()}
	if r.store != nil {
		// Write through BEFORE recording the in-memory claim. On a store
		// failure nothing is recorded at all (neither disk nor memory), so
		// there is no half-claimed state for a racing claimant to observe and
		// the operator's retry re-attempts both. A persisted write is
		// synchronous (bbolt Update commits before returning), so a claim
		// that returned nil survives restarts.
		if err := r.store.SaveConsumedBurnProof(key, entry); err != nil {
			return fmt.Errorf("GHSA-25c4: failed to persist burn-proof consumption for tx %s on chain %s (fail-closed, nothing recorded): %w",
				txHash, chainID, err)
		}
	}
	r.used[key] = entry
	return nil
}

// consumedBy reports which lock (if any) has consumed the given burn tx.
// Test/diagnostics helper; safe for concurrent use.
func (r *burnProofRegistry) consumedBy(chainID ChainID, txHash string) (string, bool) {
	if r == nil {
		return "", false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	entry, exists := r.used[ConsumedBurnProofKey{ChainID: chainID, TxHash: txHash}]
	if !exists {
		return "", false
	}
	return entry.LockID, true
}
