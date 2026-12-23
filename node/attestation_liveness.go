// Quantaureum Node source, version 1.0.0.
package node

import (
	"crypto/sha256"
	"sync"

	"github.com/quantaureum/qau/consensus"
	"github.com/quantaureum/qau/qaudb/block"
	"github.com/quantaureum/qau/types"
)

// R118-ETH-LIVENESS (2026-12-21): node-side evidence resolver for the
// proposer-liveness gate (consensus/qpos_liveness.go).
//
// The gate asks, for an evidence epoch e: which validator addresses attested
// at least once during e? The authoritative answer is the attestation census
// committed on-chain in the header of e's epoch-boundary block — the block
// at the first slot of epoch e+1 (slot % SlotsPerEpoch == 0), whose
// Header.Attestations field carries consensus.SerializeAttestationCensus for
// epoch e once the census format is active (R60-CENSUS-FMT).
//
// This resolver locates that header in the local block store, parses the
// census and resolves each ValidatorIndex through the SAME index domain
// epoch-reward settlement uses (CanonicalRewardValidators /
// CanonicalLivenessOrder: the canonical address-sorted order when it is
// active for the census epoch, otherwise the live insertion order the census
// was built with). Results are cached per evidence epoch and keyed by a
// fingerprint of the validator list so a validator-set change cannot reuse a
// stale mapping; Invalidate() drops the cache on fork rollback.
//
// The resolver is deterministic for a given canonical chain: every node that
// holds the same boundary block headers derives the same address set. When
// the evidence is unavailable (boundary slot missed, header census empty or
// malformed, block store gap) it returns nil and the consensus gate fails
// open. OPERATIONAL PRECONDITION: a node must retain the block history of at
// least the last (ProposerInactivityEvidenceLag +
// ProposerInactivityWindowEpochs + 1) epochs; pruning older blocks is safe,
// pruning newer ones makes this node fail open and disagree with producers
// that still hold the evidence.
const (
	// proposerLivenessScanWindow bounds the backward height walk from the
	// tip to the boundary block. The newest evidence epoch (epoch-2) has its
	// boundary block at the first slot of epoch-1, i.e. at most ~3 epochs of
	// slots behind the tip; 4 epochs of heights is a safe ceiling even when
	// slots are missed (missed slots reduce the number of blocks, not
	// increase it).
	proposerLivenessScanWindow = 4 * consensus.SlotsPerEpoch
)

// proposerLivenessCacheEntry is a cached evidence result for one epoch.
type proposerLivenessCacheEntry struct {
	// sig fingerprints the canonical validator list (order, addresses,
	// active flags) the census indices were resolved against.
	sig [32]byte
	// addrs is nil when ok is false.
	addrs map[types.Address]struct{}
	ok    bool
}

// proposerLivenessResolver answers AttestationLivenessProvider queries from
// the local block store. The method value AttestedAddresses is wired into
// QPOS via SetAttestationLivenessProvider.
type proposerLivenessResolver struct {
	store *block.BlockStore

	mu    sync.Mutex
	gen   uint64 // bumped by Invalidate; guards against caching a stale read
	cache map[uint64]proposerLivenessCacheEntry
}

// newProposerLivenessResolver builds a resolver over the node's block store.
func newProposerLivenessResolver(store *block.BlockStore) *proposerLivenessResolver {
	return &proposerLivenessResolver{store: store}
}

// Invalidate drops every cached evidence entry. Called on fork rollback: the
// boundary headers the cache was derived from may have been replaced.
func (r *proposerLivenessResolver) Invalidate() {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.gen++
	r.cache = nil
	r.mu.Unlock()
}

// livenessListSignature fingerprints a validator liveness list (order,
// addresses and active flags), so cache entries are recomputed whenever the
// validator set the census indices resolve against changes.
func livenessListSignature(list []consensus.ValidatorLivenessEntry) [32]byte {
	h := sha256.New()
	var buf [1 + len(types.Address{})]byte
	for i := range list {
		buf[0] = 0
		if list[i].Active {
			buf[0] = 1
		}
		copy(buf[1:], list[i].Address[:])
		h.Write(buf[:])
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// AttestedAddresses returns the set of validator addresses that attested at
// least once during `epoch` according to the on-chain epoch census, or nil
// when the evidence is unavailable. It satisfies
// consensus.AttestationLivenessProvider. `live` is read-only and in live
// insertion order; it is never mutated.
//
// SAFETY: called from QPOS while the caller may hold QPOS locks. This method
// touches only the block store and its own mutex — it never calls back into
// QPOS.
func (r *proposerLivenessResolver) AttestedAddresses(epoch uint64, live []consensus.ValidatorLivenessEntry) map[types.Address]struct{} {
	if r == nil || r.store == nil || len(live) == 0 {
		return nil
	}
	canonical := consensus.CanonicalLivenessOrder(epoch, live)
	sig := livenessListSignature(canonical)

	r.mu.Lock()
	if ent, hit := r.cache[epoch]; hit && ent.sig == sig {
		r.mu.Unlock()
		if !ent.ok {
			return nil
		}
		return ent.addrs
	}
	gen := r.gen
	r.mu.Unlock()

	addrs, ok, cacheable := r.resolveFromChain(epoch, canonical)

	if cacheable {
		r.mu.Lock()
		if r.gen == gen {
			if r.cache == nil {
				r.cache = make(map[uint64]proposerLivenessCacheEntry)
			}
			ent := proposerLivenessCacheEntry{sig: sig, ok: ok}
			if ok {
				ent.addrs = addrs
			}
			r.cache[epoch] = ent
		}
		r.mu.Unlock()
	}
	if !ok {
		return nil
	}
	return addrs
}

// resolveFromChain locates the epoch-boundary block for `epoch` and parses
// its header census. It returns (addrs, ok, cacheable).
//
//   - ok=true: evidence found; addrs is the attested address set (possibly
//     empty for an explicit empty census frame).
//   - ok=false, cacheable=true: the canonical boundary block is present but
//     carries no usable census (boundary slot missed, header field empty or
//     malformed) — a permanent verdict for the current chain, cached until
//     Invalidate.
//   - ok=false, cacheable=false: the local chain does not reach far enough
//     yet, or the block store could not be read — transient, never cached,
//     so the resolver retries once the node has caught up.
func (r *proposerLivenessResolver) resolveFromChain(epoch uint64, canonical []consensus.ValidatorLivenessEntry) (map[types.Address]struct{}, bool, bool) {
	// Census of epoch E is embedded in the block whose slot is the first
	// slot of epoch E+1 (slot % SlotsPerEpoch == 0). If that slot was missed
	// the census was never committed on chain and epoch E has no evidence.
	boundarySlot := consensus.EpochStartSlot(epoch + 1)

	tip, err := r.store.GetLatestBlock()
	if err != nil || tip == nil || tip.Header == nil {
		return nil, false, false
	}
	tipHeight := tip.Header.Height
	if tip.Header.Slot < boundarySlot {
		// Local tip has not reached the boundary slot yet.
		return nil, false, false
	}
	minHeight := uint64(0)
	if tipHeight > proposerLivenessScanWindow {
		minHeight = tipHeight - proposerLivenessScanWindow
	}

	h := tipHeight
	for {
		blk, err := r.store.GetBlockByHeight(h)
		if err != nil || blk == nil || blk.Header == nil {
			// Gap or unreadable height: the backward walk cannot be trusted
			// right now (e.g. mid-reorg); retry on the next call.
			return nil, false, false
		}
		if blk.Header.Slot <= boundarySlot {
			if blk.Header.Slot != boundarySlot {
				// Boundary slot was missed: no census for this epoch ever.
				return nil, false, true
			}
			addrs, ok := censusAddresses(blk.Header.Attestations, canonical)
			if !ok {
				// Canonical boundary block without a usable census.
				return nil, false, true
			}
			return addrs, true, true
		}
		if h == 0 || h <= minHeight {
			return nil, false, false
		}
		h--
	}
}

// censusAddresses parses an epoch-boundary header's census payload and maps
// its ValidatorIndex values through the canonical liveness order to addresses.
// A nil/empty payload, a parse error, or a payload with zero valid
// attestations is NOT storable evidence (returns false): the consensus gate
// then fails open for the epoch. A valid census frame with an empty
// attestation list returns an empty non-nil set (evidence exists, nobody
// attested).
func censusAddresses(censusData []byte, canonical []consensus.ValidatorLivenessEntry) (map[types.Address]struct{}, bool) {
	if len(censusData) == 0 {
		return nil, false
	}
	atts, _, err := consensus.DeserializeAttestationCensus(censusData)
	if err != nil {
		return nil, false
	}
	addrs := make(map[types.Address]struct{}, len(atts))
	for _, att := range atts {
		if att == nil {
			continue
		}
		idx := att.ValidatorIndex
		if idx < 0 || idx >= len(canonical) {
			continue
		}
		addrs[canonical[idx].Address] = struct{}{}
	}
	return addrs, true
}
