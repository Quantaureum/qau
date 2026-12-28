// Quantaureum Node source, version 1.0.0.
package consensus

import (
	"sort"
	"sync/atomic"

	"github.com/quantaureum/qau/types"
)

// M4-F4: canonical index domain for epoch reward derivation.
//
// The epoch census embedded in an epoch-boundary block header carries
// per-validator data indexed by a validator-set POSITION, and the reward
// formula resolves those positions against a node-local validator slice.
// ValidatorSet assigns positions by INSERTION order:
//
//   - genesis and restart paths insert in address-sorted order
//     (NewValidatorSet sorts; the node's startup staking sync appends
//     sorted — R87-VSET-ORDER);
//   - the live staking path APPENDS a newly staked validator at the tail,
//     which is not necessarily its sorted position.
//
// A node that applied a post-genesis stake therefore holds a different order
// from a node that restarted with the same membership, and one census index
// resolves to two different validators — a different reward AMOUNT (the base
// reward is derived from the stake at that position) AND a different
// RECIPIENT — for the very same on-chain census. That is the M4 state-root
// divergence: it first appears at an epoch-boundary block (frequently empty
// on a low-traffic chain) and every subsequent block mismatches.
//
// The fix is a CANONICAL index domain: for epochs at or after the activation
// epoch, every consumer resolves census indices against the ADDRESS-SORTED
// validator slice — the one order every node derives identically from the
// same membership. Both the reward computation (this layer,
// computeEpochRewardsUnlocked) and the balance crediting (node layer,
// epochRewardTargets) resolve through the same sorted slice, so the derived
// rewards — and therefore the state root — no longer depend on the node's
// insertion history.
//
// This is a consensus-semantics change, so it is gated:
// epochRewardsCanonicalOrderActivation is the first epoch that uses the
// canonical order. 0 (the default) disables the canonical path entirely — the
// legacy live-order translation stays byte-for-byte identical. The value must
// be identical on every node of the network (node.Config
// .EpochRewardsCanonicalOrderActivationEpoch); a divergent value forks the
// chain at the activation epoch.
var epochRewardsCanonicalOrderActivation atomic.Uint64

// SetEpochRewardsCanonicalOrderActivation installs the activation epoch.
// 0 keeps the legacy (live-order) translation. It must be set from node
// startup config before any block is applied or produced.
func SetEpochRewardsCanonicalOrderActivation(epoch uint64) {
	epochRewardsCanonicalOrderActivation.Store(epoch)
}

// EpochRewardsCanonicalOrderActivation returns the activation epoch
// (0 = disabled).
func EpochRewardsCanonicalOrderActivation() uint64 {
	return epochRewardsCanonicalOrderActivation.Load()
}

// EpochRewardsUseCanonicalOrder reports whether rewards for epoch must be
// derived through the address-sorted validator order.
func EpochRewardsUseCanonicalOrder(epoch uint64) bool {
	activation := epochRewardsCanonicalOrderActivation.Load()
	return activation != 0 && epoch >= activation
}

// SortValidatorsByAddress returns an address-sorted COPY of vList; the input
// slice is never mutated. This comparator is the single definition of the
// canonical validator order shared by the reward computation and the
// crediting paths.
func SortValidatorsByAddress(vList []*Validator) []*Validator {
	sorted := append([]*Validator(nil), vList...)
	sort.Slice(sorted, func(i, j int) bool {
		return validatorAddressLess(sorted[i].Address, sorted[j].Address)
	})
	return sorted
}

// CanonicalRewardValidators returns the validator slice whose positions are
// the reward index domain for the given epoch: the address-sorted copy when
// the epoch is at/after the activation, otherwise the input slice unchanged
// (legacy behavior, no copy).
func CanonicalRewardValidators(epoch uint64, vList []*Validator) []*Validator {
	if !EpochRewardsUseCanonicalOrder(epoch) {
		return vList
	}
	return SortValidatorsByAddress(vList)
}

// canonicalSlashedLookup resolves the live-index-keyed slashed set
// (QPOS.slashedValidators) into the index domain of canonical.
//
// QPOS.slashedValidators is keyed by ValidatorSet LIVE insertion position
// (SlashValidator and the investigation path store the index they resolved
// against q.validators), while computeEpochRewardsUnlocked resolves the
// validator slice through CanonicalRewardValidators once the canonical order
// is active. The SAME key then names a different validator in the two domains:
// a node whose live order differs from the address-sorted order would exclude
// the wrong validator from TotalStake/attester rewards and mis-check proposer
// eligibility, diverging from a node rebuilt in sorted order.
//
// live and canonical are the same slice when the canonical order is inactive
// (CanonicalRewardValidators returns its input), and the translation is then
// the identity: the live map is returned unchanged so legacy epochs stay
// byte-for-byte identical. When the orders differ, every live position is
// translated through the validator ADDRESS (live[i].Address -> canonical
// position). Entries that cannot be resolved (out-of-range index, nil
// validator, address absent from canonical) are dropped: they never named a
// validator in the canonical domain, which is the only domain consulted.
func canonicalSlashedLookup(live, canonical []*Validator, slashed map[int]*SlashedEntry) map[int]*SlashedEntry {
	if slashed == nil {
		return nil
	}

	// Identity fast path: the canonical order is inactive (or the live order
	// already equals it), so live positions ARE canonical positions.
	if len(live) == len(canonical) {
		same := true
		for i := range live {
			if live[i] != canonical[i] {
				same = false
				break
			}
		}
		if same {
			return slashed
		}
	}

	canonicalIndex := make(map[types.Address]int, len(canonical))
	for i, v := range canonical {
		if v == nil {
			continue
		}
		canonicalIndex[v.Address] = i
	}

	resolved := make(map[int]*SlashedEntry, len(slashed))
	for liveIdx, entry := range slashed {
		if liveIdx < 0 || liveIdx >= len(live) || live[liveIdx] == nil {
			continue
		}
		idx, ok := canonicalIndex[live[liveIdx].Address]
		if !ok {
			continue
		}
		resolved[idx] = entry
	}
	return resolved
}

// CanonicalizeCensusIndices translates an epoch census from the LIVE
// insertion-order index domain into the canonical (address-sorted) domain.
//
// Attestations are created and verified in the node's live validator order:
// ProcessAttestation and VerifyAttestationSignature resolve
// att.ValidatorIndex against the live slice, so that is the domain in which
// the census collected by the epoch-boundary proposer is expressed. The
// on-chain consumer, however, resolves census indices through
// CanonicalRewardValidators once the canonical order is active. Feeding it
// live-order positions silently re-attributes every attestation: the
// recipient AND the stake-derived reward amount become those of a different
// validator, and a node whose set was rebuilt in sorted order at restart
// attributes them differently again (the M4-F4 defect this file gates).
//
// Translating here, at the single point where the on-chain census is built,
// makes the embedded positions self-describing in the canonical domain: every
// consumer — the producing node and any rebuilding node — resolves them to
// the same addresses. Proposer-table entries are translated the same way.
//
// Before the activation epoch the inputs are returned unchanged (no copy, no
// reordering), so the embedded census stays byte-for-byte identical to the
// legacy behavior. When active, attestations are shallow-copied and the
// proposer map is rebuilt; the caller's data is never mutated. Entries whose
// live index is out of range or whose validator is no longer in the set
// cannot be resolved canonically and are dropped from the translated census.
func CanonicalizeCensusIndices(epoch uint64, live []*Validator, atts []*Attestation, proposers map[uint64]int) ([]*Attestation, map[uint64]int) {
	if !EpochRewardsUseCanonicalOrder(epoch) {
		return atts, proposers
	}

	sorted := SortValidatorsByAddress(live)
	canonicalIndex := make(map[types.Address]int, len(sorted))
	for i, v := range sorted {
		if v == nil {
			continue
		}
		canonicalIndex[v.Address] = i
	}

	// canonicalOf maps a live position to its canonical one, or -1 when the
	// position cannot be resolved (out of range, nil, address absent).
	canonicalOf := func(liveIdx int) int {
		if liveIdx < 0 || liveIdx >= len(live) || live[liveIdx] == nil {
			return -1
		}
		idx, ok := canonicalIndex[live[liveIdx].Address]
		if !ok {
			return -1
		}
		return idx
	}

	translated := make([]*Attestation, 0, len(atts))
	for _, att := range atts {
		if att == nil {
			continue
		}
		idx := canonicalOf(att.ValidatorIndex)
		if idx < 0 {
			continue
		}
		cp := *att
		if EpochRewardsCensusSigningIndexActive(epoch) && !cp.HasSigningIndex {
			cp.SigningIndex = att.ValidatorIndex
			cp.HasSigningIndex = true
		}
		cp.ValidatorIndex = idx
		translated = append(translated, &cp)
	}

	var translatedProposers map[uint64]int
	if proposers != nil {
		translatedProposers = make(map[uint64]int, len(proposers))
		for slot, liveIdx := range proposers {
			idx := canonicalOf(liveIdx)
			if idx < 0 {
				continue
			}
			translatedProposers[slot] = idx
		}
	}

	return translated, translatedProposers
}

// validatorAddressLess reports whether a < b by address bytes.
func validatorAddressLess(a, b types.Address) bool {
	for i := 0; i < len(a); i++ {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}
