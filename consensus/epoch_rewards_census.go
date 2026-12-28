// Quantaureum Node source, version 1.0.0.
package consensus

import (
	"encoding/binary"
	"fmt"
	"math/big"
	"sort"
	"sync"
	"sync/atomic"

	"github.com/quantaureum/qau/crypto"
	"github.com/quantaureum/qau/types"
)

// ============================================================================
// ON-CHAIN ANCHORED REWARD PROOF (epoch reward census)
// ============================================================================
//
// ROOT-CAUSE FIX for chain forks caused by PATH-DEPENDENT epoch rewards:
//
// ProcessEpochRewards rewards validators based on attestations collected over
// P2P gossip (q.attestations). Different nodes receive DIFFERENT attestation
// sets, so they compute different rewards → different state roots → forks.
//
// The fix anchors the reward computation to an ON-CHAIN census: the epoch
// boundary block header carries the complete attestation set of the previous
// epoch. Every node (proposer AND syncers) derives rewards from that single
// chain-embedded census, so the result is identical everywhere.
//
// The shared core below (computeEpochRewardsUnlocked) is used by BOTH:
//   - ProcessEpochRewards ........ propagates q.attestations (local, legacy)
//   - ComputeEpochRewardsFromCensus ... propagates the on-chain census
//
// Any change to the reward formula MUST be made here so both paths stay in
// lockstep and can never diverge again.

// ============================================================================
// CENSUS-PROP-STRICT activation gate
// ============================================================================
//
// The strict handling of a missing proposer-table entry (skip the slot, void
// its share of the proposer pool, record the anomaly) changes the
// epoch-boundary reward ARITHMETIC whenever a boundary census is incomplete.
// A consensus-arithmetic change must never apply retroactively to chain
// history: a node replaying from genesis under the strict semantics derives
// a different root at the first historical boundary whose census carries an
// entry-less attested slot and deterministically diverges from the canonical
// chain from that height onward.
//
// epochRewardsCensusPropStrictActivation therefore gates the strict
// semantics by epoch, mirroring the M4-F4 canonical-order gate
// (epoch_reward_order.go):
//
//   - epochs BELOW the activation keep the LEGACY lenient semantics
//     byte-for-byte: a missing entry resolves to the zero value exactly as
//     the pre-strict single-result map lookup did (the slot's proposer share
//     goes to canonical index 0 if that validator is active and unslashed,
//     and the pool denominator counts only credited slots);
//   - epochs AT OR AFTER the activation fail closed (the slot is skipped,
//     its share is voided, the anomaly is recorded).
//
// 0 (the default) keeps the legacy lenient semantics for EVERY epoch. This
// is required until the network coordinates an activation: from-zero replay
// of published chain history must reproduce the canonical state roots. The
// value (node.Config.EpochRewardsCensusPropStrictActivationEpoch) must be
// identical on every node of the network — a divergent value changes the
// epoch-boundary reward arithmetic and forks the chain at the activation
// epoch.
var epochRewardsCensusPropStrictActivation atomic.Uint64

// SetEpochRewardsCensusPropStrictActivation installs the activation epoch.
// 0 keeps the legacy lenient census semantics. It must be set from node
// startup config before any block is applied or produced.
func SetEpochRewardsCensusPropStrictActivation(epoch uint64) {
	epochRewardsCensusPropStrictActivation.Store(epoch)
}

// EpochRewardsCensusPropStrictActivation returns the activation epoch
// (0 = strict disabled: legacy semantics for every epoch).
func EpochRewardsCensusPropStrictActivation() uint64 {
	return epochRewardsCensusPropStrictActivation.Load()
}

// EpochRewardsCensusPropStrictActive reports whether epoch is derived with
// the strict fail-closed census-proposer semantics.
func EpochRewardsCensusPropStrictActive(epoch uint64) bool {
	activation := epochRewardsCensusPropStrictActivation.Load()
	return activation != 0 && epoch >= activation
}

// computeEpochRewardsUnlocked computes epoch rewards and penalties from an
// abstract attestation source. It is the single source of truth for the
// reward formula. MUST be called with q.mu held. It neither caches nor prunes;
// the caller handles caching (and ProcessEpochRewards handles pruning).
//
// ETHEREUM-ALIGNED PROPOSER DETERMINISM (R59-CENSUS-PROP, 2026-08-09):
// propSource returns the COMMITTED proposer index for a slot (read from the
// on-chain epoch census carried in the block header) — the direct analog of
// Ethereum's block.proposer_index field. When propSource is non-nil the
// reward formula credits the proposer index from the census and NEVER
// re-derives it from node-local state (q.epochVRFAccumulator + local shuffle).
// This makes proposer rewards a pure function of the on-chain census, so every
// node reproduces the identical map regardless of its local sync history —
// eliminating the last path-dependent input to epoch reward computation.
//
// When propSource is nil (legacy ProcessEpochRewards, local P2P attestations),
// the formula falls back to the local derivation for backward compatibility.
//
// CENSUS-PROP-STRICT (audit R7): propSource's second result reports whether the
// on-chain table actually CARRIES an entry for the slot. A non-authoritative
// source (propSource == nil) keeps the legacy local derivation, but an
// authoritative table with a missing entry must NOT fall through to it: the
// zero-valued map lookup is not a proposer. The slot is skipped (credited to
// nobody), its share of the proposer pool is voided, and the census anomaly is
// recorded, so an incomplete/censored census cannot silently redirect the
// reward to canonical index 0. This strict semantics is gated by
// epochRewardsCensusPropStrictActivation: epochs below the activation keep
// the legacy lenient semantics (missing entry resolves to the zero value)
// byte-for-byte, so replay of chain history reproduces the canonical roots.
func (q *QPOS) computeEpochRewardsUnlocked(epoch uint64, attSource func(slot uint64) []*Attestation, propSource func(slot uint64) (int, bool)) *EpochRewards {
	rewards := &EpochRewards{
		Epoch:              epoch,
		ProposerRewards:    make(map[int]*big.Int),
		AttesterRewards:    make(map[int]*big.Int),
		Penalties:          make(map[int]*big.Int),
		SlashingPenalties:  make(map[int]*big.Int),
		TotalRewards:       big.NewInt(0),
		TotalPenalties:     big.NewInt(0),
		ParticipatingStake: big.NewInt(0),
		TotalStake:         big.NewInt(0),
	}

	liveValidators := q.validators.Validators()
	validators := liveValidators
	// M4-F4: resolve every census index against the canonical (address-sorted)
	// validator order for this epoch. The census indices are positions in a
	// validator slice; resolving them through the live insertion order makes
	// both the reward AMOUNT (stake at that position) and the RECIPIENT depend
	// on the node's insertion history — the M4 state-root divergence. The
	// canonical order is a pure function of the membership, so every node
	// derives identical rewards from the same census. Legacy epochs (before
	// the activation) keep the live slice unchanged.
	validators = CanonicalRewardValidators(epoch, validators)

	// R39-CANON-SLASH: q.slashedValidators is keyed by LIVE insertion position,
	// but every index consult below is a CANONICAL position. Translate the set
	// into the canonical domain; when the canonical order is inactive this is
	// the identity (same slice), preserving legacy behavior byte-for-byte.
	slashed := canonicalSlashedLookup(liveValidators, validators, q.slashedValidators)
	startSlot := EpochStartSlot(epoch)
	endSlot := startSlot + SlotsPerEpoch - 1

	// Calculate total stake
	// FIX: exclude slashed validators from totalStake. Slashed
	// validators have already had their stake reduced/penalized; including
	// them here would inflate the total stake baseline used for reward
	// calculations.
	for i, v := range validators {
		if v.Active {
			if _, isSlashed := slashed[i]; isSlashed {
				continue
			}
			rewards.TotalStake.Add(rewards.TotalStake, v.Stake)
		}
	}

	// Track which validators participated.
	//  NOTE: This uses int indices into the validators slice rather than
	// addresses. This is safe as long as the validator set is immutable within
	// an epoch (validators are not removed mid-epoch). If validator removal
	// mid-epoch is ever introduced, indices would shift and this tracking would
	// break — switch to address-based keys at that point.
	participated := make(map[int]bool)

	// CONS- (R8 2026-07-19 FIX): Track which validators have already
	// received their attester reward this epoch. ProcessAttestation already
	// rejects duplicate attestations for the SAME slot, but nothing prevents
	// a single validator from appearing in multiple slots within one epoch
	// (e.g. via a committee-assignment bug or an attacker bypassing
	// isInCommitteeLocked). Without this dedup, every additional
	// attestation for the same validator grants another baseReward —
	// allowing a malicious validator to mint unbounded QAU and break the
	// emission schedule. We pay the attester reward exactly once per
	// validator per epoch, matching the design assumption "each validator
	// attests exactly once per epoch".
	rewarded := make(map[int]bool)

	// EM-2: the proposer pool accrues ProposerWeight/WeightDenominator of every
	// attesting validator's base reward and is distributed across the epoch's
	// actually-proposed slots after the attestation loop. Accumulating first and
	// distributing second is what makes total issuance independent of both the
	// validator count and the number of proposed slots.
	proposerPool := big.NewInt(0)

	// Process attestations in this epoch
	for slot := startSlot; slot <= endSlot; slot++ {
		for _, att := range attSource(slot) {
			// GHSA-xwvp Medium: inactive validators must never earn epoch
			// rewards or count toward participating stake from a census entry.
			if att.ValidatorIndex < 0 || att.ValidatorIndex >= len(validators) {
				continue
			}
			if !validators[att.ValidatorIndex].Active {
				continue
			}
			if _, isSlashed := slashed[att.ValidatorIndex]; isSlashed {
				rewarded[att.ValidatorIndex] = true
				continue
			}
			// audit-fix count participating stake only once per validator
			// to avoid inflating the metric when a validator attests in multiple slots.
			if !participated[att.ValidatorIndex] {
				participated[att.ValidatorIndex] = true
				rewards.ParticipatingStake.Add(
					rewards.ParticipatingStake, validators[att.ValidatorIndex].Stake)
			}

			// CONS-FIX: skip reward for validators already rewarded this epoch.
			if rewarded[att.ValidatorIndex] {
				continue
			}
			rewarded[att.ValidatorIndex] = true

			// EM-2 attester reward: Altair weight split. The validator keeps
			// (WeightDenominator-ProposerWeight)/WeightDenominator = 56/64 of its
			// base reward and contributes ProposerWeight/WeightDenominator = 8/64
			// to the epoch's proposer pool, distributed after this loop.
			//
			// Both truncations are exact: base rewards are gwei-granular and 64
			// divides 1e9, so attesterShare + proposerContribution == baseReward
			// with no dust. economics/model.EpochIssuanceAttributed computes the
			// same decomposition and the parity test pins the two together.
			//
			// Before EM-2 the attester received the FULL base reward and the
			// proposer separately received one full base reward per proposed slot,
			// which coupled total issuance to the validator count and handed
			// proposers 32/(N+32) of everything (84.2% at N=6).
			baseReward := q.calculateBaseRewardUnlocked(att.ValidatorIndex, validators, slashed)
			attesterShare := new(big.Int).Mul(baseReward, big.NewInt(WeightDenominator-ProposerWeight))
			attesterShare.Div(attesterShare, big.NewInt(WeightDenominator))
			proposerContribution := new(big.Int).Mul(baseReward, big.NewInt(ProposerWeight))
			proposerContribution.Div(proposerContribution, big.NewInt(WeightDenominator))

			if rewards.AttesterRewards[att.ValidatorIndex] == nil {
				rewards.AttesterRewards[att.ValidatorIndex] = big.NewInt(0)
			}
			rewards.AttesterRewards[att.ValidatorIndex].Add(
				rewards.AttesterRewards[att.ValidatorIndex], attesterShare)
			rewards.TotalRewards.Add(rewards.TotalRewards, attesterShare)
			proposerPool.Add(proposerPool, proposerContribution)
		}
	}

	// Calculate penalties for non-participating validators
	for i, v := range validators {
		if !v.Active {
			continue
		}
		if _, isSlashed := slashed[i]; isSlashed {
			continue
		}

		if !participated[i] {
			// P3-CONS-001 NOTE (R30, 2026-07-27): Inactivity penalty — economic layer.
			//
			// This 2x baseReward penalty is the ECONOMIC incentive-layer penalty
			// for non-participation in a single epoch. It is intentionally
			// smaller and softer than SlashingManager's DowntimePenalty (1% of
			// stake, see slashing.go DowntimeSlashPercent) because they serve
			// different purposes:
			//
			//   - ProcessEpochRewards inactivity penalty (here): per-epoch
			//     opportunity-cost + small ding (2x baseReward) to discourage
			//     occasional missed attestations. Applied every epoch a
			//     validator is inactive but still Active.
			//   - SlashingManager downtime penalty (slashing.go): consensus-layer
			//     SLASH triggered ONLY after DowntimeThreshold consecutive
			//     missed blocks (DefaultDowntimeThreshold=100). Reduces stake
			//     by 1% AND jails the validator for DefaultJailDuration (1h).
			//
			// Design decision: the two penalties are NOT unified because they
			// operate on different triggers and at different severities. A
			// validator missing one epoch should NOT be slashed 1%+jailed —
			// that would be disproportionate. The economic penalty accumulates
			// gently; only sustained downtime (≥ threshold blocks) escalates
			// to a consensus slash. See SLASH-H2 test for the penalty-tier
			// invariant (DowntimePenalty=10x InactivityPenalty).
			baseReward := q.calculateBaseRewardUnlocked(i, validators, slashed)
			penalty := new(big.Int).Mul(baseReward, big.NewInt(2)) // 2x base reward as penalty

			rewards.Penalties[i] = penalty
			rewards.TotalPenalties.Add(rewards.TotalPenalties, penalty)
		}
	}

	// EM-2 proposer rewards: distribute the accumulated proposer pool across the
	// slots that were actually proposed AND attested, instead of minting one full
	// base reward per such slot.
	//
	// Why the two-pass shape: the pool is a fixed fraction (8/64) of total
	// issuance, so it must be known in full before any of it is credited.
	// Crediting per slot as we go — the pre-EM-2 behavior — makes issuance a
	// function of how many slots happened to be proposed, which is exactly the
	// coupling EM-2 removes.
	//
	// A proposer that produced several slots in the epoch receives a
	// proportional multiple, so proposing more is still worth more.
	//
	// Slashed / inactive proposers are excluded — getProposerIndexForSlotUnlocked
	// already skips them and returns the first eligible alternative, but we
	// double-check before crediting to defend against edge cases (e.g. a
	// validator slashed mid-epoch after being scheduled).
	//
	// R59-CENSUS-PROP is preserved: the credited proposer comes from the
	// on-chain census (propSource) and is never re-derived from node-local
	// state, so every node computes the identical map.
	//
	// CENSUS-PROP-STRICT (audit R7): a table entry that is ABSENT for an
	// attested slot is unverified evidence, not "index 0". At or after the
	// activation epoch such slots are skipped (nobody is credited) and
	// collected so the anomaly is recorded; they still occupy a share of the
	// pool denominator, so the unverifiable share is voided rather than
	// redistributed to the other proposers. Below the activation epoch the
	// legacy lenient semantics run byte-for-byte: the missing entry resolves
	// to its zero value, exactly as the pre-strict single-result map lookup
	// did, so from-zero replay reproduces the canonical roots.
	creditedSlots := make([]int, 0, SlotsPerEpoch)
	missingProposerSlots := make([]uint64, 0, SlotsPerEpoch)
	for slot := startSlot; slot <= endSlot; slot++ {
		// Skip slots with no attestations: block was either not proposed
		// or not attested → no proposer reward for that slot.
		if len(attSource(slot)) == 0 {
			continue
		}
		proposerIdx := -1
		if propSource != nil {
			idx, present := propSource(slot)
			if !present && (EpochRewardsCensusPropStrictActive(epoch) || EpochRewardsCensusProposerVerifyActive(epoch)) {
				// The authoritative on-chain table has no entry for this
				// attested slot. Fail closed: the zero value of the map
				// lookup would credit canonical index 0, a validator that
				// may not have proposed this slot, and would hide the
				// suppressed census evidence.
				missingProposerSlots = append(missingProposerSlots, slot)
				continue
			}
			// Legacy epochs (below the activation): present or not, the
			// entry value (zero when absent) drives the same lenient path
			// the pre-strict arithmetic used.
			proposerIdx = idx
		}
		if proposerIdx < 0 {
			proposerIdx = q.getProposerIndexForSlotUnlocked(slot, q.validators)
		}
		if proposerIdx < 0 || proposerIdx >= len(validators) {
			continue
		}
		if _, isSlashed := slashed[proposerIdx]; isSlashed {
			continue
		}
		if !validators[proposerIdx].Active {
			continue
		}
		creditedSlots = append(creditedSlots, proposerIdx)
	}

	// Record the census anomaly once per epoch (not once per slot). The
	// running count is exposed via CensusProposerAnomalyCount and the log line
	// names the affected slots so an operator can identify an incomplete or
	// censored boundary census.
	if len(missingProposerSlots) > 0 {
		q.censusProposerAnomalies += uint64(len(missingProposerSlots))
		qposAdvLogger.Warnf("epoch %d census anomaly: no proposer-table entry for attested slot(s) %v; their proposer rewards are not issued",
			epoch, missingProposerSlots)
	}

	// With no proposed-and-attested slot in the epoch the pool is NOT issued.
	// That is deliberate and consistent with the attester side: unearned
	// issuance is never created rather than being rolled forward or handed to
	// an arbitrary validator.
	//
	// CENSUS-PROP-STRICT: unverifiable slots stay in the denominator. Their
	// per-slot share is therefore voided instead of being handed to the
	// remaining proposers — a census builder cannot enlarge anyone's payout by
	// omitting entries. With a complete table this is byte-identical to the
	// pre-strict arithmetic (len(creditedSlots) == numSlots), and epochs below
	// the strict activation never collect missing slots at all, so their
	// denominator always matches the legacy one.
	if len(creditedSlots) > 0 && proposerPool.Sign() > 0 {
		numSlots := big.NewInt(int64(len(creditedSlots) + len(missingProposerSlots)))
		perSlot := new(big.Int).Div(proposerPool, numSlots)
		// Integer division leaves at most numSlots-1 wei unassigned. Give the
		// remainder to the earliest credited slot so the CREDITED part is
		// distributed exactly and deterministically — dropping it would make
		// total issuance depend on the slot count again, in the last digit.
		remainder := new(big.Int).Sub(proposerPool, new(big.Int).Mul(perSlot, numSlots))

		for i, proposerIdx := range creditedSlots {
			amount := new(big.Int).Set(perSlot)
			if i == 0 {
				amount.Add(amount, remainder)
			}
			if amount.Sign() <= 0 {
				continue
			}
			if rewards.ProposerRewards[proposerIdx] == nil {
				rewards.ProposerRewards[proposerIdx] = big.NewInt(0)
			}
			rewards.ProposerRewards[proposerIdx].Add(
				rewards.ProposerRewards[proposerIdx], amount)
			rewards.TotalRewards.Add(rewards.TotalRewards, amount)
		}
	}

	// Process slashing penalties
	// CONS- slashedValidators is now map[int]*SlashedEntry.
	for validatorIdx, entry := range q.slashedValidators {
		if entry == nil || entry.Epoch != epoch {
			continue
		}
		// R39-CANON-SLASH: the map is keyed by LIVE position, so this
		// diagnostic must read the live slice — `validators` is the canonical
		// (address-sorted) slice whenever the canonical order is active.
		if validatorIdx < 0 || validatorIdx >= len(liveValidators) || liveValidators[validatorIdx] == nil {
			continue
		}
		// FIX: All validators in q.slashedValidators were already
		// processed by SlashValidator (ReduceStake + DeactivateValidator)
		// or SlashingManager.slash() (SlashStake + SetActive), both of
		// which reduced the stake at slash time. Applying another 1/32
		// penalty here would double-charge the validator.
		//
		// The previous C21-002 fix only skipped validators with Active=false,
		// but SetActive can fail (error logged, non-fatal), leaving the
		// validator Active with already-reduced stake. Since being in
		// q.slashedValidators guarantees the stake was already reduced,
		// skip ALL slashed validators regardless of Active status.
		if liveValidators[validatorIdx].Active {
			// The validator was slashed (stake reduced) but is still Active.
			// This indicates SetActive may have failed during slash().
			// Log for investigation — the validator should have been
			// deactivated but was not.
			qposAdvLogger.Warnf("validator %d slashed in epoch %d but still Active; stake already reduced by slash, skipping epoch penalty to avoid double-charge", validatorIdx, epoch)
		}
	}

	return rewards
}

// CensusProposerAnomalyCount returns the number of epoch-census slots this
// node skipped because the on-chain proposer table carried no entry for an
// attested slot (CENSUS-PROP-STRICT, audit R7). A non-zero count is evidence
// that a boundary census was incomplete or censored: those slots were paid to
// nobody rather than being credited to the zero-valued index 0.
func (q *QPOS) CensusProposerAnomalyCount() uint64 {
	q.mu.RLock()
	defer q.mu.RUnlock()
	return q.censusProposerAnomalies
}

// ComputeEpochRewardsFromCensus computes epoch rewards DETERMINISTICALLY from
// an on-chain attestation census carried in the epoch-boundary block header.
// This eliminates the path-dependence of locally P2P-collected attestations so
// that every node derives an IDENTICAL reward set and identical state root.
//
// ETHEREUM-ALIGNED (R59-CENSUS-PROP): proposers maps each slot in the rewarded
// epoch to its COMMITTED proposer index (carried in the census, the analog
// of Ethereum's block.proposer_index). The proposer reward is credited to the
// census-declared proposer, never re-derived from node-local state — so nodes
// with divergent local VRF-accumulator/shuffle history still converge on the
// same rewards.
//
// A nil proposers map keeps the legacy local-derivation fallback (pre-R59
// callers and ProcessEpochRewards). A NON-NIL map is authoritative: at or
// after the CENSUS-PROP-STRICT activation epoch a slot with no entry is
// skipped and recorded as a census anomaly instead of falling back to local
// derivation or crediting the zero-valued index. Below the activation epoch
// the legacy lenient semantics apply (a missing entry resolves to the
// zero-valued index), keeping replay of chain history byte-identical.
//
// epoch must be > 0 (epoch 0 is genesis and has no rewards; callers should
// guard against it). The result is cached into q.epochRewards[epoch] so that
// GetEpochRewards returns the same (now deterministic) value.
func (q *QPOS) ComputeEpochRewardsFromCensus(epoch uint64, census []*Attestation, proposers map[uint64]int) *EpochRewards {
	q.mu.Lock()
	defer q.mu.Unlock()

	if epoch == 0 {
		genesisRewards := &EpochRewards{
			Epoch:              0,
			ProposerRewards:    make(map[int]*big.Int),
			AttesterRewards:    make(map[int]*big.Int),
			Penalties:          make(map[int]*big.Int),
			SlashingPenalties:  make(map[int]*big.Int),
			TotalRewards:       big.NewInt(0),
			TotalPenalties:     big.NewInt(0),
			ParticipatingStake: big.NewInt(0),
			TotalStake:         big.NewInt(0),
		}
		if q.epochRewards == nil {
			q.epochRewards = make(map[uint64]*EpochRewards)
		}
		q.epochRewards[0] = genesisRewards
		return genesisRewards
	}

	// Group the flat census by slot so the shared core can index it.
	bySlot := make(map[uint64][]*Attestation, len(census))
	for _, att := range census {
		if att == nil {
			continue
		}
		bySlot[att.Slot] = append(bySlot[att.Slot], att)
	}

	// CENSUS-PROP-STRICT (audit R7): only a NIL table falls back to the local
	// derivation. A non-nil table is authoritative, so the shared core must be
	// able to tell "entry present" from "entry absent" — the zero value of a
	// missing map lookup is not a proposer.
	var propSource func(slot uint64) (int, bool)
	if proposers != nil {
		propSource = func(slot uint64) (int, bool) {
			idx, ok := proposers[slot]
			return idx, ok
		}
	}
	rewards := q.computeEpochRewardsUnlocked(epoch, func(slot uint64) []*Attestation {
		return bySlot[slot]
	}, propSource)

	if q.epochRewards == nil {
		q.epochRewards = make(map[uint64]*EpochRewards)
	}
	q.epochRewards[epoch] = rewards
	return rewards
}

// GetAttestationsForEpoch returns deep copies of all attestations collected
// for every slot within the given epoch. Used by the block producer to build
// the on-chain census that is embedded in the epoch-boundary block header.
func (q *QPOS) GetAttestationsForEpoch(epoch uint64) []*Attestation {
	q.mu.RLock()
	defer q.mu.RUnlock()

	startSlot := EpochStartSlot(epoch)
	endSlot := startSlot + SlotsPerEpoch - 1

	var result []*Attestation
	for slot := startSlot; slot <= endSlot; slot++ {
		for _, att := range q.attestations[slot] {
			result = append(result, deepCopyAttestation(att))
		}
	}
	return result
}

// SerializeAttestationCensus serializes a list of consensus attestations plus
// the per-slot COMMITTED proposer table into the block-header census format.
// Wire format (BigEndian, matching block_producer.serializeAttestations):
//
//	proposerCount(4)
//	  + [ slot(8) + proposerIdx(4) ] * proposerCount   (sorted by slot)
//	  + attCount(4)
//	  + [ slot(8) + blockRoot(32) + sourceEpoch(8) + targetEpoch(8)
//	      + validatorIdx(4) + sigLen(2) + signature ] * attCount
//
// R59-CENSUS-PROP: the proposer table is the on-chain analog of Ethereum's
// block.proposer_index — it carries the committed proposer for each rewarded
// slot so every node reproduces identical proposer rewards without touching
// node-local VRF/shuffle state. Proposer slots are sorted for deterministic
// serialization (map iteration order is random).
// censusV2Magic marks a census that carries the pre-canonicalization signing
// index per attestation. Cannot collide with a proposer count (bounded by
// SlotsPerEpoch) or the 0xFFFFFFFF malformed-input test marker.
const censusV2Magic uint32 = 0x51554E41

// IsV2AttestationCensus reports whether data starts with the v2 census magic.
func IsV2AttestationCensus(data []byte) bool {
	return len(data) >= 4 && binary.BigEndian.Uint32(data[:4]) == censusV2Magic
}

func SerializeAttestationCensus(atts []*Attestation, proposers map[uint64]int) []byte {
	// Preserve nil-on-empty semantics: an epoch with no attestations carries
	// no census (and no rewarded slots → empty proposer table). Callers treat
	// a nil census as the identical "no rewards" state.
	if len(atts) == 0 && len(proposers) == 0 {
		return nil
	}

	// --- Proposer table (deterministic: sorted by slot) ---
	propSlots := make([]uint64, 0, len(proposers))
	for s := range proposers {
		propSlots = append(propSlots, s)
	}
	sort.Slice(propSlots, func(i, j int) bool { return propSlots[i] < propSlots[j] })

	var buf []byte
	v2 := false
	for _, att := range atts {
		if att.HasSigningIndex {
			v2 = true
			break
		}
	}
	if v2 {
		magic := make([]byte, 4)
		binary.BigEndian.PutUint32(magic, censusV2Magic)
		buf = append(buf, magic...)
	}
	pcBytes := make([]byte, 4)
	binary.BigEndian.PutUint32(pcBytes, uint32(len(propSlots))) // #nosec G115 -- bounded by epoch slot count
	buf = append(buf, pcBytes...)
	for _, s := range propSlots {
		slotBytes := make([]byte, 8)
		binary.BigEndian.PutUint64(slotBytes, s)
		buf = append(buf, slotBytes...)
		idxBytes := make([]byte, 4)
		binary.BigEndian.PutUint32(idxBytes, uint32(proposers[s])) // #nosec G115 -- validator index bounded
		buf = append(buf, idxBytes...)
	}

	// --- Attestation census ---
	countBytes := make([]byte, 4)
	binary.BigEndian.PutUint32(countBytes, uint32(len(atts))) // #nosec G115 -- census size bounded by protocol
	buf = append(buf, countBytes...)

	for _, att := range atts {
		// Slot (8 bytes)
		slotBytes := make([]byte, 8)
		binary.BigEndian.PutUint64(slotBytes, att.Slot)
		buf = append(buf, slotBytes...)

		// BeaconBlockRoot (32 bytes)
		buf = append(buf, att.BeaconBlockRoot[:]...)

		// SourceEpoch (8 bytes)
		sourceBytes := make([]byte, 8)
		binary.BigEndian.PutUint64(sourceBytes, att.Source.Epoch)
		buf = append(buf, sourceBytes...)

		// TargetEpoch (8 bytes)
		targetBytes := make([]byte, 8)
		binary.BigEndian.PutUint64(targetBytes, att.Target.Epoch)
		buf = append(buf, targetBytes...)

		// ValidatorIndex (4 bytes)
		idxBytes := make([]byte, 4)
		binary.BigEndian.PutUint32(idxBytes, uint32(att.ValidatorIndex)) // #nosec G115 -- ValidatorIndex bounded by protocol
		buf = append(buf, idxBytes...)
		if v2 {
			sigIdxBytes := make([]byte, 4)
			binary.BigEndian.PutUint32(sigIdxBytes, uint32(att.SigningIndex)) // #nosec G115 -- bounded index
			buf = append(buf, sigIdxBytes...)
		}

		// Signature length (2 bytes) + signature
		sigLenBytes := make([]byte, 2)
		binary.BigEndian.PutUint16(sigLenBytes, uint16(len(att.Signature))) // #nosec G115 -- signature length bounded
		buf = append(buf, sigLenBytes...)
		buf = append(buf, att.Signature...)
	}

	return buf
}

// DeserializeAttestationCensus parses the block-header census format produced
// by SerializeAttestationCensus back into consensus attestations plus the
// per-slot committed proposer table. Bounds-checked so malformed/truncated
// payloads return an error instead of panicking.
func DeserializeAttestationCensus(data []byte) ([]*Attestation, map[uint64]int, error) {
	// A nil census (header carries no attestation data) is a valid empty set:
	// epochs with no attestations produce no rewards. Do not fail on it.
	if data == nil {
		return []*Attestation{}, nil, nil
	}
	// A non-nil but truncated payload (< 8 bytes: propCount(4) + attCount(4))
	// is malformed.
	if len(data) < 8 {
		return nil, nil, fmt.Errorf("attestation census too short: %d bytes", len(data))
	}
	isV2 := binary.BigEndian.Uint32(data[:4]) == censusV2Magic
	if isV2 {
		if len(data) < 12 {
			return nil, nil, fmt.Errorf("attestation census v2 too short: %d bytes", len(data))
		}
		data = data[4:]
	}

	// --- Proposer table ---
	// R8-GHSA-xqjr-fgq2-8gwp: bound the count BEFORE allocating. The counted
	// map reservation previously used the unvalidated header word, so an
	// 8-byte payload with proposerCount=0xFFFFFFFF attempted a multi-GB
	// allocation before the truncation check below could reject it.
	rawProposerCount := binary.BigEndian.Uint32(data[:4])
	if rawProposerCount > SlotsPerEpoch {
		return nil, nil, fmt.Errorf("attestation census: proposer count %d exceeds slots per epoch %d",
			rawProposerCount, SlotsPerEpoch)
	}
	proposerCount := int(rawProposerCount)
	proposers := make(map[uint64]int, proposerCount)
	offset := 4
	for i := 0; i < proposerCount; i++ {
		if offset+12 > len(data) {
			return nil, nil, fmt.Errorf("attestation census: proposer entry %d truncated", i)
		}
		slot := binary.BigEndian.Uint64(data[offset : offset+8])
		rawIdx := binary.BigEndian.Uint32(data[offset+8 : offset+12])
		if rawIdx > 0x7FFFFFFF {
			return nil, nil, fmt.Errorf("attestation census: proposer index %d exceeds max int32", rawIdx)
		}
		proposers[slot] = int(rawIdx)
		offset += 12
	}

	// --- Attestation list ---
	if offset+4 > len(data) {
		return nil, nil, fmt.Errorf("attestation census: attestation count truncated")
	}
	count := int(binary.BigEndian.Uint32(data[offset : offset+4]))
	offset += 4
	// Defensive upper bound: each attestation is at least 60 fixed bytes plus
	// 2-byte sigLen. A count that would exceed the buffer is malformed.
	if count < 0 || 4+count*62 > len(data) {
		return nil, nil, fmt.Errorf("attestation census count %d inconsistent with payload length %d", count, len(data))
	}

	atts := make([]*Attestation, 0, count)
	for i := 0; i < count; i++ {
		if offset+60 > len(data) {
			return nil, nil, fmt.Errorf("attestation census: attestation %d truncated", i)
		}
		att := &Attestation{
			Slot: binary.BigEndian.Uint64(data[offset : offset+8]),
			Source: AttestationCheckpoint{
				Epoch: binary.BigEndian.Uint64(data[offset+40 : offset+48]),
			},
			Target: AttestationCheckpoint{
				Epoch: binary.BigEndian.Uint64(data[offset+48 : offset+56]),
			},
		}
		copy(att.BeaconBlockRoot[:], data[offset+8:offset+40])

		rawIdx := binary.BigEndian.Uint32(data[offset+56 : offset+60])
		if rawIdx > 0x7FFFFFFF {
			return nil, nil, fmt.Errorf("attestation census: validator index %d exceeds max int32", rawIdx)
		}
		att.ValidatorIndex = int(rawIdx)
		offset += 60
		if isV2 {
			if offset+4 > len(data) {
				return nil, nil, fmt.Errorf("attestation census: attestation %d signing index truncated", i)
			}
			rawSigIdx := binary.BigEndian.Uint32(data[offset : offset+4])
			if rawSigIdx > 0x7FFFFFFF {
				return nil, nil, fmt.Errorf("attestation census: signing index %d exceeds max int32", rawSigIdx)
			}
			att.SigningIndex = int(rawSigIdx)
			att.HasSigningIndex = true
			offset += 4
		}

		if offset+2 > len(data) {
			return nil, nil, fmt.Errorf("attestation census: attestation %d signature length truncated", i)
		}
		sigLen := int(binary.BigEndian.Uint16(data[offset : offset+2]))
		offset += 2
		if offset+sigLen > len(data) {
			return nil, nil, fmt.Errorf("attestation census: attestation %d signature truncated", i)
		}
		att.Signature = make([]byte, sigLen)
		copy(att.Signature, data[offset:offset+sigLen])
		offset += sigLen

		atts = append(atts, att)
	}

	return atts, proposers, nil
}

// ============================================================================
// CENSUS-VERIFY activation gate (GHSA-vgrq-2x72-7m5h / QNT-01 fix)
// ============================================================================
//
// GHSA-vgrq-2x72-7m5h (HIGH): the epoch-boundary attestation census carried in
// Header.Attestations was never signature-verified. SerializeAttestationCensus
// deliberately omits the three fields the attestation signature binds
// (Source.Root, Target.Root, KeyVersion), so the serialized census could not
// be verified even in principle, and an epoch-boundary proposer could embed
// fabricated census entries (arbitrary or empty signatures) that redirect
// attester rewards, the proposer pool, and inactivity penalties.
//
// The fix keeps the wire format BYTE-IDENTICAL (no hard fork) and instead
// reconstructs the omitted fields from consensus state at settlement time:
//
//   - Target.Root is the canonical epoch boundary root recorded for the
//     attestation's target epoch (getEpochBlockRootLocked), the exact value
//     CreateAttestation signs (validator.go) and tryUpdateFinality enforces
//     (qpos_finality.go R105-FINALITY-TARGET-BINDING).
//   - Source.Root is the canonical epoch boundary root recorded for the
//     attestation's source epoch — the exact value the gossip intake gate
//     (ProcessAttestation, CONS-003) already requires. Source.Epoch == 0
//     (genesis-justified, exempt from CONS-003) is verified against both the
//     recorded genesis boundary root and the zero hash.
//   - KeyVersion is node-local signer state and is NOT chain-derived, so the
//     verifier tries a small fixed candidate range (see
//     maxCensusVerifyKeyVersionCandidates). The candidate range is a compile
//     time constant, so every node derives the same verdict for the same
//     census — acceptance is "the signature verifies under SOME candidate",
//     which is deterministic.
//
// A census entry is accepted only if its Dilithium3 signature verifies over
// buildAttestationMessage evaluated with the reconstructed roots (byte-for-
// byte the message the validator signed). An entry with an empty signature,
// an out-of-range index, a slot outside the rewarded epoch, or an epoch-
// inconsistent Source/Target pair is rejected outright. Fail-closed: any
// single failing entry fails the whole census, and a census that fails
// verification must never reach settlement (the node layer rejects the block
// or voids the epoch's rewards — deterministically, on every node).
//
// Like every other consensus-semantic switch in this file
// (CENSUS-PROP-STRICT, M4-F4 canonical order), the strict verification is
// gated by an activation epoch. 0 (the default) disables census verification
// for EVERY epoch, which is required so that from-zero replay of chain
// history reproduces the canonical state roots: historical boundary blocks
// embed attestations signed under retired signing formats (pre-F1-6 120-byte
// messages, pre-R42-P4 per-slot Target.Root) that this verifier cannot and
// must not re-verify. The value
// (node.Config.EpochRewardsCensusVerifyActivationEpoch) must be identical on
// every node of the network and armed only at a coordinated upgrade pointing
// at a FUTURE epoch — a divergent value changes block validity at the
// activation boundary and forks the chain.
var epochRewardsCensusVerifyActivation atomic.Uint64

// ============================================================================
// CENSUS-SIGNING-INDEX activation gate (census v2)
// ============================================================================
//
// Commit 4f11aa9 made the epoch census carry the pre-canonical signing index
// and introduced a v2 magic header. Emitting v2 without a coordinated upgrade
// forked mainnet on 2026-12-28: old nodes parse the magic as an impossible
// proposer count and reject the boundary block. v2 is therefore gated behind
// a network-coordinated activation epoch; 0 (the default) keeps the legacy v1
// wire format byte-for-byte identical for every epoch.
var epochRewardsCensusSigningIndexActivation atomic.Uint64

// SetEpochRewardsCensusSigningIndexActivation installs the first epoch whose
// census uses v2 (SigningIndex + magic). 0 disables v2 for every epoch.
func SetEpochRewardsCensusSigningIndexActivation(epoch uint64) {
	epochRewardsCensusSigningIndexActivation.Store(epoch)
}

// EpochRewardsCensusSigningIndexActivation returns the configured epoch (0 = disabled).
func EpochRewardsCensusSigningIndexActivation() uint64 {
	return epochRewardsCensusSigningIndexActivation.Load()
}

// EpochRewardsCensusSigningIndexActive reports whether epoch may use v2 census.
func EpochRewardsCensusSigningIndexActive(epoch uint64) bool {
	a := epochRewardsCensusSigningIndexActivation.Load()
	return a != 0 && epoch >= a
}

// SetEpochRewardsCensusVerifyActivation installs the activation epoch for
// census signature verification. 0 keeps census settlement unverified (legacy
// behavior). It must be set from node startup config before any block is
// applied or produced.
func SetEpochRewardsCensusVerifyActivation(epoch uint64) {
	epochRewardsCensusVerifyActivation.Store(epoch)
}

// EpochRewardsCensusVerifyActivation returns the configured activation epoch
// (0 = census verification disabled for every epoch).
func EpochRewardsCensusVerifyActivation() uint64 {
	return epochRewardsCensusVerifyActivation.Load()
}

// EpochRewardsCensusVerifyActive reports whether the rewarded epoch is subject
// to fail-closed census signature verification.
func EpochRewardsCensusVerifyActive(epoch uint64) bool {
	activation := epochRewardsCensusVerifyActivation.Load()
	return activation != 0 && epoch >= activation
}

// ============================================================================
// CENSUS-PROPOSER-VERIFY activation gate
// ============================================================================
//
// R59-CENSUS-PROP embedded a slot->proposer index table in the on-chain
// census so proposer rewards could be reproduced from the header alone. The
// settlement verifier authenticated every attestation entry, but only
// range-checked the proposer table: an epoch-boundary proposer could map every
// attested slot to its own canonical index and redirect the entire proposer
// reward pool (audit run-2 finding
// audit2/census-proposer-table-unauthenticated).
//
// From this activation epoch onward, every proposer-table entry must equal the
// deterministically elected proposer for that slot, translated into the same
// canonical reward index domain the reward formula credits. Missing entries
// void the slot's proposer share; extra slots outside the rewarded epoch are
// rejected. The producer-side filter applies the same predicate, so
// an honest producer never embeds an entry the network will reject.
//
// 0 (the default) keeps the legacy range-only check for EVERY epoch, which is
// required so from-zero replay of historical boundary blocks reproduces the
// canonical state roots. The value
// (node.Config.EpochRewardsCensusProposerVerifyActivationEpoch) must be
// identical on every node and armed only at a coordinated upgrade pointing at
// a future epoch.
var epochRewardsCensusProposerVerifyActivation atomic.Uint64

// SetEpochRewardsCensusProposerVerifyActivation installs the activation epoch
// for deterministic election binding of the census proposer table. 0 keeps the
// legacy range-only check. Must be set from node startup config before any
// block is applied or produced.
func SetEpochRewardsCensusProposerVerifyActivation(epoch uint64) {
	epochRewardsCensusProposerVerifyActivation.Store(epoch)
}

// EpochRewardsCensusProposerVerifyActivation returns the configured activation
// epoch (0 = legacy range-only proposer table check).
func EpochRewardsCensusProposerVerifyActivation() uint64 {
	return epochRewardsCensusProposerVerifyActivation.Load()
}

// EpochRewardsCensusProposerVerifyActive reports whether proposer-table
// entries for the rewarded epoch must match the deterministic election.
func EpochRewardsCensusProposerVerifyActive(epoch uint64) bool {
	activation := epochRewardsCensusProposerVerifyActivation.Load()
	return activation != 0 && epoch >= activation
}

// maxCensusVerifyKeyVersionCandidates bounds the KeyVersion candidate search.
// KeyVersion is the signer's node-local key version (qpos_keyversion.go) and
// is deliberately NOT carried in the census wire format, so the verifier must
// reconstruct it. Key versions are small monotonically increasing counters
// (the default is 0; rotation is rare), so a fixed range of 8 candidates
// covers every realistic deployment while keeping the per-entry verification
// cost bounded (8 Dilithium3 verifications worst case, ~1ms each). The bound
// is a compile time constant so every node searches the SAME candidate set —
// the verdict for a given census is therefore identical on every node. A
// validator running KeyVersion >= 8 cannot produce verifiable census entries
// (the producer-side filter drops them; its rewards for that epoch are voided
// — an operations concern, never a safety one).
const maxCensusVerifyKeyVersionCandidates = 8

// censusVerifyWorkers is the size of the parallel signature-verification
// worker pool used by VerifyAttestationCensus. Cost model, stated honestly:
// every census entry prepares up to 8 KeyVersion candidates (16 for the
// Source.Epoch == 0 genesis-root case), and each Dilithium3 verification
// costs ~1ms, so a worst-case full 1024-entry census costs 1024*8 ≈ 8k
// verifications ≈ 8s sequentially, or ~1-2s on 8 workers — paid once per
// epoch boundary block. The typical case is far cheaper (key version 0, the
// default, is tried first and hits for every honestly signed entry). There is
// deliberately NO early-exit on first candidate success: workers race
// candidates and the per-entry verdict is "at least one candidate verified",
// which keeps the verdict identical on every node without ordering hazards.
const censusVerifyWorkers = 8

// censusVerifyJob is one prepared signature-verification candidate: the
// validator public key, the reconstructed 162-byte signed message, and the
// census entry's signature.
type censusVerifyJob struct {
	entry  int
	pubKey *crypto.PublicKey
	msg    []byte
	sig    []byte
}

// censusVerifyResult reports whether one candidate job verified.
type censusVerifyResult struct {
	entry int
	ok    bool
}

// buildCensusVerificationLocked validates every census entry structurally and
// prepares the signature-verification candidate jobs for the entries that
// pass the structural stage. Caller MUST hold q.mu (at least RLock).
//
// The structural checks mirror the gossip intake gate (ProcessAttestation)
// restricted to properties every stored attestation provably satisfies, so
// honest producers never embed an entry the consumer would reject:
//   - non-empty signature (ProcessAttestation rejects empty signatures),
//   - slot inside the rewarded epoch, Target.Epoch == SlotToEpoch(slot),
//     Source.Epoch < Target.Epoch (ProcessAttestation epoch checks),
//   - validator index inside the canonical reward order (the index domain the
//     census carries after CanonicalizeCensusIndices; M4-F4),
//   - Source.Root/Target.Root reconstruction from the recorded canonical
//     epoch boundary roots (CONS-003 intake gate for Source.Epoch > 0).
//
// Deliberately NOT checked here: committee membership, Active flag, and the
// slashed set. Committee election and the live validator order are node-local
// derivations that can diverge across honest nodes (M4-F4 insertion-history
// divergence), so enforcing them at settlement time could reject honest
// boundary blocks and fork the chain. The signature itself binds the claimed
// ValidatorIndex to the validator's key, so fabrication is already impossible
// without them: an attacker cannot redirect rewards to an index whose
// validator did not sign. Slashed/inactive handling stays with the reward
// formula (computeEpochRewardsUnlocked), which already skips slashed
// validators — keeping this verifier's verdict independent of mid-epoch slash
// state changes preserves byte-identical reward arithmetic.
func (q *QPOS) buildCensusVerificationLocked(epoch uint64, canonicalValidators []*Validator, census []*Attestation) ([]error, []censusVerifyJob) {
	entryErrs := make([]error, len(census))
	jobs := make([]censusVerifyJob, 0, len(census))
	startSlot := EpochStartSlot(epoch)
	endSlot := startSlot + SlotsPerEpoch - 1

	// The genesis boundary root (when recorded) is an additional Source.Root
	// candidate for Source.Epoch == 0 entries, which CONS-003 exempts from
	// the canonical-root binding.
	genesisRoot := q.getEpochBlockRootLocked(0)

	for i, att := range census {
		if att == nil {
			entryErrs[i] = fmt.Errorf("nil attestation")
			continue
		}
		if len(att.Signature) == 0 {
			entryErrs[i] = fmt.Errorf("empty signature")
			continue
		}
		if att.Slot < startSlot || att.Slot > endSlot {
			entryErrs[i] = fmt.Errorf("slot %d outside rewarded epoch %d range [%d,%d]",
				att.Slot, epoch, startSlot, endSlot)
			continue
		}
		if att.Target.Epoch != SlotToEpoch(att.Slot) {
			entryErrs[i] = fmt.Errorf("target epoch %d does not match slot epoch %d",
				att.Target.Epoch, SlotToEpoch(att.Slot))
			continue
		}
		if att.Source.Epoch >= att.Target.Epoch {
			entryErrs[i] = fmt.Errorf("source epoch %d not before target epoch %d",
				att.Source.Epoch, att.Target.Epoch)
			continue
		}
		if att.ValidatorIndex < 0 || att.ValidatorIndex >= len(canonicalValidators) {
			entryErrs[i] = fmt.Errorf("validator index %d out of range [0,%d)",
				att.ValidatorIndex, len(canonicalValidators))
			continue
		}

		// Reconstruct Target.Root: the canonical boundary root of the
		// attestation's own epoch. Fail-closed when unrecorded.
		targetRoot := q.getEpochBlockRootLocked(att.Target.Epoch)
		if targetRoot == (types.Hash{}) {
			entryErrs[i] = fmt.Errorf("canonical boundary root for target epoch %d not recorded",
				att.Target.Epoch)
			continue
		}

		// Reconstruct Source.Root candidates.
		var sourceRoots []types.Hash
		if att.Source.Epoch > 0 {
			sourceRoot := q.getEpochBlockRootLocked(att.Source.Epoch)
			if sourceRoot == (types.Hash{}) {
				entryErrs[i] = fmt.Errorf("canonical boundary root for source epoch %d not recorded",
					att.Source.Epoch)
				continue
			}
			sourceRoots = []types.Hash{sourceRoot}
		} else {
			// CONS-003 exempts Source.Epoch == 0 from the canonical-root
			// binding (the genesis root is fixed at startup, not from
			// epochBlockRoots). Try both plausible genesis-justified roots.
			sourceRoots = []types.Hash{{}}
			if genesisRoot != (types.Hash{}) {
				sourceRoots = append(sourceRoots, genesisRoot)
			}
		}

		// Resolve the signing public key exactly as the gossip intake gate
		// does (verifyAttestationSignature): revoked identities are rejected,
		// and a promoted session key effective at att.Target.Epoch replaces
		// the individual key.
		validator := canonicalValidators[att.ValidatorIndex]
		if q.IsValidatorRevokedAtEpoch(validator.Address, att.Target.Epoch) {
			entryErrs[i] = fmt.Errorf("validator %d identity is revoked at epoch %d", att.ValidatorIndex, att.Target.Epoch)
			continue
		}
		pubKeyBytes := validator.PublicKeyBytes
		if sessionPK, ok := q.EffectiveSessionPubKey(validator.Address, att.Target.Epoch); ok {
			pubKeyBytes = sessionPK
		}
		if len(pubKeyBytes) == 0 {
			entryErrs[i] = fmt.Errorf("validator %d has no public key bytes", att.ValidatorIndex)
			continue
		}
		pubKey, err := crypto.PublicKeyFromBytes(pubKeyBytes)
		if err != nil {
			entryErrs[i] = fmt.Errorf("invalid public key for validator %d: %v", att.ValidatorIndex, err)
			continue
		}

		// Prepare one candidate job per (sourceRoot, keyVersion) pair. The
		// entry passes if ANY candidate verifies.
		for _, sourceRoot := range sourceRoots {
			for kv := uint64(0); kv < maxCensusVerifyKeyVersionCandidates; kv++ {
				candidate := &Attestation{
					Slot:            att.Slot,
					BeaconBlockRoot: att.BeaconBlockRoot,
					Source:          AttestationCheckpoint{Epoch: att.Source.Epoch, Root: sourceRoot},
					Target:          AttestationCheckpoint{Epoch: att.Target.Epoch, Root: targetRoot},
					ValidatorIndex:  signingIndex(att),
					Signature:       att.Signature,
					KeyVersion:      kv,
				}
				jobs = append(jobs, censusVerifyJob{
					entry:  i,
					pubKey: pubKey,
					msg:    buildAttestationMessage(candidate),
					sig:    att.Signature,
				})
			}
		}
	}

	return entryErrs, jobs
}

// signingIndex returns the index the attestation signature was computed over
// (the pre-canonicalization live index when present).
func signingIndex(att *Attestation) int {
	if att.HasSigningIndex {
		return att.SigningIndex
	}
	return att.ValidatorIndex
}

// verifyCensusProposerTableLocked structurally validates the committed
// proposer table: every index must resolve inside the canonical reward order
// the reward formula resolves against. Malformed entries are fail-closed at
// settlement. Caller MUST hold q.mu (at least RLock).
func verifyCensusProposerTableLocked(proposers map[uint64]int, canonicalLen int) error {
	if len(proposers) == 0 {
		return nil
	}
	slots := make([]uint64, 0, len(proposers))
	for s := range proposers {
		slots = append(slots, s)
	}
	sort.Slice(slots, func(i, j int) bool { return slots[i] < slots[j] })
	for _, s := range slots {
		idx := proposers[s]
		if idx < 0 || idx >= canonicalLen {
			return fmt.Errorf("proposer table entry for slot %d: index %d out of range [0,%d)",
				s, idx, canonicalLen)
		}
	}
	return nil
}

// expectedCensusProposerTable computes the deterministically elected proposer
// index for each requested slot under q's current consensus state. The result
// is expressed in the SAME canonical reward index domain the census consumer
// uses (CanonicalRewardValidators). Slots with no eligible proposer are absent
// from the returned map.
//
// Caller MUST NOT hold q.mu; the method takes the full lock because the
// weighted-proposer cache may be built on a miss, matching
// GetProposerIndexForSlot's lock discipline.
func (q *QPOS) expectedCensusProposerTable(epoch uint64, slots []uint64) map[uint64]int {
	expected := make(map[uint64]int, len(slots))
	if q == nil || len(slots) == 0 {
		return expected
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.validators == nil || q.VDFSeedStopped(epoch) {
		return expected
	}
	live := q.validators.Validators()
	if len(live) == 0 {
		return expected
	}
	var canonicalIndex map[types.Address]int
	if EpochRewardsUseCanonicalOrder(epoch) {
		canonical := SortValidatorsByAddress(live)
		canonicalIndex = make(map[types.Address]int, len(canonical))
		for i, v := range canonical {
			if v != nil {
				canonicalIndex[v.Address] = i
			}
		}
	}
	for _, slot := range slots {
		idx := q.getProposerIndexForSlotUnlocked(slot, q.validators)
		if idx < 0 || idx >= len(live) || live[idx] == nil {
			continue
		}
		if canonicalIndex != nil {
			ci, ok := canonicalIndex[live[idx].Address]
			if !ok {
				continue
			}
			idx = ci
		} else if idx >= len(live) {
			continue
		}
		expected[slot] = idx
	}
	return expected
}

// verifyCensusProposerTableElected binds every entry of the committed proposer
// table to the deterministic proposer election for that slot. It enforces the
// CENSUS-PROPOSER-VERIFY activation gate; callers must not hold q.mu.
func (q *QPOS) verifyCensusProposerTableElected(epoch uint64, proposers map[uint64]int) error {
	if len(proposers) == 0 {
		return nil
	}
	slots := make([]uint64, 0, len(proposers))
	for slot := range proposers {
		slots = append(slots, slot)
	}
	sort.Slice(slots, func(i, j int) bool { return slots[i] < slots[j] })

	startSlot := EpochStartSlot(epoch)
	endSlot := startSlot + SlotsPerEpoch - 1
	for _, slot := range slots {
		if slot < startSlot || slot > endSlot {
			return fmt.Errorf("proposer table entry for slot %d: slot outside rewarded epoch %d ([%d,%d])",
				slot, epoch, startSlot, endSlot)
		}
	}

	expected := q.expectedCensusProposerTable(epoch, slots)
	for _, slot := range slots {
		idx := proposers[slot]
		elected, ok := expected[slot]
		if !ok {
			return fmt.Errorf("proposer table entry for slot %d: no elected proposer available", slot)
		}
		if idx != elected {
			return fmt.Errorf("proposer table entry for slot %d: index %d does not match elected proposer %d",
				slot, idx, elected)
		}
	}
	return nil
}

// filterCensusProposerTable keeps only entries that pass the proposer-table
// gate for the requested epoch. It returns the filtered table and the number of
// dropped entries. Caller must not hold q.mu.
func (q *QPOS) filterCensusProposerTable(epoch uint64, proposers map[uint64]int, canonicalLen int, elected bool) (map[uint64]int, int) {
	if len(proposers) == 0 {
		return proposers, 0
	}
	slots := make([]uint64, 0, len(proposers))
	for slot := range proposers {
		slots = append(slots, slot)
	}
	sort.Slice(slots, func(i, j int) bool { return slots[i] < slots[j] })

	var expected map[uint64]int
	if elected {
		expected = q.expectedCensusProposerTable(epoch, slots)
	}
	startSlot := EpochStartSlot(epoch)
	endSlot := startSlot + SlotsPerEpoch - 1

	kept := make(map[uint64]int, len(proposers))
	dropped := 0
	for _, slot := range slots {
		idx := proposers[slot]
		if idx < 0 || idx >= canonicalLen {
			qposAdvLogger.Warnf("epoch %d census build: dropping proposer table entry for slot %d (index %d out of range)",
				epoch, slot, idx)
			dropped++
			continue
		}
		if !elected {
			kept[slot] = idx
			continue
		}
		if slot < startSlot || slot > endSlot {
			qposAdvLogger.Warnf("epoch %d census build: dropping proposer table entry for slot %d (slot outside rewarded epoch)",
				epoch, slot)
			dropped++
			continue
		}
		electedIdx, ok := expected[slot]
		if !ok || idx != electedIdx {
			qposAdvLogger.Warnf("epoch %d census build: dropping proposer table entry for slot %d (index %d does not match elected proposer %d)",
				epoch, slot, idx, electedIdx)
			dropped++
			continue
		}
		kept[slot] = idx
	}
	if dropped == 0 {
		return proposers, 0
	}
	return kept, dropped
}

// verifyCensusSignatures runs the prepared candidate jobs through a parallel
// Dilithium3 verification pool. An entry passes if at least ONE of its
// candidate messages verifies; the returned per-entry slice carries an error
// for every entry whose full candidate set failed. Candidates are grouped per
// entry so a failed candidate never shadows a passing one, and results are
// collected through a channel so workers never share writable memory.
func verifyCensusSignatures(jobs []censusVerifyJob, entryCount int) []error {
	sigErrs := make([]error, entryCount)
	if entryCount == 0 {
		return sigErrs
	}
	if len(jobs) == 0 {
		for i := range sigErrs {
			if sigErrs[i] == nil {
				sigErrs[i] = fmt.Errorf("no verifiable signature candidate")
			}
		}
		return sigErrs
	}

	passed := make([]bool, entryCount)
	numWorkers := censusVerifyWorkers
	if len(jobs) < numWorkers {
		numWorkers = len(jobs)
	}

	jobsCh := make(chan censusVerifyJob, len(jobs))
	results := make(chan censusVerifyResult, len(jobs))
	var wg sync.WaitGroup
	for w := 0; w < numWorkers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// R7-P3 pattern: a panic in one verification job must not take
			// down the node; the candidate simply does not pass.
			defer func() {
				if r := recover(); r != nil {
					qposAdvLogger.Errorf("panic in census signature verification worker: %v", r)
				}
			}()
			for job := range jobsCh {
				results <- censusVerifyResult{entry: job.entry, ok: crypto.Verify(job.pubKey, job.msg, job.sig)}
			}
		}()
	}
	for _, job := range jobs {
		jobsCh <- job
	}
	close(jobsCh)
	go func() {
		wg.Wait()
		close(results)
	}()
	for result := range results {
		if result.ok {
			passed[result.entry] = true
		}
	}

	for i := range sigErrs {
		if !passed[i] {
			sigErrs[i] = fmt.Errorf("Dilithium3 signature verification failed for census entry %d (no candidate matched)", i)
		}
	}
	return sigErrs
}

// VerifyAttestationCensus is the fail-closed settlement gate for an epoch-
// boundary attestation census (GHSA-vgrq-2x72-7m5h). It verifies EVERY entry
// of the deserialized census against the chain-derived signed payload before
// the census may influence epoch rewards: structural checks first, then the
// reconstructed-root signature verification, then the committed proposer
// table. A nil error means the census is authentic; any error means the
// census is untrustworthy and the caller MUST NOT settle rewards from it
// (the node layer rejects the block or voids the epoch's rewards — the same
// verdict on every node, because the gate is a pure function of chain state).
//
// epoch is the rewarded (previous) epoch of the boundary block. census and
// proposers are the outputs of DeserializeAttestationCensus. Attestation
// entries are verified at or after the CENSUS-VERIFY activation epoch and the
// proposer table is bound to the deterministic election at or after the
// CENSUS-PROPOSER-VERIFY activation epoch; each gate is independent and both
// leave historical settlement unchanged while unarmed.
func (q *QPOS) VerifyAttestationCensus(epoch uint64, census []*Attestation, proposers map[uint64]int) error {
	censusVerify := EpochRewardsCensusVerifyActive(epoch)
	proposerVerify := EpochRewardsCensusProposerVerifyActive(epoch)
	if !censusVerify && !proposerVerify {
		return nil
	}
	if len(census) == 0 && len(proposers) == 0 {
		return nil
	}

	var entryErrs []error
	var jobs []censusVerifyJob
	var canonicalLen int
	if censusVerify {
		q.mu.RLock()
		canonicalValidators := CanonicalRewardValidators(epoch, q.validators.Validators())
		canonicalLen = len(canonicalValidators)
		entryErrs, jobs = q.buildCensusVerificationLocked(epoch, canonicalValidators, census)
		q.mu.RUnlock()
	} else {
		q.mu.RLock()
		canonicalLen = len(CanonicalRewardValidators(epoch, q.validators.Validators()))
		q.mu.RUnlock()
	}

	// Deterministic error order: structural failures first (by entry index),
	// then the proposer table, then signature failures.
	for i, err := range entryErrs {
		if err != nil {
			return fmt.Errorf("census attestation %d: %w", i, err)
		}
	}
	propErr := verifyCensusProposerTableLocked(proposers, canonicalLen)
	if propErr == nil && proposerVerify {
		propErr = q.verifyCensusProposerTableElected(epoch, proposers)
	}
	if propErr != nil {
		return propErr
	}
	if !censusVerify {
		return nil
	}
	sigErrs := verifyCensusSignatures(jobs, len(census))
	for i, err := range sigErrs {
		if err != nil {
			return fmt.Errorf("census attestation %d: %w", i, err)
		}
	}
	return nil
}

// FilterVerifiableCensus is the producer-side counterpart of
// VerifyAttestationCensus and uses the SAME per-entry predicate (same
// constructor on both sides). The epoch-boundary proposer runs it over the
// assembled census before serialization, so an honest proposer only embeds
// entries the whole network will verify; fabricated or unverifiable entries
// and proposer-table entries that fail the active election-binding gate are
// dropped at build time instead of poisoning the boundary block. With both
// gates unarmed the inputs are returned unchanged.
func (q *QPOS) FilterVerifiableCensus(epoch uint64, census []*Attestation, proposers map[uint64]int) ([]*Attestation, map[uint64]int) {
	censusVerify := EpochRewardsCensusVerifyActive(epoch)
	proposerVerify := EpochRewardsCensusProposerVerifyActive(epoch)
	if !censusVerify && !proposerVerify {
		return census, proposers
	}
	if len(census) == 0 && len(proposers) == 0 {
		return census, proposers
	}

	var entryErrs []error
	var jobs []censusVerifyJob
	var canonicalLen int
	if censusVerify {
		q.mu.RLock()
		canonicalValidators := CanonicalRewardValidators(epoch, q.validators.Validators())
		canonicalLen = len(canonicalValidators)
		entryErrs, jobs = q.buildCensusVerificationLocked(epoch, canonicalValidators, census)
		q.mu.RUnlock()
	} else {
		q.mu.RLock()
		canonicalLen = len(CanonicalRewardValidators(epoch, q.validators.Validators()))
		q.mu.RUnlock()
	}

	keptAtts := census
	if censusVerify && len(census) > 0 {
		keptAtts = make([]*Attestation, 0, len(census))
		sigErrs := verifyCensusSignatures(jobs, len(census))
		for i, att := range census {
			if att == nil {
				continue
			}
			var failure error
			if entryErrs[i] != nil {
				failure = entryErrs[i]
			} else if sigErrs[i] != nil {
				failure = sigErrs[i]
			}
			if failure == nil {
				keptAtts = append(keptAtts, att)
				continue
			}
			qposAdvLogger.Warnf("epoch %d census build: dropping unverifiable attestation entry %d (validator %d, slot %d): %v",
				epoch, i, att.ValidatorIndex, att.Slot, failure)
		}
	}

	keptProposers, _ := q.filterCensusProposerTable(epoch, proposers, canonicalLen, proposerVerify)
	return keptAtts, keptProposers
}
