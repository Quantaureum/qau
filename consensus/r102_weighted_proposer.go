// Quantaureum Node source, version 1.0.0.
package consensus

import (
	"encoding/binary"
	"math/big"
	"sort"

	logging "github.com/quantaureum/qau/log"
	"github.com/quantaureum/qau/types"
	"golang.org/x/crypto/sha3"
)

// R102-WEIGHTED-PROPOSER (2026-08-30)
//
// LEGACY DEFECT: the Fisher-Yates shuffle assigns each of the 32 slots of an
// epoch to exactly one validator, uniformly at random, IGNORING stake. At
// n=6 genesis validators that is harmless, but the door was left open:
// MinStakeAmount is 32 QAU, so beyond 32 validators one attacker wallet
// holding 640_000 QAU (20_000 × 32) would control ~50% of ALL block
// production and ~50% of attester seats while 6 genesis validators (36_000
// QAU real stake) would hold 0.03%. Gigacat-style sybils are free under
// uniform election.
//
// Ethereum pattern (adopted, adapted): weight election by effective stake.
// Variant B (design doc docs/qpos-weighted-consensus-plan.md): ONE validator
// index per address, weight = its live stake (no per-32-QAU index splitting,
// which would require no-op staking-contract churn). Block/attestation
// rewards remain per-index; over time they become stake-proportional because
// selection frequency is.
//
// Deterministic algorithm (byte-identical across nodes given the same
// validator set + epoch, both fully determined by the canonical chain):
//
//	target  = keccak256(epochSeed ‖ slotInEpoch ‖ attempt)  interpreted as
//	          uint256 mod totalWeight        (big.Int — exact, no floats)
//	prover  = first eligible validator whose cumulative weight exceeds target
//
// where epochSeed is EXACTLY the seed of the existing Fisher-Yates shuffle
// (keccak(epoch) for epochs 0-1 incl. genesis root mixing, keccak(epoch ‖
// epochVRFAccumulator[epoch-2]) from epoch 2 — reused via epochSeedLocked so
// there is ONE seed source, one cold-start signal, one cache lifecycle).
//
// Fork-sensitivity: proposer identity is cross-verified ("invalid block
// proposer"), so the cutover is epoch-gated (SetWeightedProposerCutover).
// All nodes must configure the SAME cutover epoch in node config. Before
// the cutover the code path is byte-identical to legacy.
//
// Residual pre-existing TOCTOU (NOT new): stakes change via staking-contract
// txs mid-epoch; the table is lazily built on first use per epoch and cached
// like the shuffle. Slashed/deactivated validators mid-epoch behave exactly
// as legacy (excluded at build; re-check at use).

// weightedEpochTable is the per-epoch stake-cumulative table over ELIGIBLE
// validators (Active && not slashed at build time). cum[i] is the exclusive
// prefix sum of stakes for idx[:i+1]  → target in [cum[i-1], cum[i]) picks
// idx[i]. Built under the QPOS write-lock, then read-only.
type weightedEpochTable struct {
	idx   []int      // eligible validator indices, canonical (ascending) order
	cum   []*big.Int // exclusive→inclusive cumulative stake; cum[len-1]=total
	total *big.Int   // totalWeight == cum[last]
}

// GetWeightedProposerCutover reports the configured cutover epoch
// (math.MaxUint64 when disabled).
func (q *QPOS) GetWeightedProposerCutover() uint64 {
	q.mu.RLock()
	defer q.mu.RUnlock()
	return q.weightedProposerCutover
}

// SetWeightedProposerCutover configures the epoch at which weighted proposer
// election activates. Call ONCE at node startup from config; all validators
// of a network MUST use the same value or the chain forks at the cutover.
func (q *QPOS) SetWeightedProposerCutover(epoch uint64) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.weightedProposerCutover = epoch
}

// weightedProposerEnabled reports (under any lock already held) whether the
// weighted regime applies to the given epoch.
func (q *QPOS) weightedProposerEnabled(epoch uint64) bool {
	return epoch >= q.weightedProposerCutover
}

// weightedProposerSelect runs the eligibility loop over the cached table
// using the Lock-free legacy pattern: the CALLER MUST NOT HOLD q.mu —
// eligibility helpers (IsSlashed / HasChambers / CanPropose) acquire RLock
// internally, exactly like the legacy proposer scan in GetProposerForSlot.
// Table/seed/validators are immutable snapshots captured earlier under the
// lock. Returns -1 when no eligible pick exists (equivalent to legacy
// "no active non-slashed proposer available").
//
// Attempt order (slashed/inactive → chambers) is SHARED with the census
// path (getProposerIndexForSlotUnlocked) so both derive identical picks
// whenever no chamber restriction changes the outcome.
func (q *QPOS) weightedProposerSelect(slot uint64, table *weightedEpochTable, seed types.Hash, validators *ValidatorSet) int {
	slotInEpoch := slot % SlotsPerEpoch
	if table == nil || table.total == nil || table.total.Sign() == 0 || len(table.idx) == 0 {
		return -1
	}
	cap_ := uint64(validators.Size())
	for attempt := uint64(0); attempt <= cap_; attempt++ {
		proposerIdx := weightedPickIndex(table, seed, slotInEpoch, attempt)
		if proposerIdx < 0 {
			return -1
		}
		// Same eligibility re-checks as the legacy path (defense in depth:
		// excluded at build, re-verified here at use time).
		if q.IsSlashed(proposerIdx) || !isValidatorActive(validators, proposerIdx) {
			continue
		}
		// Mirror the legacy path exactly: chamber restrictions only apply when
		// chambers are configured.
		if q.HasChambers() && !q.CanPropose(proposerIdx, slot) {
			continue
		}
		return proposerIdx
	}
	return -1
}

// weightedPickIndex is the PURE weighted selection: no lock assumptions, no
// stake/chamber checks, deterministic given (table, seed, slotInEpoch,
// attempt). Shared by the block path and the census path so both attempt
// sequences stay byte-identical.
// target = keccak(seed ‖ slotInEpoch ‖ attempt) mod totalWeight → first
// table index whose cumulative weight EXCEEDS target.
func weightedPickIndex(table *weightedEpochTable, seed types.Hash, slotInEpoch, attempt uint64) int {
	h := sha3.NewLegacyKeccak256()
	h.Write(seed[:])
	var tail [16]byte
	binary.BigEndian.PutUint64(tail[0:8], slotInEpoch)
	binary.BigEndian.PutUint64(tail[8:16], attempt)
	h.Write(tail[:])
	target := new(big.Int).SetBytes(h.Sum(nil))
	target.Mod(target, table.total)

	i := sort.Search(len(table.cum), func(i int) bool {
		return table.cum[i].Cmp(target) > 0
	})
	if i >= len(table.idx) {
		return -1 // numerically impossible (target < total) — defensive
	}
	return table.idx[i]
}

// buildWeightedEpochTableLocked constructs (or rebuilds) the cumulative table
// for `epoch`. Caller must hold q.mu (write lock). It mirrors the shuffle
// cache contract: entries are created on first use and dropped whenever the
// validator set changes (same call sites that clear shuffleCache).
func (q *QPOS) buildWeightedEpochTableLocked(epoch uint64) *weightedEpochTable {
	if q.weightedCumCache == nil {
		// Defensive: QPOS instances built via struct literal (some legacy
		// tests) skip NewQPOS and leave this map nil. The default cutover
		// keeps the weighted regime off anyway, but never panic.
		q.weightedCumCache = make(map[uint64]*weightedEpochTable)
	}
	if t, ok := q.weightedCumCache[epoch]; ok {
		return t
	}
	n := q.validators.Size()
	t := &weightedEpochTable{
		idx:   make([]int, 0, n),
		cum:   make([]*big.Int, 0, n),
		total: big.NewInt(0),
	}
	// R118-ETH-LIVENESS (2026-12-21): fold the epoch's liveness exclusion
	// into the table — an excluded validator carries zero proposer weight
	// for this epoch. Deterministic: the exclusion is derived from canonical
	// chain data via the provider, exactly as the legacy shuffle scan in
	// GetProposerForSlot / getProposerIndexForSlotUnlocked derives it.
	excluded := q.livenessGateSnapshotLocked().excluded(epoch, q.validators)
	running := big.NewInt(0)
	for i := 0; i < n; i++ {
		// Direct map read (caller holds the WRITE lock — IsSlashed would
		// self-RLock and deadlock here).
		if _, slashed := q.slashedValidators[i]; slashed || !isValidatorActive(q.validators, i) {
			continue
		}
		if len(excluded) > 0 {
			if addr, ok := q.validators.ValidatorAddressAt(i); ok {
				if _, isExcluded := excluded[addr]; isExcluded {
					continue
				}
			}
		}
		v := q.validators.GetValidatorByIndex(i)
		if v == nil || v.Stake == nil || v.Stake.Sign() <= 0 {
			continue
		}
		// R102 + effective-balance: weight is the validator's effective
		// balance (floored to EffectiveBalanceIncrement, capped at
		// MaxEffectiveBalance) once the cutover epoch is reached. The regime
		// is gated on the SAME cutover as the weighted proposer itself
		// (effectiveBalanceEnabled == weightedProposerEnabled), and this
		// table is only ever built inside the weightedProposerEnabled branch,
		// so consensusWeight here always returns the effective balance. Using
		// the shared helper keeps the weight definition single-sourced across
		// election, finality and fork-choice.
		w := q.consensusWeight(v.Stake, epoch)
		if w.Sign() <= 0 {
			// A positive stake below one full increment rounds to 0 effective
			// balance and carries no proposer weight (mirrors Ethereum).
			continue
		}
		t.idx = append(t.idx, i)
		running = running.Add(running, w)
		c := new(big.Int).Set(running)
		t.cum = append(t.cum, c)
		t.total = new(big.Int).Set(running)
	}
	// Prune old epochs the same spirit as the shuffle cache (which is per
	// hot-path replaced wholesale). Keep only the last 4 epochs to bound
	// memory under mid-epoch validator-set churn recomputations.
	for e := range q.weightedCumCache {
		if e+4 < epoch {
			delete(q.weightedCumCache, e)
		}
	}
	q.weightedCumCache[epoch] = t
	return t
}

// epochSeedLocked extracts the seed construction previously inlined in
// computeDeterministicShuffleForEpoch — DO NOT DIVERGE: both the legacy
// shuffle and the weighted proposer MUST derive from the identical seed
// bytes, including the cold-start signal. Caller holds at least the read
// lock; cold-start bookkeeping (coldStartEpochs marking) stays at the
// original call sites.
func (q *QPOS) epochSeedLocked(epoch uint64) (types.Hash, bool) {
	seedData := make([]byte, 8)
	binary.BigEndian.PutUint64(seedData[:8], epoch)
	coldStart := false
	if epoch >= 2 {
		srcEpoch := epoch - 2
		if vrfAcc := q.getEpochVRFAccumulatorLocked(srcEpoch); vrfAcc != (types.Hash{}) {
			seedData = append(seedData, vrfAcc[:]...)
			// VDF seed hardening (stage-2): mix VDF(acc[srcEpoch]) when the
			// feature is active for this shuffle epoch. Deterministic
			// cache-or-inline — async precompute and inline fallback produce
			// the same bytes, so the merge cannot fork (see vdf_seed.go).
			if vdfSeed, ok := q.vdfSeedFor(srcEpoch, vrfAcc); ok {
				seedData = append(seedData, vdfSeed[:]...)
			} else {
				// QR-21: FALLBACK — the hardened seed is unavailable for this
				// (epoch, accumulator) and the shuffle proceeds WITHOUT the
				// VDF component. This is a KNOWN per-node divergence fork
				// vector, self-acknowledged for the same design in
				// beacon_vdf.go (ErrVDFTimeout comment): the failure is
				// wall-clock/error dependent, so a node that fails while its
				// peers succeed derives a different seed for the same epoch.
				// Full fail-closed handling (refuse to elect from an
				// unhardened seed, which requires consensus-stop semantics)
				// is a follow-up; the fallback behavior itself is unchanged
				// here to avoid forking the running devnet. The seed for an
				// epoch is normally built once and cached, so in practice
				// this warning fires about once per affected epoch (repeat
				// fires only on cache rebuilds while the failure persists).
				// QR-21 harden: at/after the coordinated activation epoch,
				// pin this epoch as "stand down" instead of letting a single
				// node keep electing from the unhardened seed. The seed bytes
				// are deliberately left unchanged: if any path misses the
				// stop pin, all failing nodes still derive the same legacy
				// seed, so this branch cannot introduce a new fork vector.
				// Election entry points consult VDFSeedStopped and fail
				// closed (see consensus_hardening.go).
				// Only a genuine evaluation failure may stand the node down.
				// vdfSeedFor also reports ok=false when the VDF feature is
				// simply not configured for this epoch yet; pinning those
				// epochs would permanently halt every unconfigured network.
				if q.HardeningActive(epoch) && q.vdfSeedActiveFor(epoch) {
					q.MarkVDFSeedStopped(epoch)
					logging.Error("VDF seed unavailable after consensus hardening activation — standing down from proposer election for this epoch (QR-21)",
						map[string]any{"srcEpoch": srcEpoch, "shuffleEpoch": epoch})
				}
				// Log-noise discipline (R39 companion fix): when the VDF
				// hardening feature is not configured for this epoch, the
				// unhardened fallback is the steady-state posture on EVERY
				// node — uniform, so it carries no divergence risk and must
				// not spam WARN (a mainnet node logged 54k+ of these in a
				// week). The WARN is reserved for the genuinely dangerous
				// case: hardening IS configured but the seed is unavailable,
				// where per-node availability asymmetry can fork the election.
				if q.HardeningActive(epoch) {
					logging.Warn("VDF seed unavailable for accumulator epoch — proposer shuffle falling back to the unhardened seed; known divergence risk (QR-21)",
						map[string]any{"srcEpoch": srcEpoch})
				} else {
					logging.Debug("VDF seed hardening not configured for this epoch — proposer shuffle uses the unhardened seed (steady state)",
						map[string]any{"srcEpoch": srcEpoch})
				}
			}
		} else {
			coldStart = true
		}
	} else {
		if genesisRoot, ok := q.epochBlockRoots[0]; ok && genesisRoot != (types.Hash{}) {
			seedData = append(seedData, genesisRoot[:]...)
		}
	}
	h := sha3.NewLegacyKeccak256()
	h.Write(seedData)
	var seed types.Hash
	copy(seed[:], h.Sum(nil))
	return seed, coldStart
}
