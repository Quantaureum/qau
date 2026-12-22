// Quantaureum Node source, version 1.0.0.
package node

import (
	"bytes"
	"fmt"
	"math/big"
	"sort"

	"github.com/quantaureum/qau/consensus"
	"github.com/quantaureum/qau/economics"
	"github.com/quantaureum/qau/qaudb/state"
	"github.com/quantaureum/qau/txpool"
	"github.com/quantaureum/qau/types"
)

// EPOCH-PENALTY-ATOMICITY (audit run-2 finding
// audit2/epoch-penalty-outside-state-rollback): strict epoch penalties record
// stake-backed debits in deterministic state storage (the staking contract's
// storage domain) and apply them to QPOS only after the block is accepted.
// StateDB rollback therefore reverts the ledger entry together with balances,
// and startup/rebuild hydrates QPOS from the persisted ledger.
const epochStakePenaltyStorageTagLen = 12

var epochStakePenaltyStorageTag = [12]byte{'Q', 'A', 'U', 'E', 'P', 'E', 'N', 'A', 'L', 'T', 'Y', '1'}

// epochStakePenaltyStorageKey derives the 32-byte staking-contract storage
// slot for a validator's cumulative epoch stake penalty. The slot embeds the
// validator address so the ledger can be reconstructed by a storage scan.
func epochStakePenaltyStorageKey(addr types.Address) types.Hash {
	var key types.Hash
	copy(key[:epochStakePenaltyStorageTagLen], epochStakePenaltyStorageTag[:])
	copy(key[epochStakePenaltyStorageTagLen:], addr[:])
	return key
}

// readEpochStakePenaltyLedger scans the staking contract storage for the
// cumulative strict epoch stake penalty of each validator.
func readEpochStakePenaltyLedger(stateDB *state.StateDB) (map[types.Address]*big.Int, error) {
	ledger := make(map[types.Address]*big.Int)
	if stateDB == nil {
		return ledger, nil
	}
	err := stateDB.ForEachStorage(economics.StakingContractAddress, func(key, value types.Hash) bool {
		if !bytes.Equal(key[:epochStakePenaltyStorageTagLen], epochStakePenaltyStorageTag[:]) {
			return true
		}
		var addr types.Address
		copy(addr[:], key[epochStakePenaltyStorageTagLen:])
		amount := new(big.Int).SetBytes(value[:])
		if amount.Sign() > 0 {
			ledger[addr] = amount
		}
		return true
	})
	if err != nil {
		return nil, fmt.Errorf("epoch stake penalty ledger scan: %w", err)
	}
	return ledger, nil
}

// writeEpochStakePenaltyCumulative stores the cumulative penalty for addr.
func writeEpochStakePenaltyCumulative(stateDB *state.StateDB, addr types.Address, cumulative *big.Int) error {
	if stateDB == nil || cumulative == nil || cumulative.Sign() < 0 || cumulative.BitLen() > 256 {
		return fmt.Errorf("invalid epoch stake penalty ledger value")
	}
	var raw types.Hash
	cumulative.FillBytes(raw[:])
	// Mark the contract account dirty as well: Commit then captures a proper
	// account before-image (rollback restores the account instead of deleting
	// it) and the updated storage root is committed with the account.
	stateDB.SetBalance(economics.StakingContractAddress,
		new(big.Int).Set(stateDB.GetBalance(economics.StakingContractAddress)))
	stateDB.SetState(economics.StakingContractAddress, epochStakePenaltyStorageKey(addr), raw)
	return nil
}

// reconcileQPOSStakePenaltiesFromState makes QPOS stakes match the persisted
// epoch stake-penalty ledger. Used at startup and after state rollbacks.
func reconcileQPOSStakePenaltiesFromState(qpos *consensus.QPOS, stateDB *state.StateDB) {
	if qpos == nil || stateDB == nil {
		return
	}
	ledger, err := readEpochStakePenaltyLedger(stateDB)
	if err != nil {
		nodeLog.Warn("epoch stake penalty ledger unavailable during reconciliation: %v", err)
		return
	}
	qpos.ReconcileEpochStakePenalties(ledger)
}

// reconcileQPOSStakePenalties is the node-level convenience wrapper.
func (n *Node) reconcileQPOSStakePenalties() {
	if n == nil || n.blockProducer == nil {
		return
	}
	reconcileQPOSStakePenaltiesFromState(n.blockProducer.QPOS(), n.stateDB)
}

// epochStakeDebit is a stake penalty already recorded in state storage and
// awaiting application to QPOS after block acceptance.
type epochStakeDebit struct {
	Validator   types.Address
	Amount      *big.Int
	StateBacked bool
}

// epochPenaltySettlement applies one boundary block's epoch penalties to
// StateDB (and, for legacy epochs only, immediately to QPOS).
type epochPenaltySettlement struct {
	qpos       *consensus.QPOS
	stateDB    *state.StateDB
	strict     bool
	deferStake bool
	pending    map[types.Address]*big.Int
}

func newEpochPenaltySettlement(qpos *consensus.QPOS, stateDB *state.StateDB, strict, deferStake bool) *epochPenaltySettlement {
	return &epochPenaltySettlement{
		qpos:       qpos,
		stateDB:    stateDB,
		strict:     strict,
		deferStake: deferStake,
		pending:    make(map[types.Address]*big.Int),
	}
}

// apply collects one epoch penalty from addr.
//
// Legacy mode (strict=false, before census-presence activation) preserves the
// historical behavior byte-for-byte: deduct from liquid balance and clamp at
// zero.
//
// Strict mode collects liquid balance, then the contract-backed unstake
// ledger, then consensus stake. Under EPOCH-PENALTY-ATOMICITY the stake debit
// is persisted in state storage and queued in pending; in both legacy and
// state-backed modes the QPOS mutation runs only after the block is accepted,
// so a rejected block can never leave a stake debit behind.
func (s *epochPenaltySettlement) apply(addr types.Address, penalty *big.Int) {
	if s == nil || s.stateDB == nil || penalty == nil || penalty.Sign() <= 0 {
		return
	}
	if !s.strict {
		balance := s.stateDB.GetBalance(addr)
		newBal := new(big.Int).Sub(balance, penalty)
		if newBal.Sign() < 0 {
			newBal = big.NewInt(0)
		}
		s.stateDB.SetBalance(addr, newBal)
		return
	}
	remaining := new(big.Int).Set(penalty)
	if balance := s.stateDB.GetBalance(addr); balance.Sign() > 0 {
		pay := new(big.Int).Set(balance)
		if pay.Cmp(remaining) > 0 {
			pay.Set(remaining)
		}
		s.stateDB.SetBalance(addr, new(big.Int).Sub(balance, pay))
		remaining.Sub(remaining, pay)
	}
	if remaining.Sign() > 0 {
		if got := txpool.ApplyUnstakeLedgerPenalty(s.stateDB, addr, remaining); got != nil {
			remaining.Sub(remaining, got)
		}
	}
	if remaining.Sign() > 0 && s.qpos != nil {
		available := s.qpos.GetValidatorStake(addr)
		if pend := s.pending[addr]; pend != nil {
			available.Sub(available, pend)
			if available.Sign() < 0 {
				available.SetInt64(0)
			}
		}
		if available.Sign() <= 0 {
			return
		}
		take := new(big.Int).Set(remaining)
		if take.Cmp(available) > 0 {
			take.Set(available)
		}
		if s.deferStake {
			raw := s.stateDB.GetState(economics.StakingContractAddress, epochStakePenaltyStorageKey(addr))
			current := new(big.Int).SetBytes(raw[:])
			next := new(big.Int).Add(current, take)
			if err := writeEpochStakePenaltyCumulative(s.stateDB, addr, next); err != nil {
				nodeLog.Error("epoch stake penalty ledger write failed for %x: %v", addr[:8], err)
				return
			}
		}
		prev := s.pending[addr]
		if prev == nil {
			prev = big.NewInt(0)
		}
		s.pending[addr] = new(big.Int).Add(prev, take)
	}
}

// deferred returns the queued QPOS stake debits in deterministic address order.
func (s *epochPenaltySettlement) deferred() []epochStakeDebit {
	if s == nil || len(s.pending) == 0 {
		return nil
	}
	addrs := make([]types.Address, 0, len(s.pending))
	for addr := range s.pending {
		addrs = append(addrs, addr)
	}
	sort.Slice(addrs, func(i, j int) bool {
		return bytes.Compare(addrs[i][:], addrs[j][:]) < 0
	})
	out := make([]epochStakeDebit, 0, len(addrs))
	for _, addr := range addrs {
		out = append(out, epochStakeDebit{
			Validator:   addr,
			Amount:      new(big.Int).Set(s.pending[addr]),
			StateBacked: s.deferStake,
		})
	}
	return out
}

// applyEpochStakePenalties applies queued stake debits to QPOS after the block
// that persisted them has been accepted.
func applyEpochStakePenalties(qpos *consensus.QPOS, debits []epochStakeDebit) {
	if qpos == nil || len(debits) == 0 {
		return
	}
	for _, d := range debits {
		var got *big.Int
		if d.StateBacked {
			got = qpos.ApplyEpochStakePenalty(d.Validator, d.Amount)
		} else {
			got = qpos.DebitValidatorStakeForPenalty(d.Validator, d.Amount)
		}
		if got == nil || got.Cmp(d.Amount) != 0 {
			nodeLog.Error("epoch stake penalty application mismatch for %x: applied=%v expected=%v",
				d.Validator[:8], got, d.Amount)
		}
	}
}

// applyEpochPenalty preserves the original single-penalty helper for legacy
// callers/tests; it uses the shared settlement context.
func applyEpochPenalty(qpos *consensus.QPOS, stateDB *state.StateDB, addr types.Address, penalty *big.Int, strict bool) {
	s := newEpochPenaltySettlement(qpos, stateDB, strict, false)
	s.apply(addr, penalty)
	applyEpochStakePenalties(qpos, s.deferred())
}
