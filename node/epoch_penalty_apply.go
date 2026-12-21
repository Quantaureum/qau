// Quantaureum Node source, version 1.0.0.
package node

import (
	"math/big"

	"github.com/quantaureum/qau/consensus"
	"github.com/quantaureum/qau/qaudb/state"
	"github.com/quantaureum/qau/txpool"
	"github.com/quantaureum/qau/types"
)

// applyEpochPenalty applies one epoch penalty to addr.
//
// Legacy mode (strict=false, before R8 activation) preserves the historical
// behavior byte-for-byte: deduct from liquid balance and clamp at zero.
//
// Strict mode (R8-GHSA-mf75-3m76-43c8, at/after the census-presence activation
// epoch) collects the full penalty deterministically:
//  1. liquid balance,
//  2. contract-backed unstake ledger (pending, then principal) + staking
//     contract balance,
//  3. the validator's consensus stake (up to its remaining stake).
func applyEpochPenalty(qpos *consensus.QPOS, stateDB *state.StateDB, addr types.Address, penalty *big.Int, strict bool) {
	if stateDB == nil || penalty == nil || penalty.Sign() <= 0 {
		return
	}
	if !strict {
		balance := stateDB.GetBalance(addr)
		newBal := new(big.Int).Sub(balance, penalty)
		if newBal.Sign() < 0 {
			newBal = big.NewInt(0)
		}
		stateDB.SetBalance(addr, newBal)
		return
	}
	remaining := new(big.Int).Set(penalty)
	if balance := stateDB.GetBalance(addr); balance.Sign() > 0 {
		pay := new(big.Int).Set(balance)
		if pay.Cmp(remaining) > 0 {
			pay.Set(remaining)
		}
		stateDB.SetBalance(addr, new(big.Int).Sub(balance, pay))
		remaining.Sub(remaining, pay)
	}
	if remaining.Sign() > 0 {
		got := txpool.ApplyUnstakeLedgerPenalty(stateDB, addr, remaining)
		if got != nil {
			remaining.Sub(remaining, got)
		}
	}
	if remaining.Sign() > 0 && qpos != nil {
		got := qpos.DebitValidatorStakeForPenalty(addr, remaining)
		if got != nil {
			remaining.Sub(remaining, got)
		}
	}
}
