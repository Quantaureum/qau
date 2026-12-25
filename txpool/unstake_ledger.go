// Quantaureum Node source, version 1.0.0.
package txpool

import (
	"errors"
	"fmt"
	"math/big"

	"github.com/quantaureum/qau/economics"
	"github.com/quantaureum/qau/types"
	"golang.org/x/crypto/sha3"
)

// GHSA-75m6-p68m-v953: consensus-side unstake ledger.
//
// The node-level staking mirror (economics.StakingManager) lives in memory
// and is rebuilt from block scans, so it cannot be read deterministically
// while a block is being executed (block production, block validation,
// catch-up sync, restart replay, reorg rebuild, snap sync). Staked/unstaked
// amounts are therefore tracked in the storage of the staking contract
// itself (0x...1001), whose storage domain is otherwise unused, so the
// withdraw path derives its inputs from consensus state rather than memory:
//
//   - principal[addr]: stake amount that entered 0x...1001 after activation
//   - pendingAmount[addr] / pendingUnlockHeight[addr]: unstake request that
//     TxTypeWithdrawUnstake may claim once the unlock height is reached
//
// Every write is gated by the network activation height (see
// TxExecutor.SetUnstakeLedgerActivationHeight) so replaying historical blocks
// reproduces the original state root exactly.

const (
	unstakeLedgerFieldPrincipal     byte = 1
	unstakeLedgerFieldPendingAmount byte = 2
	unstakeLedgerFieldPendingUnlock byte = 3
	// unstakeLedgerFieldPermanentSlash is the committed consensus-state marker
	// set by a block-level permanent-slash transition (GHSA-xwvp C-03).
	unstakeLedgerFieldPermanentSlash byte = 4
)

// unstakeLedgerDomain separates ledger slots from any other storage that may
// ever be written on the staking contract address.
var unstakeLedgerDomain = []byte("quantaureum.unstake-ledger.v1")

// unstakeLedgerUnbondingPeriod matches the unlock delay applied by the staking
// mirror (economics.DefaultStakingConfig().UnbondingPeriod, in blocks).
var unstakeLedgerUnbondingPeriod = economics.DefaultStakingConfig().UnbondingPeriod

func unstakeLedgerUnlockHeight(blockHeight uint64) (uint64, error) {
	if blockHeight > ^uint64(0)-unstakeLedgerUnbondingPeriod {
		return 0, errors.New("block height exceeds unstake ledger range")
	}
	return blockHeight + unstakeLedgerUnbondingPeriod, nil
}

func unstakeLedgerKey(field byte, account types.Address) types.Hash {
	h := sha3.New256()
	h.Write(unstakeLedgerDomain)
	h.Write([]byte{field})
	h.Write(account[:])
	var key types.Hash
	copy(key[:], h.Sum(nil))
	return key
}

// IsPermanentlySlashedInState reports whether account carries the committed
// consensus-state permanent-slash marker. Unlike the legacy node-local QPOS /
// persisted-record lookup, this value lives inside the staking contract's
// consensus storage and therefore contributes to the state root.
func IsPermanentlySlashedInState(state StateDB, account types.Address) bool {
	if state == nil || account == (types.Address{}) {
		return false
	}
	raw := state.GetState(economics.StakingContractAddress, unstakeLedgerKey(unstakeLedgerFieldPermanentSlash, account))
	return raw != (types.Hash{})
}

// SetPermanentSlashMarker writes the consensus-state permanent-slash marker.
// Callers must apply this as part of the block state transition.
func SetPermanentSlashMarker(state StateDB, account types.Address) {
	if state == nil || account == (types.Address{}) {
		return
	}
	var one types.Hash
	one[31] = 1
	state.SetState(economics.StakingContractAddress, unstakeLedgerKey(unstakeLedgerFieldPermanentSlash, account), one)
}

// ApplyPermanentSlash commits the deterministic permanent-slash state
// transition for account: sets the marker and zeroes the account's
// withdrawable principal, pending request, and unlock height so a slashed
// validator can never claim the contract-backed stake.
func ApplyPermanentSlash(state StateDB, account types.Address) {
	if state == nil || account == (types.Address{}) {
		return
	}
	SetPermanentSlashMarker(state, account)
	writeUnstakeLedgerAmount(state, account, unstakeLedgerFieldPrincipal, new(big.Int))
	writeUnstakeLedgerAmount(state, account, unstakeLedgerFieldPendingAmount, new(big.Int))
	writeUnstakeLedgerUnlockHeight(state, account, 0)
}

func readUnstakeLedgerAmount(state StateDB, account types.Address, field byte) *big.Int {
	raw := state.GetState(economics.StakingContractAddress, unstakeLedgerKey(field, account))
	return new(big.Int).SetBytes(raw[:])
}

func writeUnstakeLedgerAmount(state StateDB, account types.Address, field byte, amount *big.Int) {
	var raw types.Hash
	amount.FillBytes(raw[:])
	state.SetState(economics.StakingContractAddress, unstakeLedgerKey(field, account), raw)
}

func readUnstakeLedgerUnlockHeight(state StateDB, account types.Address) uint64 {
	raw := state.GetState(economics.StakingContractAddress, unstakeLedgerKey(unstakeLedgerFieldPendingUnlock, account))
	return new(big.Int).SetBytes(raw[:]).Uint64()
}

func writeUnstakeLedgerUnlockHeight(state StateDB, account types.Address, height uint64) {
	var raw types.Hash
	new(big.Int).SetUint64(height).FillBytes(raw[:])
	state.SetState(economics.StakingContractAddress, unstakeLedgerKey(unstakeLedgerFieldPendingUnlock, account), raw)
}

// recordUnstakeLedgerStake credits the withdrawable principal tracked for a
// successful stake transaction.
func recordUnstakeLedgerStake(state StateDB, account types.Address, amount *big.Int) error {
	if amount == nil || amount.Sign() <= 0 {
		return nil
	}
	if IsPermanentlySlashedInState(state, account) {
		return errors.New("account is permanently slashed; stake cannot be recorded")
	}
	if amount.BitLen() > 256 {
		return errors.New("stake amount exceeds 256-bit unstake ledger range")
	}
	principal := readUnstakeLedgerAmount(state, account, unstakeLedgerFieldPrincipal)
	principal.Add(principal, amount)
	if principal.BitLen() > 256 {
		return errors.New("accumulated stake exceeds 256-bit unstake ledger range")
	}
	writeUnstakeLedgerAmount(state, account, unstakeLedgerFieldPrincipal, principal)
	return nil
}

// recordUnstakeLedgerRequest moves contract-backed principal from the sender's
// stake entry into a time-locked pending request. The semantics mirror
// economics.StakingManager.ProcessUnstakeFromTx: the claimed amount is capped
// at the tracked principal, repeated requests accumulate, and every accepted
// request resets the unlock height to blockHeight + UnbondingPeriod. Requests
// with no contract-backed principal (for example legacy or virtual genesis
// stakes) are left untouched, so the unstake transaction keeps its historical
// success status while no funds can be claimed against them.
func recordUnstakeLedgerRequest(state StateDB, account types.Address, requested *big.Int, blockHeight uint64) error {
	if requested == nil || requested.Sign() <= 0 {
		return nil
	}
	if IsPermanentlySlashedInState(state, account) {
		return errors.New("account is permanently slashed; unstake request refused")
	}
	principal := readUnstakeLedgerAmount(state, account, unstakeLedgerFieldPrincipal)
	pending := readUnstakeLedgerAmount(state, account, unstakeLedgerFieldPendingAmount)

	if pending.Sign() > 0 {
		unlockHeight, err := unstakeLedgerUnlockHeight(blockHeight)
		if err != nil {
			return err
		}
		writeUnstakeLedgerUnlockHeight(state, account, unlockHeight)
		// The pending request already exists; resetting its unlock height is
		// the only state change when no further principal is available.
		if principal.Sign() <= 0 {
			return nil
		}
	}
	if principal.Sign() <= 0 {
		return nil
	}

	claim := new(big.Int).Set(requested)
	if claim.Cmp(principal) > 0 {
		claim.Set(principal)
	}
	principal.Sub(principal, claim)
	pending.Add(pending, claim)
	if pending.BitLen() > 256 {
		return errors.New("accumulated unstake request exceeds 256-bit unstake ledger range")
	}

	writeUnstakeLedgerAmount(state, account, unstakeLedgerFieldPrincipal, principal)
	writeUnstakeLedgerAmount(state, account, unstakeLedgerFieldPendingAmount, pending)
	unlockHeight, err := unstakeLedgerUnlockHeight(blockHeight)
	if err != nil {
		return err
	}
	writeUnstakeLedgerUnlockHeight(state, account, unlockHeight)
	return nil
}

// claimUnstakeLedgerRequest validates and consumes a matured pending unstake
// request, transferring the recorded principal from the staking contract to
// the request owner. It fails closed when no request exists, the request is
// still locked, or the contract balance cannot cover it.
func claimUnstakeLedgerRequest(state StateDB, account types.Address, blockHeight uint64) (*big.Int, error) {
	amount := readUnstakeLedgerAmount(state, account, unstakeLedgerFieldPendingAmount)
	if amount.Sign() <= 0 {
		return nil, errors.New("no pending unstake request")
	}
	unlockHeight := readUnstakeLedgerUnlockHeight(state, account)
	if blockHeight < unlockHeight {
		return nil, fmt.Errorf("unstake request locked until height %d (current %d)", unlockHeight, blockHeight)
	}

	contractBalance := state.GetBalance(economics.StakingContractAddress)
	if contractBalance.Cmp(amount) < 0 {
		return nil, fmt.Errorf("staking contract balance %s below request amount %s", contractBalance.String(), amount.String())
	}

	state.SetBalance(economics.StakingContractAddress, new(big.Int).Sub(contractBalance, amount))
	ownerBalance := state.GetBalance(account)
	state.SetBalance(account, new(big.Int).Add(ownerBalance, amount))

	writeUnstakeLedgerAmount(state, account, unstakeLedgerFieldPendingAmount, new(big.Int))
	writeUnstakeLedgerUnlockHeight(state, account, 0)
	return amount, nil
}

// ApplyUnstakeLedgerPenalty debits up to amount from account's contract-backed
// pending unstake request first, then its withdrawable principal, and burns
// the same amount from the staking contract balance (R8-GHSA-mf75-3m76-43c8).
// It returns the amount actually collected. Deterministic and state-only; used
// by epoch inactivity-penalty settlement when the liquid balance is
// insufficient.
func ApplyUnstakeLedgerPenalty(state StateDB, account types.Address, amount *big.Int) *big.Int {
	collected := big.NewInt(0)
	if state == nil || amount == nil || amount.Sign() <= 0 {
		return collected
	}
	contractBal := state.GetBalance(economics.StakingContractAddress)
	if contractBal == nil || contractBal.Sign() <= 0 {
		return collected
	}
	remaining := new(big.Int).Set(amount)
	collect := func(field byte) {
		if remaining.Sign() <= 0 || contractBal.Sign() <= 0 {
			return
		}
		bal := readUnstakeLedgerAmount(state, account, field)
		if bal.Sign() <= 0 {
			return
		}
		take := new(big.Int).Set(bal)
		if take.Cmp(remaining) > 0 {
			take.Set(remaining)
		}
		if take.Cmp(contractBal) > 0 {
			take.Set(contractBal)
		}
		if take.Sign() <= 0 {
			return
		}
		bal.Sub(bal, take)
		remaining.Sub(remaining, take)
		contractBal.Sub(contractBal, take)
		collected.Add(collected, take)
		writeUnstakeLedgerAmount(state, account, field, bal)
		if field == unstakeLedgerFieldPendingAmount && bal.Sign() == 0 {
			writeUnstakeLedgerUnlockHeight(state, account, 0)
		}
	}
	collect(unstakeLedgerFieldPendingAmount)
	collect(unstakeLedgerFieldPrincipal)
	if collected.Sign() > 0 {
		state.SetBalance(economics.StakingContractAddress, contractBal)
	}
	return collected
}
