// Quantaureum Node source, version 1.0.0.
package node

import (
	"bytes"
	"math/big"
	"sort"

	"github.com/quantaureum/qau/consensus"
	"github.com/quantaureum/qau/crypto"
	"github.com/quantaureum/qau/encoding"
	"github.com/quantaureum/qau/params"
	"github.com/quantaureum/qau/types"
)

// validatorQueueEnabledAt reports whether the deterministic 4-epoch activation
// queue applies to validators registered in blocks at the given epoch.
//
// ValidatorQueueActivationEpoch == 0 keeps the legacy immediate activation, so
// historical replay and existing dev/test networks stay byte-identical. Every
// node on a network with a non-zero gate MUST use the same value: a mismatch
// changes when a newly staked validator enters the QPOS consensus set and
// therefore which block producer is elected.
func (n *Node) validatorQueueEnabledAt(epoch uint64) bool {
	gate := n.validatorQueueActivationEpoch()
	return gate > 0 && epoch >= gate
}

// validatorQueueActivationEpoch resolves the activation-queue gate epoch.
// An explicit Config value wins; otherwise mainnet uses the compiled-in
// default (params.MainnetValidatorQueueActivationEpoch) so every node agrees
// without extra configuration. Other networks default to zero (legacy).
func (n *Node) validatorQueueActivationEpoch() uint64 {
	if n == nil {
		return 0
	}
	if n.config != nil && n.config.ValidatorQueueActivationEpoch > 0 {
		return n.config.ValidatorQueueActivationEpoch
	}
	if n.chainID == params.MainnetChainID || (n.config != nil && n.config.Network == NetworkMainnet) {
		return params.MainnetValidatorQueueActivationEpoch
	}
	return 0
}

// stakingRecordBlockEpoch returns the header epoch of the block at height.
// It is used while replaying staking scan records so the activation-queue
// decision for each historical registration uses the same epoch the live
// path saw in blk.Header.Epoch.
func (n *Node) stakingRecordBlockEpoch(height uint64) (uint64, bool) {
	if n.blockStore == nil || height == 0 {
		return 0, false
	}
	blk, err := n.blockStore.GetBlockByHeight(height)
	if err != nil || blk == nil || blk.Header == nil {
		return 0, false
	}
	return blk.Header.Epoch, true
}

// syncStakingValidatorQueued applies the evidence of one successful stake
// transaction while the activation queue is active at the block's epoch.
//
//   - An already-active validator's stake tx is a ledger top-up: update its
//     QPOS weight and bind the identity key exactly as before.
//   - A validator that is already waiting in the queue stays pending; the
//     staking ledger (updated by the caller) is authoritative for the stake,
//     which is read back when the activation is applied.
//   - A new or inactive validator is registered in ValidatorManager (inactive)
//     and scheduled for activation at epoch + ValidatorActivationDelay. It is
//     NOT added to the QPOS consensus set until the sweep in
//     processPendingValidatorActivations reaches that epoch.
func (n *Node) syncStakingValidatorQueued(tx *encoding.Transaction, totalStake *big.Int, header *encoding.BlockHeader) {
	if n.validatorManager == nil || tx == nil || header == nil {
		return
	}
	qpos := n.qposForVK()
	info, err := n.validatorManager.GetValidator(tx.From)
	exists := err == nil && info != nil

	if exists && info.Active {
		if syncErr := n.validatorManager.SyncStakeFromChain(tx.From, totalStake); syncErr != nil {
			nodeLog.Warn("Failed to sync validator stake in ValidatorManager: addr=%x, err=%v", tx.From[:8], syncErr)
		}
		if qpos != nil {
			if added := qpos.AddStakingValidator(tx.From, totalStake); added {
				nodeLog.Info("🟢 New validator added to QPOS set: addr=%x, stake=%s", tx.From[:8], totalStake.String())
			} else {
				nodeLog.Info("🔄 Existing validator stake updated in QPOS: addr=%x, stake=%s", tx.From[:8], totalStake.String())
			}
		}
		if len(tx.PublicKey) > 0 && qpos != nil {
			if qpos.AttachValidatorPublicKey(tx.From, tx.PublicKey) {
				nodeLog.Info("🔏 Validator identity key attached to QPOS set: addr=%x", tx.From[:8])
			}
		}
		return
	}

	if exists && info.ActivationPending {
		if syncErr := n.validatorManager.SyncStakeFromChain(tx.From, totalStake); syncErr != nil {
			nodeLog.Warn("Failed to sync pending validator stake in ValidatorManager: addr=%x, err=%v", tx.From[:8], syncErr)
		}
		nodeLog.Info("⏳ Validator activation pending: stake top-up recorded in ledger (QPOS update deferred): addr=%x totalStake=%s activationEpoch=%d",
			tx.From[:8], totalStake.String(), info.ActivationEpoch)
		return
	}

	// New registration or re-stake of an inactive validator (e.g. after a full
	// unstake). Both require the queued activation delay.
	if !exists {
		if len(tx.PublicKey) == 0 {
			nodeLog.Warn("Staking tx has no public key, cannot register validator in ValidatorManager: addr=%x", tx.From[:8])
			return
		}
		pubKey, pkErr := crypto.PublicKeyFromBytes(tx.PublicKey)
		if pkErr != nil {
			nodeLog.Error("Failed to parse validator public key from staking tx: addr=%x, err=%v", tx.From[:8], pkErr)
			return
		}
		commission := uint32(100) // 1% default, same as genesis validators
		if vmErr := n.validatorManager.AddValidator(tx.From, tx.From, pubKey, totalStake, commission, header.Height); vmErr != nil {
			nodeLog.Error("Failed to add validator to ValidatorManager: addr=%x, err=%v", tx.From[:8], vmErr)
			return
		}
		nodeLog.Info("🔐 New validator registered in ValidatorManager: addr=%x, stake=%s", tx.From[:8], totalStake.String())
	}

	activationEpoch := header.Epoch + consensus.ValidatorActivationDelay
	if schedErr := n.validatorManager.ScheduleActivation(tx.From, activationEpoch); schedErr != nil {
		nodeLog.Error("Failed to schedule validator activation: addr=%x, err=%v", tx.From[:8], schedErr)
		return
	}
	nodeLog.Info("⏳ Validator queued for activation: addr=%x activationEpoch=%d delay=%d epochs",
		tx.From[:8], activationEpoch, consensus.ValidatorActivationDelay)
}

// currentStakeForActivation returns the chain-derived staking ledger balance
// for a validator at activation time. The ledger is authoritative after
// top-ups or partial unstakes that happened while the validator waited in the
// queue.
func (n *Node) currentStakeForActivation(addr types.Address) *big.Int {
	if n.stakingManager != nil {
		if si, err := n.stakingManager.GetStake(addr); err == nil && si != nil && si.Amount != nil {
			return new(big.Int).Set(si.Amount)
		}
	}
	return nil
}

// activateDueQueuedValidators activates every pending validator whose
// ActivationEpoch <= epoch in ValidatorManager only (no QPOS changes). It
// returns the addresses activated by this call in deterministic order.
func (n *Node) activateDueQueuedValidators(epoch uint64) []types.Address {
	if n.validatorManager == nil || n.validatorQueueActivationEpoch() == 0 {
		return nil
	}
	due := n.validatorManager.ListPendingActivations(epoch)
	if len(due) == 0 {
		return nil
	}
	activated := make([]types.Address, 0, len(due))
	for _, addr := range due {
		stake := n.currentStakeForActivation(addr)
		if err := n.validatorManager.ActivateScheduledValidator(addr, epoch, stake); err != nil {
			nodeLog.Warn("Queued validator activation failed: addr=%x epoch=%d err=%v", addr[:8], epoch, err)
			continue
		}
		activated = append(activated, addr)
	}
	return activated
}

// processPendingValidatorActivations applies due queued activations to both
// ValidatorManager and the QPOS consensus validator set. It is called at the
// end of syncStakingFromBlock for every canonical block, so producers and
// followers activate validators on the same block deterministically.
func (n *Node) processPendingValidatorActivations(epoch uint64) {
	activated := n.activateDueQueuedValidators(epoch)
	if len(activated) == 0 {
		return
	}
	qpos := n.qposForVK()
	for _, addr := range activated {
		info, err := n.validatorManager.GetValidator(addr)
		if err != nil || info == nil {
			continue
		}
		if qpos != nil {
			stake := n.currentStakeForActivation(addr)
			if stake == nil {
				stake = info.Stake
			}
			qpos.AddStakingValidator(addr, stake)
			if info.PublicKey != nil {
				qpos.AttachValidatorPublicKey(addr, info.PublicKey.Bytes())
			}
		}
		nodeLog.Info("✅ Queued validator activated: addr=%x epoch=%d activationEpoch=%d", addr[:8], epoch, info.ActivationEpoch)
	}
}

// sortedQueueActivatedAddrs sorts activated queued validators by
// (ActivationEpoch, address), matching the live activation order so a
// restarted node rebuilds the QPOS validator set with identical indices.
func sortedQueueActivatedAddrs(addrs []types.Address, epochs map[types.Address]uint64) []types.Address {
	out := append([]types.Address(nil), addrs...)
	sort.Slice(out, func(i, j int) bool {
		if epochs[out[i]] != epochs[out[j]] {
			return epochs[out[i]] < epochs[out[j]]
		}
		return bytes.Compare(out[i][:], out[j][:]) < 0
	})
	return out
}

// syncStakingValidatorLegacy mirrors one successful legacy stake transaction
// (queue gate not active at this block epoch). ValidatorManager validation now
// happens BEFORE QPOS admission: an invalid public key or failed AddValidator/
// activation must not leave a validator in the consensus set without a
// matching ValidatorManager entry. Existing validators get their VM stake
// synchronised with the chain ledger on top-ups and re-stakes.
func (n *Node) syncStakingValidatorLegacy(tx *encoding.Transaction, totalStake *big.Int, header *encoding.BlockHeader) {
	if tx == nil || header == nil {
		return
	}
	qpos := n.qposForVK()
	vm := n.validatorManager
	if vm == nil {
		if qpos != nil {
			qpos.AddStakingValidator(tx.From, totalStake)
			if len(tx.PublicKey) > 0 {
				qpos.AttachValidatorPublicKey(tx.From, tx.PublicKey)
			}
		}
		return
	}

	info, err := vm.GetValidator(tx.From)
	exists := err == nil && info != nil
	if !exists {
		if len(tx.PublicKey) == 0 {
			nodeLog.Warn("Staking tx has no public key, cannot register validator in ValidatorManager: addr=%x", tx.From[:8])
			return
		}
		pubKey, pkErr := crypto.PublicKeyFromBytes(tx.PublicKey)
		if pkErr != nil {
			nodeLog.Error("Failed to parse validator public key from staking tx: addr=%x, err=%v", tx.From[:8], pkErr)
			return
		}
		if vmErr := vm.AddValidator(tx.From, tx.From, pubKey, totalStake, 100, header.Height); vmErr != nil {
			nodeLog.Error("Failed to add validator to ValidatorManager: addr=%x, err=%v", tx.From[:8], vmErr)
			return
		}
		nodeLog.Info("🔐 New validator registered in ValidatorManager: addr=%x, stake=%s", tx.From[:8], totalStake.String())
		if saErr := vm.ActivateStakingValidator(tx.From); saErr != nil {
			nodeLog.Error("Failed to activate validator: addr=%x, err=%v", tx.From[:8], saErr)
			return
		}
		nodeLog.Info("✅ Validator activated: addr=%x", tx.From[:8])
	} else {
		if syncErr := vm.SyncStakeFromChain(tx.From, totalStake); syncErr != nil {
			nodeLog.Warn("Failed to sync validator stake in ValidatorManager: addr=%x, err=%v", tx.From[:8], syncErr)
		}
		if !info.Active {
			if saErr := vm.ActivateStakingValidator(tx.From); saErr != nil {
				nodeLog.Warn("Failed to reactivate validator in ValidatorManager: addr=%x, err=%v", tx.From[:8], saErr)
				return
			}
			nodeLog.Info("✅ Validator reactivated in ValidatorManager: addr=%x", tx.From[:8])
		}
	}

	if qpos != nil {
		if added := qpos.AddStakingValidator(tx.From, totalStake); added {
			nodeLog.Info("🟢 New validator added to QPOS set: addr=%x, stake=%s", tx.From[:8], totalStake.String())
		} else {
			nodeLog.Info("🔄 Existing validator stake updated in QPOS: addr=%x, stake=%s", tx.From[:8], totalStake.String())
		}
		if len(tx.PublicKey) > 0 {
			if qpos.AttachValidatorPublicKey(tx.From, tx.PublicKey) {
				nodeLog.Info("🔏 Validator identity key attached to QPOS set: addr=%x", tx.From[:8])
			}
		}
	}
}
