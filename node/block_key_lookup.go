// Quantaureum Node source, version 1.0.0.
package node

import (
	"fmt"

	"github.com/quantaureum/qau/consensus"
	"github.com/quantaureum/qau/core"
	"github.com/quantaureum/qau/types"
)

// epochValidatorKeyLookup adapts the validator manager and the QPOS
// session-key registry to core's ValidatorLookup + EpochValidatorLookup.
// It resolves the effective block-signing key at a header epoch: revoked
// identities fail closed, active session keys replace the base identity key,
// and base keys remain valid for pre-rotation epochs.
type epochValidatorKeyLookup struct {
	node *Node
}

func (l *epochValidatorKeyLookup) validatorManager() *consensus.ValidatorManager {
	if l == nil || l.node == nil {
		return nil
	}
	return l.node.validatorManager
}

// GetValidatorPublicKey returns the base identity key for addr.
func (l *epochValidatorKeyLookup) GetValidatorPublicKey(addr types.Address) ([]byte, error) {
	vm := l.validatorManager()
	if vm == nil {
		return nil, fmt.Errorf("%w: validator manager unavailable", core.ErrInvalidProposer)
	}
	key, err := vm.GetValidatorPublicKey(addr)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", core.ErrInvalidProposer, err)
	}
	return key, nil
}

// IsValidator reports whether addr is a registered validator.
func (l *epochValidatorKeyLookup) IsValidator(addr types.Address) bool {
	vm := l.validatorManager()
	return vm != nil && vm.IsValidator(addr)
}

// GetValidatorPublicKeyAtEpoch resolves the effective block-signing key for
// addr at epoch, honoring session-key history and epoch-bounded revocation.
func (l *epochValidatorKeyLookup) GetValidatorPublicKeyAtEpoch(addr types.Address, epoch uint64) ([]byte, error) {
	base, err := l.GetValidatorPublicKey(addr)
	if err != nil {
		return nil, err
	}
	if l == nil || l.node == nil {
		return nil, fmt.Errorf("validator session-key registry unavailable")
	}
	qpos := l.node.qposForVK()
	if qpos == nil {
		return nil, fmt.Errorf("validator session-key registry unavailable")
	}
	if qpos.IsValidatorRevokedAtEpoch(addr, epoch) {
		return nil, fmt.Errorf("%w: validator %x revoked at epoch %d", core.ErrValidatorRevoked, addr, epoch)
	}
	if sessionPK, ok := qpos.EffectiveSessionPubKey(addr, epoch); ok {
		return sessionPK, nil
	}
	return base, nil
}
