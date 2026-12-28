// Quantaureum Node source, version 1.0.0.
package node

import (
	"fmt"

	"github.com/quantaureum/qau/consensus"
	"github.com/quantaureum/qau/encoding"
	"github.com/quantaureum/qau/qaudb/state"
	"github.com/quantaureum/qau/txpool"
	"github.com/quantaureum/qau/types"
)

const maxPermanentSlashEvidencePerBlock = 16

func validatorManagerPubKeyLookup(vm *consensus.ValidatorManager) func(types.Address) ([]byte, error) {
	if vm == nil {
		return nil
	}
	return func(addr types.Address) ([]byte, error) {
		info, err := vm.GetValidator(addr)
		if err != nil {
			return nil, err
		}
		if info == nil || info.PublicKey == nil {
			return nil, fmt.Errorf("validator %s has no registered public key", addr.String())
		}
		pub := info.PublicKey.Bytes()
		if len(pub) == 0 {
			return nil, fmt.Errorf("validator %s has empty public key", addr.String())
		}
		return pub, nil
	}
}

func validatorSetPubKeyLookup(vs *consensus.ValidatorSet) func(types.Address) ([]byte, error) {
	if vs == nil {
		return nil
	}
	return func(addr types.Address) ([]byte, error) {
		v := vs.GetValidator(addr)
		if v == nil || len(v.PublicKeyBytes) == 0 {
			return nil, fmt.Errorf("validator %s not found in validator set", addr.String())
		}
		return v.PublicKeyBytes, nil
	}
}

// applyPermanentSlashEvidenceToState validates the block-header evidence and
// applies each permanent-slash state transition in deterministic order.
func applyPermanentSlashEvidenceToState(
	header *encoding.BlockHeader,
	stateDB *state.StateDB,
	activationHeight uint64,
	lookup func(types.Address) ([]byte, error),
) error {
	if header == nil || len(header.PermanentSlashEvidence) == 0 {
		return nil
	}
	if stateDB == nil {
		return fmt.Errorf("permanent slash evidence at height %d requires state", header.Height)
	}
	if header.Height < activationHeight {
		return fmt.Errorf("permanent slash evidence present at height %d before activation height %d",
			header.Height, activationHeight)
	}
	evidence, err := consensus.DecodePermanentSlashEvidence(header.PermanentSlashEvidence)
	if err != nil {
		return fmt.Errorf("decode permanent slash evidence at height %d: %w", header.Height, err)
	}
	for _, ev := range evidence {
		if err := consensus.VerifyPermanentSlashEvidence(ev, header.Timestamp, lookup); err != nil {
			return fmt.Errorf("invalid permanent slash evidence at height %d for %s: %w",
				header.Height, ev.ValidatorAddr.String(), err)
		}
		txpool.ApplyPermanentSlash(stateDB, ev.ValidatorAddr)
	}
	return nil
}
