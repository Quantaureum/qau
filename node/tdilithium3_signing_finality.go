// Quantaureum Node source, version 1.0.0.
package node

// The Dilithium3 v1 executor's surface on consensus.ThresholdKeySigner (design
// note, Slice 4). The executor produces one ordinary 3293-byte mode3 signature
// from a four-signer session; the finality layer needs exactly three things
// from a signer: the t-of-n shape the seal quorum derives from, the group
// public key of the epoch, and verification of that signature. Everything a
// single signer could do alone is refused here: a session needs four
// participants, so SignBlock, SignVote, and AggregatePartialSignatures fail
// closed instead of pretending to be threshold operations.
//
// Registration binds the surface to one activation epoch through
// qfs.SetQTDSignerForEpoch, which records the group key under that epoch and
// makes the QTD finality engine verify with it. Only the finality engine is
// rebound: the QPOS-level signer (block and vote signing) is left untouched, so
// the experimental path changes nothing that the legacy path owns. Both entry
// points are gated and fail closed, and the startup refresh lets a restarted
// node pick up an already installed share.

import (
	"bytes"
	"fmt"

	"github.com/quantaureum/qau/consensus"
	qcrypto "github.com/quantaureum/qau/crypto"
)

// tdilithium3SigningFinalitySigner is the executor's ThresholdKeySigner. It
// holds the epoch's group public key and verifies ordinary mode3 signatures
// with it.
type tdilithium3SigningFinalitySigner struct {
	groupPublicKey []byte
	groupKey       *qcrypto.PublicKey
	threshold      int
}

// newTDilithium3SigningFinalitySigner checks the group public key is a
// canonical non-degenerate Dilithium3 key before it becomes the verification
// key of an epoch.
func newTDilithium3SigningFinalitySigner(groupPublicKey []byte, threshold int) (*tdilithium3SigningFinalitySigner, error) {
	if len(groupPublicKey) != qcrypto.Dilithium3PublicKeySize || qcrypto.IsDegeneratePublicKeyBytes(groupPublicKey) {
		return nil, fmt.Errorf(
			"Dilithium3 v1 finality signer requires a non-zero %d-byte group public key",
			qcrypto.Dilithium3PublicKeySize,
		)
	}
	if threshold < 1 {
		return nil, fmt.Errorf("Dilithium3 v1 finality signer requires a threshold")
	}
	key, err := qcrypto.PublicKeyFromBytes(groupPublicKey)
	if err != nil {
		return nil, fmt.Errorf("Dilithium3 v1 finality signer group public key: %w", err)
	}
	return &tdilithium3SigningFinalitySigner{
		groupPublicKey: append([]byte(nil), groupPublicKey...),
		groupKey:       key,
		threshold:      threshold,
	}, nil
}

// IsThresholdMode reports the executor's shape: the v1 family session is a
// threshold operation, so the finality engine may derive its seal quorum from
// Threshold.
func (signer *tdilithium3SigningFinalitySigner) IsThresholdMode() bool {
	return signer != nil && len(signer.groupPublicKey) > 0
}

// Threshold returns the committee's own t (4 at C=6, 5 at C=7).
func (signer *tdilithium3SigningFinalitySigner) Threshold() int {
	if signer == nil || signer.threshold < 1 {
		return 0
	}
	return signer.threshold
}

// GroupPublicKey returns the epoch's group public key, copied so no caller can
// mutate the verification key.
func (signer *tdilithium3SigningFinalitySigner) GroupPublicKey() []byte {
	if signer == nil {
		return nil
	}
	return append([]byte(nil), signer.groupPublicKey...)
}

// VerifyBlock verifies one seal signature against this signer's REGISTERED
// epoch key only. GHSA-g4gm-xw89-x8gf (Root B): the previous contract accepted
// a caller-supplied pubKey override, so any caller could steer block-seal
// verification to a foreign key — for example a group public key from an
// earlier epoch whose shares leaked through a member revocation — and a
// signature produced by retired shares would satisfy finality. A non-empty
// pubKey is honored only when it is byte-identical to the registered epoch
// key; anything else fails closed. The executor's signature is an ordinary
// mode3 signature, so this is plain Dilithium3 verification.
func (signer *tdilithium3SigningFinalitySigner) VerifyBlock(pubKey []byte, message []byte, signature []byte) bool {
	if signer == nil || len(message) == 0 || len(signature) == 0 {
		return false
	}
	if len(pubKey) > 0 && !bytes.Equal(pubKey, signer.groupPublicKey) {
		return false
	}
	if signer.groupKey == nil {
		return false
	}
	return qcrypto.Verify(signer.groupKey, message, signature)
}

// VerifyVote mirrors VerifyBlock: votes and seals share one verification.
func (signer *tdilithium3SigningFinalitySigner) VerifyVote(pubKey []byte, message []byte, signature []byte) bool {
	return signer.VerifyBlock(pubKey, message, signature)
}

// SignBlock is refused: a single call cannot run a four-signer session, and
// pretending otherwise would hand one node the group signature.
func (signer *tdilithium3SigningFinalitySigner) SignBlock(validatorIndex int, message []byte) ([]byte, error) {
	return nil, fmt.Errorf("Dilithium3 v1 signing executor offers no single-signer block signing")
}

// SignVote is refused for the same reason as SignBlock.
func (signer *tdilithium3SigningFinalitySigner) SignVote(validatorIndex int, message []byte) ([]byte, error) {
	return nil, fmt.Errorf("Dilithium3 v1 signing executor offers no single-signer vote signing")
}

// AggregatePartialSignatures is refused: the executor's only aggregation is the
// interactive session itself, and accepting standalone partial signatures here
// would let a caller assemble a signature the four signers never agreed to.
func (signer *tdilithium3SigningFinalitySigner) AggregatePartialSignatures(
	sealers []int, partialSigs map[int][]byte, message []byte,
) ([]byte, error) {
	return nil, fmt.Errorf("Dilithium3 v1 signing executor aggregates only inside its four-signer session")
}

// registerTDilithium3SigningFinalitySigner binds the executor's finality
// surface to one activation epoch. Callers are the activation wiring and the
// development-network integration; every precondition is checked here because a
// half-registered surface would verify seals with no key or the wrong one.
func (n *Node) registerTDilithium3SigningFinalitySigner(activationEpoch uint64, groupPublicKey []byte, threshold int) error {
	if !tdilithium3SealExecutorEnabled(n) {
		return fmt.Errorf("Dilithium3 v1 finality signer requires the open experimental gate off the mainnet")
	}
	if n.blockProducer == nil || n.blockProducer.QPOS() == nil {
		return fmt.Errorf("Dilithium3 v1 finality signer requires the consensus engine")
	}
	if activationEpoch == 0 {
		return fmt.Errorf("Dilithium3 v1 finality signer requires a non-zero activation epoch")
	}
	qfs := n.blockProducer.QPOS().GetQTDFinality()
	if qfs == nil {
		return fmt.Errorf("Dilithium3 v1 finality signer requires the QTD finality engine")
	}
	signer, err := newTDilithium3SigningFinalitySigner(groupPublicKey, threshold)
	if err != nil {
		return err
	}
	// M4.1 (2026-10-12): the offline-ceremony share's key re-roots the custody
	// table before the signer installs. Block replay during boot adopts anchors
	// from pre-armed legacy eras (e.g. the GM-QTD group key), and the chained
	// adoption rule would then treat every later anchor of the ceremony key as
	// an unproven rotation — refusing it forever. The share is the higher-trust
	// signal by construction, so this purge is sound; same-key anchors keep
	// chaining via ObserveAnchoredGroupKey afterwards.
	qfs.ReRootGroupKeyCustody(activationEpoch, groupPublicKey)
	qfs.SetQTDSignerForEpoch(signer, activationEpoch)
	return nil
}

// refreshTDilithium3SigningFinalitySigner binds the surface to the installed
// active share when the gate is open, so a node restarted with an existing
// share seals without extra wiring. A missing share is the normal first-run
// case and stays quiet; anything else is logged.
func (n *Node) refreshTDilithium3SigningFinalitySigner() {
	if !tdilithium3SealExecutorEnabled(n) || n.config.DataDir == "" || n.config.ValidatorKeyPassword == "" {
		return
	}
	store := newThresholdShareStore(n.config.DataDir)
	activationEpoch, groupPublicKey, committeeThreshold, err := store.ActiveSharePublicIdentity([]byte(n.config.ValidatorKeyPassword))
	if err != nil {
		nodeLog.Debug("Dilithium3 v1 finality signer not refreshed (no loadable active share): %v", err)
		return
	}
	if n.offlineTDilithium3ShareSuperseded(activationEpoch) {
		// A re-key is armed: the replaced ceremony's key must not verify seals.
		// The new ceremony registers its key when its share activates.
		nodeLog.Info("Dilithium3 v1 finality signer not refreshed: active share (epoch %d) is superseded by the armed ceremony", activationEpoch)
		return
	}
	// The seal quorum is the activated committee's own threshold, read back
	// from the same decrypted active share bytes the identity probe carried.
	threshold := int(committeeThreshold)
	if threshold == 0 {
		// Without a share there is nothing trustworthy to bind: stay quiet and
		// let the activation path register with its session's threshold instead.
		nodeLog.Debug("Dilithium3 v1 finality signer refresh skipped (no threshold from active share)")
		return
	}
	if err := n.registerTDilithium3SigningFinalitySigner(activationEpoch, groupPublicKey, threshold); err != nil {
		nodeLog.Warn("Dilithium3 v1 finality signer refresh failed: %v", err)
		return
	}
	nodeLog.Info("Dilithium3 v1 signing executor finality surface registered (activation epoch %d)", activationEpoch)
}

// ensure the adapter satisfies the consensus threshold-signer contract.
var _ consensus.ThresholdKeySigner = (*tdilithium3SigningFinalitySigner)(nil)
