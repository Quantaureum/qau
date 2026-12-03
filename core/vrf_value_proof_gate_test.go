// Quantaureum Node source, version 1.0.0.
package core

// AUDIT REGRESSION (qau.vdf/vrf-accumulator-xor-unverified-input):
//
// ValidateHeader binds a block's VRFAccumulator to its VRFValue with the
// deterministic XOR equation, but that equation only proves the accumulator
// was derived FROM the header's VRFValue — not that the value is legitimate.
// The cryptographic proof check used to run only from the enforcement epoch,
// so with enforcement inactive (the shipped default) a proposer could stamp
// any 32-byte value and have it folded into the epoch accumulator that seeds
// proposer election for epoch+2.
//
// The fix fails closed outside the enforcement epoch: a block that CARRIES a
// VRF value must carry a verifying proof. A block that claims no value (zero
// hash) leaves the accumulator unchanged and remains on the legacy path.
// devnet keeps its behavior: in devMode (chain 1333) ValidateVRFProof skips
// the cryptographic half, so honest devnet blocks are unaffected.

import (
	"errors"
	"testing"

	"github.com/quantaureum/qau/consensus"
	"github.com/quantaureum/qau/crypto"
	"github.com/quantaureum/qau/encoding"
	"github.com/quantaureum/qau/types"
	"golang.org/x/crypto/sha3"
)

// vrfGateDevBV returns a devMode validator (devnet semantics: no crypto
// verification) with a dummy lookup so signature verification is skipped.
func vrfGateDevBV() *BlockValidator {
	bv := NewBlockValidator(1333, 30_000_000)
	bv.SetDevMode(true)
	bv.SetValidatorLookup(&mockValidatorLookup{isValidator: true})
	return bv
}

// vrfGateBlock builds a child block at parent that passes every check except
// the VRF proof one. makeValidChildHeader already derives VRFAccumulator from
// VRFValue, so the accumulator equation holds even for an arbitrary value —
// exactly the shape of the attack.
func vrfGateBlock(parent *encoding.BlockHeader, bv *BlockValidator) *encoding.Block {
	child := makeValidChildHeader(parent, bv)
	child.Signature = make([]byte, crypto.Dilithium3SignatureSize)
	child.StateRoot = types.Hash{0xAA}
	child.ReceiptRoot = types.Hash{0xBB}
	return &encoding.Block{Header: child, Transactions: nil}
}

// TestVRFValueWithoutProofRejectedOutsideEnforcement is the regression: with
// enforcement inactive, a block whose VRFAccumulator is consistent with an
// arbitrary VRFValue but carries no proof must be rejected. On the pre-fix
// code the check was skipped and this block was accepted.
func TestVRFValueWithoutProofRejectedOutsideEnforcement(t *testing.T) {
	bv := vrfGateDevBV()
	parent := makeValidParentHeader()
	block := vrfGateBlock(parent, bv)

	// The fixture must satisfy the accumulator equation, or it would be
	// rejected for the wrong reason and prove nothing.
	if want := consensus.ComputeNextVRFAccumulator(parent.VRFAccumulator, parent.Epoch, block.Header.Epoch, block.Header.VRFValue); block.Header.VRFAccumulator != want {
		t.Fatalf("fixture broken: accumulator %x != derived %x", block.Header.VRFAccumulator[:4], want[:4])
	}
	block.Header.VRFProof = nil // claim the value with no proof at all

	_, _, err := bv.ValidateBlock(block, parent)
	if !errors.Is(err, ErrInvalidVRFProof) {
		t.Fatalf("outside enforcement a VRF value without a proof must be rejected with ErrInvalidVRFProof, got %v", err)
	}
}

// TestVRFValueWithInvalidProofRejectedOutsideEnforcement covers the garbage
// proof shape (a proof field is present but does not verify). The value must
// not reach the accumulator unchecked.
func TestVRFValueWithInvalidProofRejectedOutsideEnforcement(t *testing.T) {
	bv := NewBlockValidator(1333, 30_000_000)
	// Non-devMode with a lookup wired: ValidateVRFProof takes the real
	// cryptographic path (the mock returns a nil public key, so verification
	// fails — the point is that the check now runs at all).
	bv.SetValidatorLookup(&mockValidatorLookup{isValidator: true})

	parent := makeValidParentHeader()
	block := vrfGateBlock(parent, bv)
	block.Header.VRFProof = []byte{0xDE, 0xAD, 0xBE, 0xEF} // garbage, value claimed

	_, _, err := bv.ValidateBlock(block, parent)
	if err == nil {
		t.Fatal("outside enforcement a garbage VRF proof must be rejected")
	}
	if !errors.Is(err, ErrInvalidVRFProof) && !errors.Is(err, ErrInvalidProposer) {
		t.Fatalf("expected ErrInvalidVRFProof/ErrInvalidProposer, got %v", err)
	}
}

// TestVRFZeroValueWithoutProofAccepted pins the inert legacy path: a block
// that claims no VRF value leaves the accumulator untouched and needs no
// proof, so pre-VRF history and key-less producers stay valid.
func TestVRFZeroValueWithoutProofAccepted(t *testing.T) {
	bv := vrfGateDevBV()
	parent := makeValidParentHeader()
	block := vrfGateBlock(parent, bv)
	block.Header.VRFProof = nil
	block.Header.VRFValue = types.Hash{}
	block.Header.VRFAccumulator = consensus.ComputeNextVRFAccumulator(
		parent.VRFAccumulator, parent.Epoch, block.Header.Epoch, block.Header.VRFValue) // unchanged

	if _, _, err := bv.ValidateBlock(block, parent); err != nil {
		t.Fatalf("a value-less block must stay on the legacy path, got %v", err)
	}
}

// TestVRFDevnetProofPresenceStillAccepted keeps the devnet contract: an
// honest producer always emits proof+value together, and devMode skips the
// cryptographic half, so such a block must still validate.
func TestVRFDevnetProofPresenceStillAccepted(t *testing.T) {
	bv := vrfGateDevBV()
	parent := makeValidParentHeader()
	block := vrfGateBlock(parent, bv) // makeValidChildHeader: proof {0x01}, value {0x01}

	if _, _, err := bv.ValidateBlock(block, parent); err != nil {
		t.Fatalf("devnet-shaped block (proof+value present) must be accepted in devMode, got %v", err)
	}
}

// TestVRFEnforcementEpochStillRequiresProof pins the pre-existing gate: from
// the activation epoch onward the value must be present even if a proof is.
func TestVRFEnforcementEpochStillRequiresProof(t *testing.T) {
	bv := vrfGateDevBV()
	bv.SetVRFEnforcedEpoch(1)

	parent := makeValidParentHeader()
	parent.Slot = 31 // child slot 32 rolls into epoch 1
	block := vrfGateBlock(parent, bv)
	block.Header.VRFValue = types.Hash{}
	block.Header.VRFAccumulator = consensus.ComputeNextVRFAccumulator(
		parent.VRFAccumulator, parent.Epoch, block.Header.Epoch, block.Header.VRFValue)

	_, _, err := bv.ValidateBlock(block, parent)
	if !errors.Is(err, ErrInvalidVRFProof) {
		t.Fatalf("enforcement epoch must reject a missing VRF value, got %v", err)
	}
}

// ---------------------------------------------------------------------------
// R39-VRF-REPLAY: the value-carrying branch must not re-litigate historical
// blocks against TODAY's validator registry / VRF output derivation.
//
// A historical block is signed by its era's proposer and its VRF fields are
// part of the signed header, so no third party can alter the value, and the
// block signature check (which resolves the proposer through the same
// registry) still runs. What can legitimately differ is the VRF OUTPUT
// DERIVATION: a pre-CRND-03 producer emitted a value computed the old way,
// and replaying that block against today's VerifyVRF rejects an honest
// historical block. History must be accepted as signed; live validation
// keeps the full cryptographic check, because that is where a proposer picks
// the next epoch seed.
// ---------------------------------------------------------------------------

// vrfGateReplayBV returns a NON-devMode validator with a real key pair, so the
// block signature can be made valid while the VRF output deliberately does not
// match today's derivation.
func vrfGateReplayBV(t *testing.T, syncing bool) (*BlockValidator, *crypto.KeyPair) {
	t.Helper()
	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	bv := NewBlockValidator(1333, 30_000_000)
	bv.SetValidatorLookup(&mockValidatorLookup{isValidator: true, pubKey: kp.Public.Bytes()})
	bv.SetKeyVersionValidator(&mockKeyVersionValidator{})
	bv.SetSyncingMode(syncing)
	return bv, kp
}

// vrfGateHistoricalBlock builds a self-consistent block whose proof is a valid
// signature for the seed, but whose CLAIMED output was produced under an
// earlier VRF output-derivation era (SHA3(domain||pubKey||seed) instead of
// today's SHA3(domain||proof||pubKey)). The whole header is signed by the
// proposer key, exactly as during production.
func vrfGateHistoricalBlock(t *testing.T, bv *BlockValidator, kp *crypto.KeyPair) (*encoding.Block, *encoding.BlockHeader) {
	t.Helper()
	parent := makeValidParentHeader()
	child := makeValidChildHeader(parent, bv)

	proof, _, err := consensus.GenerateVRF(kp.Private, child.ParentHash)
	if err != nil {
		t.Fatalf("GenerateVRF: %v", err)
	}

	// Pre-CRND-03 public derivation: the output was a hash of (pubKey, seed),
	// which was valid at production time but is not today's derivation.
	h := sha3.New256()
	h.Write([]byte("QUANTAUREUM_VRF_V1"))
	h.Write(kp.Public.Bytes())
	h.Write(child.ParentHash[:])
	var eraValue types.Hash
	h.Sum(eraValue[:0])

	child.VRFProof = proof.Proof
	child.VRFValue = eraValue
	child.VRFAccumulator = consensus.ComputeNextVRFAccumulator(
		parent.VRFAccumulator, parent.Epoch, child.Epoch, eraValue)
	child.StateRoot = types.Hash{0xAA}
	child.ReceiptRoot = types.Hash{0xBB}

	sig, err := kp.Private.Sign(bv.computeSigningData(child))
	if err != nil {
		t.Fatalf("sign block: %v", err)
	}
	child.Signature = sig
	return &encoding.Block{Header: child, Transactions: nil}, parent
}

// TestVRFHistoricalReplayAcceptsEraProof is the regression: during initial
// sync (syncingMode) a correctly signed historical block whose VRF output
// predates the current derivation must be accepted. Before the replay gate it
// was rejected by VerifyVRF (ErrInvalidVRFOutput) and sync stalled.
func TestVRFHistoricalReplayAcceptsEraProof(t *testing.T) {
	bv, kp := vrfGateReplayBV(t, true)
	block, parent := vrfGateHistoricalBlock(t, bv, kp)

	if _, _, err := bv.ValidateBlock(block, parent); err != nil {
		t.Fatalf("historical replay must accept an era-signed VRF value, got %v", err)
	}
}

// TestVRFLiveValidationStillVerifiesEraProof pins the other half: outside
// sync the same block is live input, so a value whose claimed output does not
// match today's derivation must be rejected — the e706994 anti-grinding
// property is preserved on the live path.
func TestVRFLiveValidationStillVerifiesEraProof(t *testing.T) {
	bv, kp := vrfGateReplayBV(t, false)
	block, parent := vrfGateHistoricalBlock(t, bv, kp)

	_, _, err := bv.ValidateBlock(block, parent)
	// ValidateVRFProof wraps every crypto failure (including the output
	// mismatch) in ErrInvalidVRFProof.
	if !errors.Is(err, ErrInvalidVRFProof) {
		t.Fatalf("live validation must reject a VRF output outside the current derivation with ErrInvalidVRFProof, got %v", err)
	}
}

// TestVRFHistoricalReplayStillRequiresProofPresence keeps the presence check
// unconditional: even during replay a block that claims a value without any
// proof at all is rejected.
func TestVRFHistoricalReplayStillRequiresProofPresence(t *testing.T) {
	bv, _ := vrfGateReplayBV(t, true)
	parent := makeValidParentHeader()
	block := vrfGateBlock(parent, bv)
	block.Header.VRFValue = types.Hash{0x42}
	block.Header.VRFAccumulator = consensus.ComputeNextVRFAccumulator(
		parent.VRFAccumulator, parent.Epoch, block.Header.Epoch, block.Header.VRFValue)
	block.Header.VRFProof = nil

	_, _, err := bv.ValidateBlock(block, parent)
	if !errors.Is(err, ErrInvalidVRFProof) {
		t.Fatalf("historical replay must still reject a VRF value without a proof, got %v", err)
	}
}
