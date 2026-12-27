// Quantaureum Node source, version 1.0.0.
package consensus

import (
	"crypto/subtle"
	"sync/atomic"

	"github.com/quantaureum/qau/crypto"
	"github.com/quantaureum/qau/types"
	"golang.org/x/crypto/sha3"
)

// R8-GHSA-gqc7-vg24-fxj6: VRF output uniqueness / grind resistance.
//
// LEGACY DEFECT: the VRF output was SHA3(domain || DilithiumSignature ||
// pubKey). Dilithium signatures are deterministic for a fixed packed private
// key, but the packed key's K component (bytes 32:64) participates in the
// signing nonce (rho' = CRH(K || mu)) without changing the public key. A
// proposer can therefore generate many valid signatures (and many distinct
// outputs) for the same (pubkey, seed) by varying K and pick the most
// favorable one for the epoch accumulator.
//
// FIX: from vrfUniqueOutputActivationEpoch onward the output is the unique
// function SHA3-256("QUANTAUREUM_VRF_V2" || pubKey || seed), independent of
// the (non-unique) signature. The proof signature is still required and
// verified, so blocks are still proposer-authenticated, but changing K no
// longer changes the output: a proposer has exactly one output per seed and
// cannot grind. Before activation the legacy proof-derived output is kept
// byte-identical for historical replay. 0 (default) enables the unique v2
// derivation from epoch 0 (fail-closed); a non-zero value schedules it.
//
// Residual property (documented in docs/RANDOMNESS-API.md): v2 output is not
// secret-derived; it becomes computable as soon as the seed (parent block
// hash) is public. It removes per-proposer grinding, not public
// predictability. A true secret-unique post-quantum VRF remains future work.
var vrfUniqueOutputActivationEpoch atomic.Uint64

const vrfUniqueDomainSeparatorV2 = "QUANTAUREUM_VRF_V2"

// SetVRFUniqueOutputActivation sets the first epoch at which GenerateVRFAtEpoch
// / VerifyVRFAtEpoch use the unique v2 output derivation. 0 disables it.
func SetVRFUniqueOutputActivation(epoch uint64) {
	vrfUniqueOutputActivationEpoch.Store(epoch)
}

// VRFUniqueOutputActivation returns the configured activation epoch (0 = off).
func VRFUniqueOutputActivation() uint64 {
	return vrfUniqueOutputActivationEpoch.Load()
}

func vrfUniqueOutputActive(epoch uint64) bool {
	a := vrfUniqueOutputActivationEpoch.Load()
	return a == 0 || epoch >= a
}

// computeVRFOutputUniqueV2 derives the unique, non-grindable v2 output from
// public key and seed only.
func computeVRFOutputUniqueV2(pubKeyBytes []byte, seed types.Hash) types.Hash {
	h := sha3.New256()
	h.Write([]byte(vrfUniqueDomainSeparatorV2))
	h.Write(pubKeyBytes)
	h.Write(seed[:])
	var out types.Hash
	h.Sum(out[:0])
	return out
}

// GenerateVRFAtEpoch generates a VRF proof/output using the derivation active
// for the given epoch (legacy proof-derived before activation; unique v2 at or
// after activation).
func GenerateVRFAtEpoch(privateKey *crypto.PrivateKey, seed types.Hash, epoch uint64) (*VRFProof, *VRFOutput, error) {
	if privateKey == nil {
		return nil, nil, ErrNilPrivateKey
	}
	input := make([]byte, vrfInputSize)
	copy(input, vrfDomainSeparator)
	copy(input[len(vrfDomainSeparator):], seed[:])

	proof, err := privateKey.Sign(input)
	if err != nil {
		return nil, nil, err
	}
	pub := privateKey.PublicKey()
	if pub == nil {
		return nil, nil, ErrNilPublicKey
	}
	var output types.Hash
	if vrfUniqueOutputActive(epoch) {
		output = computeVRFOutputUniqueV2(pub.Bytes(), seed)
	} else {
		output = computeVRFOutputFromProof(proof, pub.Bytes())
	}
	return &VRFProof{Proof: proof}, &VRFOutput{Value: output}, nil
}

// VerifyVRFAtEpoch verifies a VRF proof/output using the derivation active for
// the given epoch.
func VerifyVRFAtEpoch(publicKey *crypto.PublicKey, seed types.Hash, proof *VRFProof, output *VRFOutput, epoch uint64) error {
	if publicKey == nil {
		return ErrNilPublicKey
	}
	if proof == nil || len(proof.Proof) != VRFProofSize {
		return ErrInvalidVRFProof
	}
	if output == nil {
		return ErrInvalidVRFOutput
	}

	input := make([]byte, vrfInputSize)
	copy(input, vrfDomainSeparator)
	copy(input[len(vrfDomainSeparator):], seed[:])

	if !publicKey.Verify(input, proof.Proof) {
		return ErrInvalidVRFProof
	}
	var expected types.Hash
	if vrfUniqueOutputActive(epoch) {
		expected = computeVRFOutputUniqueV2(publicKey.Bytes(), seed)
	} else {
		expected = computeVRFOutputFromProof(proof.Proof, publicKey.Bytes())
	}
	if subtle.ConstantTimeCompare(expected[:], output.Value[:]) != 1 {
		return ErrInvalidVRFOutput
	}
	return nil
}
