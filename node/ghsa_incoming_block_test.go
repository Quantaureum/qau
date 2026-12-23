// Quantaureum Node source, version 1.0.0.
package node

import (
	"testing"

	"github.com/quantaureum/qau/core"
	"github.com/quantaureum/qau/crypto"
	"github.com/quantaureum/qau/encoding"
	"github.com/quantaureum/qau/types"
)

func fakeIncomingHeader(chainID uint64, height uint64, sigLen int) *encoding.Block {
	sig := make([]byte, sigLen)
	return &encoding.Block{Header: &encoding.BlockHeader{
		ChainID:      chainID,
		Height:       height,
		Epoch:        1,
		Slot:         height,
		ProposerAddr: types.Address{0x01},
		Signature:    sig,
	}}
}

func TestGHSA_IncomingBlockRequiresChainIDAndSignature(t *testing.T) {
	bv := core.NewBlockValidator(1668, 30_000_000)
	n := &Node{chainID: 1668, blockValidator: bv}

	// Zero ChainID must be rejected.
	if n.validateIncomingP2PBlock(fakeIncomingHeader(0, 100, crypto.Dilithium3SignatureSize)) {
		t.Fatal("block with zero ChainID accepted")
	}
	// Wrong ChainID must be rejected.
	if n.validateIncomingP2PBlock(fakeIncomingHeader(1, 100, crypto.Dilithium3SignatureSize)) {
		t.Fatal("block with wrong ChainID accepted")
	}
	// Unverifiable signature must be rejected (nil lookup => fail closed).
	if n.validateIncomingP2PBlock(fakeIncomingHeader(1668, 100, crypto.Dilithium3SignatureSize)) {
		t.Fatal("block with unverifiable signature accepted")
	}
	// Empty signature must be rejected.
	if n.validateIncomingP2PBlock(fakeIncomingHeader(1668, 100, 0)) {
		t.Fatal("unsigned block accepted")
	}
	// No block validator configured => fail closed for non-genesis blocks.
	nNoValidator := &Node{chainID: 1668}
	if nNoValidator.validateIncomingP2PBlock(fakeIncomingHeader(1668, 100, crypto.Dilithium3SignatureSize)) {
		t.Fatal("block accepted with nil block validator")
	}
	// Dev-mode validator accepts a structurally valid signature; proves the
	// helper reaches the signature predicate rather than rejecting all blocks.
	// Dev mode is only permitted on devnet chain IDs.
	bvDev := core.NewBlockValidator(1333, 30_000_000)
	bvDev.SetDevMode(true)
	nDev := &Node{chainID: 1333, blockValidator: bvDev}
	if !nDev.validateIncomingP2PBlock(fakeIncomingHeader(1333, 100, crypto.Dilithium3SignatureSize)) {
		t.Fatal("dev-mode signed block rejected unexpectedly")
	}
}
