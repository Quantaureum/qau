// Quantaureum Node source, version 1.0.0.
package precompiled

// run-15 audit regression tests:
// qvm/precompiled/multisig-v2-approve-dilithium-verify-flat-gas.
//
// approveProposalV2 runs a full Dilithium3 verification (priced at 500000 by
// the dedicated dilithiumVerify precompile) plus up to two storage slot
// writes, but RequiredGas charged only the flat MultisigV2GasApprove (80000).

import (
	"testing"

	"github.com/quantaureum/qau/crypto"
)

func TestRun15_MultisigV2ApproveGasPricesDilithiumVerify(t *testing.T) {
	c := newMultisigV2Precompiled()
	input := make([]byte, 1+32+crypto.Dilithium3PublicKeySize+crypto.Dilithium3SignatureSize)
	input[0] = MultisigV2FuncApproveProposal
	got := c.RequiredGas(input)
	const verifyCost = uint64(500000)
	if got < verifyCost {
		t.Fatalf("approveProposal RequiredGas = %d, want >= %d (Dilithium3 verification is priced at 500000 by dilithiumVerify)", got, verifyCost)
	}
	if got < verifyCost+2*multisigV2SlotWriteGas {
		t.Fatalf("approveProposal RequiredGas = %d, want >= %d (verification plus up to two slot writes)", got, verifyCost+2*multisigV2SlotWriteGas)
	}
}
