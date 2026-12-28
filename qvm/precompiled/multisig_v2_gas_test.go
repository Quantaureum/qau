// Quantaureum Node source, version 1.0.0.
package precompiled

import (
	"encoding/binary"
	"testing"
)

// TestRun09_MultisigV2GasScalesWithStateWrites verifies the run-09 fix:
// RequiredGas for registerWallet/createProposal must scale with the number of
// storage slots the handler writes (2+signerCount and 10+ceil(dataLen/32)).
// Previously both actions returned a flat constant, letting any EOA persist
// ~1034 slots for a flat charge.
func TestRun09_MultisigV2GasScalesWithStateWrites(t *testing.T) {
	c := newMultisigV2Precompiled()

	buildRegister := func(signers int) []byte {
		input := make([]byte, 1+4+4+32+signers*20)
		input[0] = MultisigV2FuncRegisterWallet
		binary.BigEndian.PutUint32(input[1:5], 1)
		binary.BigEndian.PutUint32(input[5:9], uint32(signers))
		return input
	}
	smallReg := c.RequiredGas(buildRegister(1))
	bigReg := c.RequiredGas(buildRegister(100))
	if diff := bigReg - smallReg; diff < 99*20000 {
		t.Fatalf("registerWallet RequiredGas delta = %d, want >= %d (must charge per signer slot)", diff, 99*20000)
	}

	buildCreate := func(dataLen int) []byte {
		input := make([]byte, 1+92+dataLen)
		input[0] = MultisigV2FuncCreateProposal
		binary.BigEndian.PutUint32(input[89:93], uint32(dataLen))
		return input
	}
	smallCreate := c.RequiredGas(buildCreate(0))
	bigCreate := c.RequiredGas(buildCreate(32 * 1024))
	if diff := bigCreate - smallCreate; diff < 1024*20000 {
		t.Fatalf("createProposal RequiredGas delta = %d, want >= %d (must charge per data chunk slot)", diff, 1024*20000)
	}
}
