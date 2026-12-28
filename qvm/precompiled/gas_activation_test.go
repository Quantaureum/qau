package precompiled

import (
	"os"
	"testing"
)

// Existing gas-schedule tests exercise the new pricing; enable it for the
// package tests while production defaults to the legacy flat schedule.
func TestMain(m *testing.M) {
	SetMultisigV2GasPricingEnabled(true)
	code := m.Run()
	SetMultisigV2GasPricingEnabled(false)
	os.Exit(code)
}

func TestLegacyMultisigV2GasDefault(t *testing.T) {
	SetMultisigV2GasPricingEnabled(false)
	defer SetMultisigV2GasPricingEnabled(true)
	c := newMultisigV2Precompiled()
	if got := c.RequiredGas([]byte{MultisigV2FuncApproveProposal, 0, 0, 0}); got != MultisigV2GasApprove {
		t.Fatalf("legacy approve gas = %d, want %d", got, MultisigV2GasApprove)
	}
	if got := c.RequiredGas(bytesForRegister(10)); got != MultisigV2GasRegister {
		t.Fatalf("legacy register gas = %d, want %d", got, MultisigV2GasRegister)
	}
}

func bytesForRegister(n int) []byte {
	b := make([]byte, 9)
	b[0] = MultisigV2FuncRegisterWallet
	b[8] = byte(n)
	return b
}
