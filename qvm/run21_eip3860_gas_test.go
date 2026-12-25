// Quantaureum Node source, version 1.0.0.
package qvm

import "testing"

func TestRun21_createInitcodeGasCostMatchesEIP3860(t *testing.T) {
	if got, err := createInitcodeGasCost(1024); err != nil || got != 64 {
		t.Fatalf("1024-byte initcode cost = %d (err %v), want 64", got, err)
	}
	if got, err := createInitcodeGasCost(33); err != nil || got != 4 {
		t.Fatalf("33-byte initcode cost = %d (err %v), want 4", got, err)
	}
	if got, err := createInitcodeGasCost(0); err != nil || got != 0 {
		t.Fatalf("0-byte initcode cost = %d (err %v), want 0", got, err)
	}
}
