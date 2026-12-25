package qvm

import "testing"

func TestGHSAXwvpCallStipendIsFreeForValueCalls(t *testing.T) {
	parent, child := splitCallGas(10_000+GasCallStipend, true)
	if parent != 10_000 {
		t.Fatalf("parent charged gas = %d, want 10000", parent)
	}
	if child != 10_000+GasCallStipend {
		t.Fatalf("child gas = %d, want %d", child, 10_000+GasCallStipend)
	}
	// Non-value calls receive and pay the same allocation.
	parent, child = splitCallGas(12_300, false)
	if parent != 12_300 || child != 12_300 {
		t.Fatalf("non-value split = (%d,%d), want (12300,12300)", parent, child)
	}
}
