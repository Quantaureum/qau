// Quantaureum Node source, version 1.0.0.
package qvm

import (
	"testing"

	"github.com/quantaureum/qau/types"
)

func TestAuditRun2EntryPointAddressParsesAndIsNonZero(t *testing.T) {
	if len(EntryPointAddressHex) != 42 {
		t.Fatalf("EntryPointAddressHex length = %d, want 42", len(EntryPointAddressHex))
	}
	parsed, err := types.ParseHexAddress(EntryPointAddressHex)
	if err != nil {
		t.Fatalf("EntryPointAddressHex does not parse: %v", err)
	}
	if parsed == (types.Address{}) {
		t.Fatal("EntryPointAddressHex parses to the zero address")
	}
	if parsed != EntryPointAddress {
		t.Fatal("EntryPointAddress constant does not match its advertised hex string")
	}
}

func TestAuditRun2JumpDestCacheByteBudget(t *testing.T) {
	interp := NewInterpreter()
	for i := 0; i < 12; i++ {
		code := make([]byte, MaxInitCodeSize)
		for j := range code {
			code[j] = byte(JUMPDEST)
		}
		code[0] = byte(INVALID)
		code[1] = byte(i)
		if dests := interp.analyzeJumpDests(code); len(dests) == 0 {
			t.Fatal("expected destinations")
		}
	}
	if interp.jumpDestBytes > maxJumpDestCacheBytes {
		t.Fatalf("cache retained %d estimated bytes, budget is %d", interp.jumpDestBytes, maxJumpDestCacheBytes)
	}
	if len(interp.jumpDestCache) >= 12 {
		t.Fatalf("byte budget did not evict: %d entries retained", len(interp.jumpDestCache))
	}
}
