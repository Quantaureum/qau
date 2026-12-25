package trie

import (
	"bytes"
	"testing"

	"github.com/quantaureum/qau/types"
)

func TestGHSAXwvpVerkleImportCodeAndColonAddress(t *testing.T) {
	code := []byte{0x60, 0x00, 0x60, 0x00}
	src := NewVerkleStateDB()
	codeHash := src.SetCode(code)
	// Raw address containing ':' (0x3a) in byte 3 exercises fixed-width storage parsing.
	addr := types.Address{0x01, 0x02, 0x03, 0x3a, 0x05}
	slot := types.Hash{0x3a, 0x01, 0x02, 0x03}
	if err := src.SetStorage(addr, slot, []byte{0xde, 0xad, 0xbe, 0xef}); err != nil {
		t.Fatalf("SetStorage: %v", err)
	}

	dump := src.Dump()
	// Verify dump actually carries both entries before import.
	var sawCode, sawStorage bool
	for k := range dump {
		if bytes.HasPrefix([]byte(k), []byte("code:")) {
			sawCode = true
		}
		if bytes.HasPrefix([]byte(k), []byte("storage:")) {
			sawStorage = true
		}
	}
	if !sawCode || !sawStorage {
		t.Fatalf("dump missing entries: code=%v storage=%v", sawCode, sawStorage)
	}

	dst := NewVerkleStateDB()
	if err := dst.Import(dump); err != nil {
		t.Fatalf("Import: %v", err)
	}
	gotCode, err := dst.GetCode(codeHash)
	if err != nil || !bytes.Equal(gotCode, code) {
		t.Fatalf("imported code = %x err=%v, want %x", gotCode, err, code)
	}
	// Import fills the flat node maps; round-trip Dump verifies the fixed-width
	// storage key parsing for an address containing ':' (0x3a).
	roundTrip := dst.Dump()
	if len(roundTrip) != len(dump) {
		t.Fatalf("round-trip dump entries = %d, want %d", len(roundTrip), len(dump))
	}
	for k, v := range dump {
		got, ok := roundTrip[k]
		if !ok || !bytes.Equal(got, v) {
			t.Fatalf("round-trip entry %x missing or changed", []byte(k)[:8])
		}
	}
}
