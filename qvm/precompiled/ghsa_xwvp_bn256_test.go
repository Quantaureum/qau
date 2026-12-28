package precompiled

import (
	"bytes"
	"math/big"
	"strings"
	"testing"
)

func TestGHSAXwvpBN256Constants(t *testing.T) {
	wantP, _ := new(big.Int).SetString("30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47", 16)
	wantN, _ := new(big.Int).SetString("30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001", 16)
	if bn256P.Cmp(wantP) != 0 {
		t.Fatalf("bn256P = %x, want %x", bn256P, wantP)
	}
	if bn256N.Cmp(wantN) != 0 {
		t.Fatalf("bn256N = %x, want %x", bn256N, wantN)
	}
}

func TestGHSAXwvpBN256PairingEmptyInputIsIdentity(t *testing.T) {
	out, err := newBN256Pairing().Run(nil)
	if err != nil {
		t.Fatalf("empty pairing input rejected: %v", err)
	}
	if len(out) != 32 || out[31] != 1 {
		t.Fatalf("empty pairing output = %x, want 32-byte 1", out)
	}
}

func TestGHSAXwvpBN256PairingRejectsNonCanonicalCoordinates(t *testing.T) {
	bad := make([]byte, 192)
	bn256P.FillBytes(bad[0:32]) // x = p (non-canonical), y = 0
	_, err := newBN256Pairing().Run(bad)
	if err == nil || !strings.Contains(err.Error(), "canonical") {
		t.Fatalf("non-canonical G1 x err = %v, want canonical error", err)
	}
	// Check G2 coordinate lane too (x.A1 = p).
	bad2 := make([]byte, 192)
	bn256P.FillBytes(bad2[64:96])
	_, err = newBN256Pairing().Run(bad2)
	if err == nil || !strings.Contains(err.Error(), "canonical") {
		t.Fatalf("non-canonical G2 coordinate err = %v, want canonical error", err)
	}
	// parseBN256G1 shares the corrected modulus.
	if _, err := parseBN256G1(bad[0:32], bad[32:64]); err == nil {
		t.Fatal("parseBN256G1 accepted x == p")
	}
}

func TestGHSAXwvpBN256PairingInfinityIdentity(t *testing.T) {
	// Two infinity pairs multiply to the identity in GT.
	out, err := newBN256Pairing().Run(make([]byte, 384))
	if err != nil {
		t.Fatalf("infinity pairing rejected: %v", err)
	}
	if !bytes.Equal(out, append(make([]byte, 31), 1)) {
		t.Fatalf("infinity pairing output = %x, want 1", out)
	}
}
