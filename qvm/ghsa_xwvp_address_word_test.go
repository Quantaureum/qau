package qvm

import (
	"math/big"
	"testing"
)

func TestGHSAXwvpAddressToWordRightAligned(t *testing.T) {
	addr := Address{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14}
	w := AddressToWord(addr)
	for i := 0; i < 12; i++ {
		if w[i] != 0 {
			t.Fatalf("word[%d]=%x, want zero padding", i, w[i])
		}
	}
	want := new(big.Int).SetBytes(addr[:])
	if got := w.ToBigInt(); got.Cmp(want) != 0 {
		t.Fatalf("right-aligned word value = %s, want %s", got, want)
	}
}
