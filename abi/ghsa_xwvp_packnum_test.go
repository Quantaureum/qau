package abi

import (
	"math/big"
	"testing"
)

func TestGHSAXwvpPackNumBounds(t *testing.T) {
	huge := new(big.Int).Lsh(big.NewInt(1), 300)
	cases := []struct {
		name    string
		value   any
		size    int
		signed  bool
		wantErr bool
	}{
		{"typed nil", (*big.Int)(nil), 256, false, true},
		{"oversized uint256", huge, 256, false, true},
		{"uint8 overflow", big.NewInt(256), 8, false, true},
		{"neg uint8", big.NewInt(-1), 8, false, true},
		{"int8 overflow", big.NewInt(128), 8, true, true},
		{"int8 underflow", big.NewInt(-129), 8, true, true},
		{"uint8 max", big.NewInt(255), 8, false, false},
		{"int8 min", big.NewInt(-128), 8, true, false},
		{"uint256 max", new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1)), 256, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("packNum panicked: %v", r)
				}
			}()
			_, err := packNum(tc.value, tc.size, tc.signed)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr=%v", err, tc.wantErr)
			}
		})
	}
}
