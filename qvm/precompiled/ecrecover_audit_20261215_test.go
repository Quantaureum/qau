// Quantaureum Node source, version 1.0.0.
package precompiled

import (
	"math/big"
	"testing"

	k1 "github.com/quantaureum/qau/qvm/secp256k1"
	"golang.org/x/crypto/sha3"
)

// Regression test for the 2026-12-15 audit finding: recoverECDSAPubKey
// multiplied u1 by an extra s, so ecrecover returned the wrong address for
// valid signatures (and any chosen public key could be forged). This test
// builds a real secp256k1 signature and checks that the precompile recovers
// the signer's address.
func TestAudit_ECRecoverRecoversSigner(t *testing.T) {
	n := new(big.Int).SetBytes([]byte{
		0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
		0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
		0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B,
		0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41,
	})
	curve := k1.Shared()

	// Private key d = 1 => public key Q = G.
	gx, gy := curve.ScalarBaseMult([]byte{1})

	// Deterministic nonce k = 2.
	rx, ry := curve.ScalarBaseMult([]byte{2})
	r := new(big.Int).Mod(rx, n)

	hash := make([]byte, 32)
	for i := range hash {
		hash[i] = byte(i + 1)
	}
	z := new(big.Int).SetBytes(hash)
	z.Mod(z, n)

	// s = k^{-1} * (z + r*d) mod n, with d = 1.
	kInv := new(big.Int).ModInverse(big.NewInt(2), n)
	s := new(big.Int).Mul(r, big.NewInt(1))
	s.Add(s, z)
	s.Mul(s, kInv)
	s.Mod(s, n)

	recID := int(ry.Bit(0))
	halfN := new(big.Int).Rsh(n, 1)
	if s.Cmp(halfN) > 0 {
		s.Sub(n, s)
		recID ^= 1
	}
	v := big.NewInt(int64(27 + recID))

	input := make([]byte, 128)
	copy(input[0:32], hash)
	v.FillBytes(input[32:64])
	r.FillBytes(input[64:96])
	s.FillBytes(input[96:128])

	out, err := newECRecover().Run(input)
	if err != nil {
		t.Fatalf("ecrecover Run: %v", err)
	}

	// Expected address = last 20 bytes of keccak256(uncompressed pubkey[1:]).
	pub := make([]byte, 64)
	gx.FillBytes(pub[0:32])
	gy.FillBytes(pub[32:64])
	h := sha3.NewLegacyKeccak256()
	h.Write(pub)
	digest := h.Sum(nil)
	want := make([]byte, 32)
	copy(want[12:], digest[12:])

	for i := range want {
		if out[i] != want[i] {
			t.Fatalf("ecrecover output %x, want %x", out, want)
		}
	}
}
