// Quantaureum Node source, version 1.0.0.
package consensus

import (
	"bytes"
	"testing"

	"github.com/quantaureum/qau/crypto"
	"github.com/quantaureum/qau/types"
)

// R8-GHSA-gqc7-vg24-fxj6 regression tests: from the activation epoch onward
// the VRF output is independent of the non-unique Dilithium signature, so
// varying the packed private key's K component cannot grind outputs.

func TestR8_VRFUniqueOutputFromActivationEpoch(t *testing.T) {
	old := VRFUniqueOutputActivation()
	SetVRFUniqueOutputActivation(10)
	t.Cleanup(func() { SetVRFUniqueOutputActivation(old) })

	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	var seed types.Hash
	seed[0] = 0x42

	// Before activation legacy proof-derived outputs differ across K variants.
	legacyProof, legacyOut, err := GenerateVRFAtEpoch(kp.Private, seed, 9)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyVRFAtEpoch(kp.Public, seed, legacyProof, legacyOut, 9); err != nil {
		t.Fatalf("legacy epoch verification failed: %v", err)
	}

	SetVRFUniqueOutputActivation(10)
	orig := kp.Private.Bytes()
	baseProof, baseOut, err := GenerateVRFAtEpoch(kp.Private, seed, 10)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(baseOut.Value[:], legacyOut.Value[:]) {
		t.Fatal("v2 output unexpectedly equals legacy output")
	}
	for i := 0; i < 10; i++ {
		b := append([]byte(nil), orig...)
		b[32+i%32] ^= byte(i + 1) // K region
		priv2, err := crypto.PrivateKeyFromBytes(b)
		if err != nil {
			t.Fatalf("variant %d import: %v", i, err)
		}
		if !bytes.Equal(priv2.PublicKey().Bytes(), kp.Public.Bytes()) {
			t.Fatalf("variant %d public key changed", i)
		}
		p2, o2, err := GenerateVRFAtEpoch(priv2, seed, 10)
		if err != nil {
			t.Fatalf("variant %d generate: %v", i, err)
		}
		if !bytes.Equal(o2.Value[:], baseOut.Value[:]) {
			t.Fatalf("variant %d produced a different v2 output (grinding still possible)", i)
		}
		if err := VerifyVRFAtEpoch(kp.Public, seed, p2, o2, 10); err != nil {
			t.Fatalf("variant %d verify at epoch 10: %v", i, err)
		}
	}
	_ = baseProof
	// Cross-epoch derivations are rejected.
	if err := VerifyVRFAtEpoch(kp.Public, seed, baseProof, &VRFOutput{Value: legacyOut.Value}, 10); err == nil {
		t.Fatal("legacy output accepted at v2 epoch")
	}
	if err := VerifyVRFAtEpoch(kp.Public, seed, legacyProof, baseOut, 9); err == nil {
		t.Fatal("v2 output accepted at legacy epoch")
	}
}

func TestR8_VRFWrapperFailClosedByDefault(t *testing.T) {
	old := VRFUniqueOutputActivation()
	SetVRFUniqueOutputActivation(0)
	t.Cleanup(func() { SetVRFUniqueOutputActivation(old) })
	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	var seed types.Hash
	seed[1] = 7
	proof, out, err := GenerateVRF(kp.Private, seed)
	if err != nil {
		t.Fatal(err)
	}
	want := computeVRFOutputUniqueV2(kp.Public.Bytes(), seed)
	if !bytes.Equal(out.Value[:], want[:]) {
		t.Fatal("default GenerateVRF must use unique v2 output (fail-closed)")
	}
	if err := VerifyVRF(kp.Public, seed, proof, out); err != nil {
		t.Fatalf("default VerifyVRF failed: %v", err)
	}
}
