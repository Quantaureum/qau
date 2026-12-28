package qtd

import (
	"testing"

	qaucrypto "github.com/quantaureum/qau/crypto"
)

func TestGHSAXwvpC16KyberMaskCancelAndExchange(t *testing.T) {
	kp1, err := GenerateDHMaskKeyPair(1)
	if err != nil {
		t.Fatalf("keypair 1: %v", err)
	}
	defer func() { _ = kp1.PrivateKey.Destroy() }()
	kp2, err := GenerateDHMaskKeyPair(2)
	if err != nil {
		t.Fatalf("keypair 2: %v", err)
	}
	defer func() { _ = kp2.PrivateKey.Destroy() }()
	if len(kp1.PublicKey) != qaucrypto.KyberPublicKeySize {
		t.Fatalf("public key length = %d, want Kyber768 %d", len(kp1.PublicKey), qaucrypto.KyberPublicKeySize)
	}
	pubs := map[int][]byte{1: kp1.PublicKey, 2: kp2.PublicKey}
	sid := GenerateSessionID([]byte("kyber-mask-test"), []int{1, 2})
	exchange := make(map[string][]byte)

	mask1, err := ComputeParticipantMask(1, kp1.PrivateKey, pubs, sid, exchange)
	if err != nil {
		t.Fatalf("mask 1: %v", err)
	}
	ct := exchange[DHMaskPairKey(1, 2)]
	if len(ct) != qaucrypto.KyberCiphertextSize {
		t.Fatalf("exchange ciphertext length = %d, want Kyber768 %d", len(ct), qaucrypto.KyberCiphertextSize)
	}
	mask2, err := ComputeParticipantMask(2, kp2.PrivateKey, pubs, sid, exchange)
	if err != nil {
		t.Fatalf("mask 2: %v", err)
	}
	if !VerifyMasksCancel([]PolyVec{mask1, mask2}) {
		t.Fatal("Kyber768 pairwise masks do not cancel")
	}
	// A higher-ID participant without the lower-ID ciphertext must fail closed.
	if _, err := ComputeParticipantMask(2, kp2.PrivateKey, pubs, sid, map[string][]byte{}); err == nil {
		t.Fatal("ComputeParticipantMask succeeded without Kyber ciphertext")
	}
}

func TestGHSAXwvpC16SetDHKeysUsesKyber768AndRejectsX25519(t *testing.T) {
	kp1, err := GenerateDHMaskKeyPair(1)
	if err != nil {
		t.Fatalf("keypair 1: %v", err)
	}
	defer func() { _ = kp1.PrivateKey.Destroy() }()
	kp2, err := GenerateDHMaskKeyPair(2)
	if err != nil {
		t.Fatalf("keypair 2: %v", err)
	}
	defer func() { _ = kp2.PrivateKey.Destroy() }()

	sess := &QTDSession{participants: []int{1, 2}}
	if err := sess.SetDHKeys(kp1.PrivateKey, map[int][]byte{1: kp1.PublicKey, 2: make([]byte, 32)}); err == nil {
		t.Fatal("SetDHKeys accepted a 32-byte X25519-sized public key")
	}
	pubs := map[int][]byte{1: kp1.PublicKey, 2: kp2.PublicKey}
	if err := sess.SetDHKeys(kp1.PrivateKey, pubs); err != nil {
		t.Fatalf("SetDHKeys with Kyber768 keys: %v", err)
	}
	if !sess.DHMaskEnabled() {
		t.Fatal("masking not enabled after SetDHKeys")
	}
	sess.ClearDHKeys()
	if sess.DHMaskEnabled() {
		t.Fatal("masking still enabled after ClearDHKeys")
	}
}
