package stealth

import (
	"bytes"
	"testing"

	"github.com/quantaureum/qau/crypto"
)

func TestGHSAXwvpC15StealthKeyRequiresSpendSecret(t *testing.T) {
	sm := NewStealthManager()
	metaAddr, spendPriv, _, kemPriv, err := GenerateStealthKeys()
	if err != nil {
		t.Fatalf("GenerateStealthKeys: %v", err)
	}
	if len(metaAddr.StealthPublicKeys) == 0 {
		t.Fatal("meta address carries no stealth key pool")
	}
	sm.RegisterStealthAddress(makeTestAddr(1), metaAddr)

	senderKey, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("sender key: %v", err)
	}
	defer senderKey.Private.Zeroize()

	stealthAddr, ann, err := sm.GenerateStealthAddress(metaAddr, senderKey.Private)
	if err != nil {
		t.Fatalf("GenerateStealthAddress: %v", err)
	}
	// The announcement must reference one of the receiver's public pool keys,
	// never a key derived solely from the KEM shared secret.
	found := false
	for _, pk := range metaAddr.StealthPublicKeys {
		if bytes.Equal(pk, stealthAddr.EphemeralPubKey) {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("stealth address is not from the receiver-derived public key pool")
	}

	// Only the receiver's spend private key recovers the matching key.
	recovered, err := sm.RecoverPrivateKey(ann, kemPriv, spendPriv.Bytes())
	if err != nil {
		t.Fatalf("RecoverPrivateKey: %v", err)
	}
	priv, err := crypto.PrivateKeyFromBytes(recovered)
	if err != nil {
		t.Fatalf("PrivateKeyFromBytes: %v", err)
	}
	if !bytes.Equal(priv.PublicKey().Bytes(), stealthAddr.EphemeralPubKey) {
		t.Fatal("recovered private key does not match stealth public key")
	}

	wrongSpend, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("wrong spend key: %v", err)
	}
	defer wrongSpend.Private.Zeroize()
	if _, err := sm.RecoverPrivateKey(ann, kemPriv, wrongSpend.Private.Bytes()); err == nil {
		t.Fatal("RecoverPrivateKey succeeded with the wrong spend private key")
	}
	_, _, _, wrongKEM, err := GenerateStealthKeys()
	if err != nil {
		t.Fatalf("wrong KEM key: %v", err)
	}
	if _, err := sm.RecoverPrivateKey(ann, wrongKEM, spendPriv.Bytes()); err == nil {
		t.Fatal("RecoverPrivateKey succeeded with the wrong KEM private key")
	}
}
