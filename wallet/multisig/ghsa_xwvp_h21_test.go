package multisig

import (
	"encoding/binary"
	"testing"
)

type fakeTSSVerifier struct{}

func (fakeTSSVerifier) VerifyCombinedSignature(sig []byte, msg []byte) error { return nil }
func (fakeTSSVerifier) GroupPublicKey() []byte                               { return []byte("group-key") }

func TestGHSAXwvpTimelockAppliesToTSSSignature(t *testing.T) {
	pubkeys, _ := generateTestKeys(t, 3)
	wallet, err := NewMultiSigWallet(&MultiSigConfig{
		RequiredSignatures: 2, TotalSigners: 3, PublicKeys: pubkeys,
		TimeLock: 9999999999,
	})
	if err != nil {
		t.Fatalf("NewMultiSigWallet: %v", err)
	}
	wallet.SetTSSVerifier(fakeTSSVerifier{})
	tx, err := wallet.ProposeTransaction(0, []byte("to"), []byte("v"), nil, 21000, []byte("gp"), 0)
	if err != nil {
		t.Fatalf("ProposeTransaction: %v", err)
	}
	if err := wallet.CollectTSSSignature(tx.TxHash, []byte{1}); err != nil {
		t.Fatalf("CollectTSSSignature: %v", err)
	}
	ready, err := wallet.IsReadyToExecute(tx.TxHash)
	if err != ErrTimeLockActive || ready {
		t.Fatalf("TSS bypassed timelock: ready=%v err=%v", ready, err)
	}
}

func TestGHSAXwvpDeserializeWalletRejectsUnboundedSignerCount(t *testing.T) {
	data := make([]byte, 76)
	binary.BigEndian.PutUint64(data[68:76], ^uint64(0))
	store := NewMultisigStateStore()
	if _, err := store.DeserializeWalletBinary(data); err == nil {
		t.Fatal("unbounded signerCount accepted")
	}
}
