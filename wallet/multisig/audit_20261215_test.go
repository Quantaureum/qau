// Quantaureum Node source, version 1.0.0.
package multisig

import "testing"

// Regression test for the 2026-12-15 audit finding: ProposeTransaction never
// copied config.ChainID into the transaction, so computeTxHash always hashed
// ChainID=0 and approvals could replay across chains sharing the same signer
// set.
func TestAudit_ProposeTransactionBindsChainID(t *testing.T) {
	pubkeys, _ := generateTestKeys(t, 3)
	w1, err := NewMultiSigWallet(&MultiSigConfig{
		RequiredSignatures: 2, TotalSigners: 3, PublicKeys: pubkeys, ChainID: 1668,
	})
	if err != nil {
		t.Fatalf("wallet 1: %v", err)
	}
	w2, err := NewMultiSigWallet(&MultiSigConfig{
		RequiredSignatures: 2, TotalSigners: 3, PublicKeys: pubkeys, ChainID: 1669,
	})
	if err != nil {
		t.Fatalf("wallet 2: %v", err)
	}
	tx1, err := w1.ProposeTransaction(0, []byte("to"), []byte("value"), nil, 21000, []byte("gasprice"), 0)
	if err != nil {
		t.Fatalf("propose 1: %v", err)
	}
	tx2, err := w2.ProposeTransaction(0, []byte("to"), []byte("value"), nil, 21000, []byte("gasprice"), 0)
	if err != nil {
		t.Fatalf("propose 2: %v", err)
	}
	if tx1.ChainID != 1668 || tx2.ChainID != 1669 {
		t.Fatalf("tx chain IDs = %d/%d, want 1668/1669", tx1.ChainID, tx2.ChainID)
	}
	if string(tx1.TxHash) == string(tx2.TxHash) {
		t.Fatal("transactions on different chains share the same hash")
	}
}
