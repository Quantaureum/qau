package lightclient

import (
	"math/big"
	"testing"

	"github.com/quantaureum/qau/encoding"
	"github.com/quantaureum/qau/types"
)

func TestGHSAXwvpOddLengthMerkleProofAndHighIndex(t *testing.T) {
	mkTx := func(nonce uint64) *encoding.Transaction {
		to := types.Address{0x99}
		return &encoding.Transaction{
			Version: 1, Type: encoding.TxTypeTransfer, Nonce: nonce,
			From: types.Address{1}, To: &to, Value: big.NewInt(1000),
			GasLimit: 21000, GasPrice: big.NewInt(1), ChainID: 1670,
		}
	}
	txs := []*encoding.Transaction{mkTx(1), mkTx(2), mkTx(3)}
	var root types.Hash
	for i := range txs {
		proof, positions := generateTxMerkleProof(txs, i)
		got, err := computeMerkleRootFromProof(txs[i].Hash(), uint32(i), proof, positions)
		if err != nil {
			t.Fatalf("index %d proof failed: %v", i, err)
		}
		if i == 0 {
			root = got
		} else if got != root {
			t.Fatalf("index %d root mismatch", i)
		}
		if i == 0 && len(positions) > 0 {
			high := uint32(1) << uint(len(positions))
			if _, err := computeMerkleRootFromProof(txs[i].Hash(), high, proof, positions); err == nil {
				t.Fatal("txIndex high bit beyond proof depth accepted")
			}
		}
	}
}

func TestGHSAXwvpSyncCommitteeRejectsTrailingAndUnverifiedFirstHeader(t *testing.T) {
	verifier, members := newTestCommittee(t, 3)
	h := testHeader()
	h.ChainID = 1668
	h.Slot = 42
	signedHeader(t, h, []int{0, 1, 2}, members)
	h.SyncCommitteeSig = append(h.SyncCommitteeSig, 0x00)
	if err := verifier.VerifyBlockHeader(h); err == nil {
		t.Fatal("sync committee signature with trailing bytes accepted")
	}

	// A chain whose first header carries no valid committee signature must be
	// rejected (VerifyHeaderChain previously verified only headers[1:]).
	verifier2, _ := newTestCommittee(t, 3)
	headers := chainHeaderPair(t, false)
	headers[0].ChainID = 1668
	headers[0].Slot = 41
	if err := verifier2.VerifyBlockHeader(headers[0]); err == nil {
		t.Fatal("unsigned first header passed VerifyBlockHeader")
	}
}
