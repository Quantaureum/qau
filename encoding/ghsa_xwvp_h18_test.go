package encoding

import (
	"math/big"
	"testing"

	"github.com/quantaureum/qau/crypto"
	"github.com/quantaureum/qau/types"
)

func TestGHSAXwvpPrivacyEncryptedAmountAcceptsKyberCiphertext(t *testing.T) {
	val := make([]byte, crypto.KyberCiphertextSize+60)
	tx := &Transaction{
		Version: 1, Type: TxTypePrivacy, Nonce: 1, ChainID: 1668,
		From: types.Address{1}, GasLimit: 100000, GasPrice: big.NewInt(1),
		PrivacyEncryptedAmounts: [][]byte{val},
	}
	data, err := MarshalTransaction(tx)
	if err != nil {
		t.Fatalf("MarshalTransaction: %v", err)
	}
	if _, err := UnmarshalTransaction(data); err != nil {
		t.Fatalf("Kyber-sized encrypted amount rejected: %v", err)
	}
}

func TestGHSAXwvpValidateBlockHeaderConsumesAllFields(t *testing.T) {
	bf := big.NewInt(1_000_000_000)
	h := &BlockHeader{
		Version: 1, Height: 5, Timestamp: 100, ChainID: 1668,
		ProposerAddr: types.Address{1}, Slot: 9, Epoch: 2,
		RANDAOReveal: types.Hash{1}, Attestations: []byte{1, 2},
		JustifiedEpoch: 1, FinalizedEpoch: 1, BaseFee: bf,
		GasUsed: 21000, GasLimit: 30000000, SyncCommitteeSig: []byte{3},
		SyncCommitteeBits: []byte{4}, ExcessBlobGas: 7, BlobGasUsed: 8,
		DAAttestation: []byte{5}, DABlobCommitments: []byte{6}, KeyVersion: 1,
		QTDSignature: []byte{7}, ReviewAttestationRoot: types.Hash{2},
		ExecutiveSealers: []byte{8}, FinalityType: 1,
		VRFAccumulator: types.Hash{3}, QTDGroupKey: []byte{9}, QTDGroupKeyProof: []byte{10},
	}
	data, err := MarshalBlockHeader(h)
	if err != nil {
		t.Fatalf("MarshalBlockHeader: %v", err)
	}
	if err := ValidateBlockHeaderData(data); err != nil {
		t.Fatalf("ValidateBlockHeaderData rejected valid full header: %v", err)
	}
}

func TestGHSAXwvpUserOperationRejectsTruncatingOpTypeAndLargeFees(t *testing.T) {
	buf := NewWriteBuffer()
	buf.EncodeUint32Field(13, 256)
	uo, err := UnmarshalUserOperation(buf.Bytes())
	if err == nil {
		t.Fatalf("OpType 256 truncated to %d", uo.OpType)
	}
	buf = NewWriteBuffer()
	buf.EncodeBytesField(8, make([]byte, 33))
	if _, err := UnmarshalUserOperation(buf.Bytes()); err == nil {
		t.Fatal("33-byte MaxFeePerGas accepted")
	}
	buf = NewWriteBuffer()
	buf.EncodeBytesField(8, make([]byte, 32))
	buf.EncodeBytesField(9, make([]byte, 1))
	if uo, err := UnmarshalUserOperation(buf.Bytes()); err != nil || uo.MaxFeePerGas == nil {
		t.Fatalf("valid 32-byte MaxFeePerGas rejected: %v", err)
	}
}

func TestGHSAXwvpFakeExponentialUsesI(t *testing.T) {
	if got := fakeExponential(1, 1, 1); got.Cmp(big.NewInt(2)) != 0 {
		t.Fatalf("fakeExponential(1,1,1) = %s, want 2", got)
	}
}
