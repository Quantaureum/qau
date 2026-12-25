package node

import (
	"testing"

	"github.com/quantaureum/qau/consensus"
	qcrypto "github.com/quantaureum/qau/crypto"
	"github.com/quantaureum/qau/encoding"
	"github.com/quantaureum/qau/qaudb/state"
	"github.com/quantaureum/qau/txpool"
	"github.com/quantaureum/qau/types"
)

func TestGHSAXwvpC03BlockHeaderEvidenceStateTransition(t *testing.T) {
	kp, err := qcrypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	defer func() { _ = kp.Private.Zeroize() }()
	addr := kp.Public.Address()
	v1 := &consensus.Vote{Type: consensus.VoteTypePrevote, Height: 5, Round: 0, BlockHash: types.Hash{1}, ValidatorAddr: addr}
	v2 := &consensus.Vote{Type: consensus.VoteTypePrevote, Height: 5, Round: 0, BlockHash: types.Hash{2}, ValidatorAddr: addr}
	if err := v1.Sign(kp.Private); err != nil {
		t.Fatalf("sign v1: %v", err)
	}
	if err := v2.Sign(kp.Private); err != nil {
		t.Fatalf("sign v2: %v", err)
	}
	ev := &consensus.SlashingEvidence{
		Reason: consensus.SlashingReasonDoubleSigning, ValidatorAddr: addr,
		Height: 5, Vote1: v1, Vote2: v2, Timestamp: 1999,
	}
	encoded, err := consensus.EncodePermanentSlashEvidence([]*consensus.SlashingEvidence{ev})
	if err != nil {
		t.Fatalf("encode evidence: %v", err)
	}
	header := &encoding.BlockHeader{
		Height: 10, Timestamp: 2000, PermanentSlashEvidence: encoded,
	}
	// Encoding must round-trip the header field (included in block hash/signature).
	raw, err := encoding.MarshalBlockHeader(header)
	if err != nil {
		t.Fatalf("MarshalBlockHeader: %v", err)
	}
	decodedHeader, err := encoding.UnmarshalBlockHeader(raw)
	if err != nil {
		t.Fatalf("UnmarshalBlockHeader: %v", err)
	}
	if len(decodedHeader.PermanentSlashEvidence) == 0 {
		t.Fatal("PermanentSlashEvidence lost in header round-trip")
	}

	lookup := func(a types.Address) ([]byte, error) {
		if a != addr {
			return nil, consensus.ErrSlashingEvidenceInvalid
		}
		return kp.Public.Bytes(), nil
	}
	sdb := state.NewStateDB()
	if err := applyPermanentSlashEvidenceToState(header, sdb, 11, lookup); err == nil {
		t.Fatal("evidence before activation height must be rejected")
	}
	if err := applyPermanentSlashEvidenceToState(header, sdb, 0, lookup); err != nil {
		t.Fatalf("apply evidence: %v", err)
	}
	stateAdapter := &stateDBAdapter{stateDB: sdb}
	if !txpool.IsPermanentlySlashedInState(stateAdapter, addr) {
		t.Fatal("permanent slash marker not applied to StateDB")
	}

	badHeader := *header
	badHeader.PermanentSlashEvidence = []byte{0xff}
	if err := applyPermanentSlashEvidenceToState(&badHeader, sdb, 0, lookup); err == nil {
		t.Fatal("malformed evidence accepted")
	}
}
