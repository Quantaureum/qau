package consensus

import (
	"testing"

	qcrypto "github.com/quantaureum/qau/crypto"
	"github.com/quantaureum/qau/types"
)

func TestGHSAXwvpC03PermanentSlashEvidenceRoundTripAndVerify(t *testing.T) {
	kp, err := qcrypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	defer func() { _ = kp.Private.Zeroize() }()
	addr := kp.Public.Address()
	v1 := &Vote{Type: VoteTypePrevote, Height: 10, Round: 1, BlockHash: types.Hash{1}, ValidatorAddr: addr}
	v2 := &Vote{Type: VoteTypePrevote, Height: 10, Round: 1, BlockHash: types.Hash{2}, ValidatorAddr: addr}
	if err := v1.Sign(kp.Private); err != nil {
		t.Fatalf("sign v1: %v", err)
	}
	if err := v2.Sign(kp.Private); err != nil {
		t.Fatalf("sign v2: %v", err)
	}
	ev := &SlashingEvidence{
		Reason: SlashingReasonDoubleSigning, ValidatorAddr: addr, Height: 10,
		Vote1: v1, Vote2: v2, Timestamp: 999,
	}
	encoded, err := EncodePermanentSlashEvidence([]*SlashingEvidence{ev})
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	decoded, err := DecodePermanentSlashEvidence(encoded)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if len(decoded) != 1 || decoded[0].ValidatorAddr != addr || decoded[0].Reason != SlashingReasonDoubleSigning {
		t.Fatalf("decoded evidence mismatch: %+v", decoded)
	}
	lookup := func(a types.Address) ([]byte, error) {
		if a != addr {
			return nil, errPermanentSlashEvidenceInvalid
		}
		return kp.Public.Bytes(), nil
	}
	if err := VerifyPermanentSlashEvidence(decoded[0], 1000, lookup); err != nil {
		t.Fatalf("VerifyPermanentSlashEvidence: %v", err)
	}
	// Inline public key makes verification self-contained (no external lookup).
	decodedWithKey, err := DecodePermanentSlashEvidence(encoded)
	if err != nil {
		t.Fatalf("Decode with key: %v", err)
	}
	decodedWithKey[0].ValidatorPubKey = kp.Public.Bytes()
	encodedWithKey, err := EncodePermanentSlashEvidence(decodedWithKey)
	if err != nil {
		t.Fatalf("Encode with key: %v", err)
	}
	decodedInline, err := DecodePermanentSlashEvidence(encodedWithKey)
	if err != nil {
		t.Fatalf("Decode inline key: %v", err)
	}
	if err := VerifyPermanentSlashEvidence(decodedInline[0], 1000, nil); err != nil {
		t.Fatalf("VerifyPermanentSlashEvidence inline key: %v", err)
	}
	// Wrong validator address must fail.
	decoded[0].ValidatorAddr = types.Address{0xFF}
	if err := VerifyPermanentSlashEvidence(decoded[0], 1000, lookup); err == nil {
		t.Fatal("verification accepted mismatched validator address")
	}
	// Stale evidence must fail.
	decoded[0].ValidatorAddr = addr
	if err := VerifyPermanentSlashEvidence(decoded[0], 1000+maxPermanentSlashEvidenceAge+1, lookup); err == nil {
		t.Fatal("verification accepted stale evidence")
	}
}
