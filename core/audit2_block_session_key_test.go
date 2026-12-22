// Quantaureum Node source, version 1.0.0.
package core

import (
	"errors"
	"testing"

	"github.com/quantaureum/qau/consensus"
	"github.com/quantaureum/qau/crypto"
	"github.com/quantaureum/qau/types"
)

// audit2EpochLookup implements both ValidatorLookup and EpochValidatorLookup.
type audit2EpochLookup struct {
	base        []byte
	effective   map[uint64][]byte
	revokedFrom uint64
}

func (l *audit2EpochLookup) GetValidatorPublicKey(addr types.Address) ([]byte, error) {
	return l.base, nil
}

func (l *audit2EpochLookup) IsValidator(addr types.Address) bool { return true }

func (l *audit2EpochLookup) GetValidatorPublicKeyAtEpoch(addr types.Address, epoch uint64) ([]byte, error) {
	if l.revokedFrom != 0 && epoch >= l.revokedFrom {
		return nil, ErrValidatorRevoked
	}
	if pk, ok := l.effective[epoch]; ok {
		return pk, nil
	}
	return l.base, nil
}

func audit2ArmBlockSessionGate(t *testing.T, epoch uint64) {
	t.Helper()
	prev := consensus.BlockSessionKeyEnforcementActivation()
	consensus.SetBlockSessionKeyEnforcementActivation(epoch)
	t.Cleanup(func() { consensus.SetBlockSessionKeyEnforcementActivation(prev) })
}

func TestAudit2_BlockSignatureSessionKeyRotation(t *testing.T) {
	audit2ArmBlockSessionGate(t, 1)
	baseKP, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	sessionKP, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	lookup := &audit2EpochLookup{
		base:      baseKP.Public.Bytes(),
		effective: map[uint64][]byte{2: sessionKP.Public.Bytes()},
	}
	v := NewBlockValidator(1333, 30_000_000)
	v.SetValidatorLookup(lookup)

	header := tssV1NewHeader(2)
	signingData := tssV1SigningData(t, v, header)
	header.Signature = tssV1Sign(t, baseKP, signingData)
	if err := v.ValidateSignature(header); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("base-key signature accepted after rotation at epoch 2: %v", err)
	}

	header.Signature = tssV1Sign(t, sessionKP, signingData)
	if err := v.ValidateSignature(header); err != nil {
		t.Fatalf("session-key signature rejected at epoch 2: %v", err)
	}

	// Epoch 1 is before the session activation: the base key remains valid.
	pre := tssV1NewHeader(1)
	preData := tssV1SigningData(t, v, pre)
	pre.Signature = tssV1Sign(t, baseKP, preData)
	if err := v.ValidateSignature(pre); err != nil {
		t.Fatalf("pre-rotation base-key signature rejected: %v", err)
	}
}

func TestAudit2_BlockSignatureRevocation(t *testing.T) {
	audit2ArmBlockSessionGate(t, 1)
	baseKP, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	lookup := &audit2EpochLookup{
		base:        baseKP.Public.Bytes(),
		revokedFrom: 2,
	}
	v := NewBlockValidator(1333, 30_000_000)
	v.SetValidatorLookup(lookup)

	header := tssV1NewHeader(2)
	signingData := tssV1SigningData(t, v, header)
	header.Signature = tssV1Sign(t, baseKP, signingData)
	err = v.ValidateSignature(header)
	if !errors.Is(err, ErrValidatorRevoked) || !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("revoked validator block must fail closed, got %v", err)
	}

	// Historical pre-revocation epoch remains verifiable.
	pre := tssV1NewHeader(1)
	preData := tssV1SigningData(t, v, pre)
	pre.Signature = tssV1Sign(t, baseKP, preData)
	if err := v.ValidateSignature(pre); err != nil {
		t.Fatalf("pre-revocation block rejected: %v", err)
	}
}

func TestAudit2_BlockSignatureSessionKeyBlocksGroupBypass(t *testing.T) {
	audit2ArmBlockSessionGate(t, 1)
	baseKP, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	sessionKP, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	groupKP, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	lookup := &audit2EpochLookup{
		base:      baseKP.Public.Bytes(),
		effective: map[uint64][]byte{2: sessionKP.Public.Bytes()},
	}
	v := NewBlockValidator(1333, 30_000_000)
	v.SetValidatorLookup(lookup)
	v.SetTSSV1ProposalActivationEpoch(1)
	v.SetTSSV1GroupKeyLookup(func(epoch uint64) []byte { return groupKP.Public.Bytes() })

	header := tssV1NewHeader(2)
	signingData := tssV1SigningData(t, v, header)
	bound := tssV1Bound(header, signingData)
	header.Signature = tssV1Sign(t, groupKP, bound)
	if err := v.ValidateSignature(header); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("group signature accepted while session key is active: %v", err)
	}
}

func TestAudit2_BlockSignatureGateDisabledLegacy(t *testing.T) {
	audit2ArmBlockSessionGate(t, 0)
	baseKP, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	sessionKP, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	lookup := &audit2EpochLookup{
		base:        baseKP.Public.Bytes(),
		effective:   map[uint64][]byte{2: sessionKP.Public.Bytes()},
		revokedFrom: 2,
	}
	v := NewBlockValidator(1333, 30_000_000)
	v.SetValidatorLookup(lookup)
	header := tssV1NewHeader(2)
	signingData := tssV1SigningData(t, v, header)
	header.Signature = tssV1Sign(t, baseKP, signingData)
	if err := v.ValidateSignature(header); err != nil {
		t.Fatalf("gate disabled must preserve legacy base-key acceptance, got %v", err)
	}
}

func TestAudit2_BlockSignatureGateRequiresEpochLookup(t *testing.T) {
	audit2ArmBlockSessionGate(t, 1)
	baseKP, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	v := NewBlockValidator(1333, 30_000_000)
	v.SetValidatorLookup(&tssV1StaticLookup{pub: baseKP.Public.Bytes()})
	header := tssV1NewHeader(2)
	signingData := tssV1SigningData(t, v, header)
	header.Signature = tssV1Sign(t, baseKP, signingData)
	if err := v.ValidateSignature(header); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("missing epoch lookup must fail closed, got %v", err)
	}
}
