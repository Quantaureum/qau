// Quantaureum Node source, version 1.0.0.
package consensus

// run-15 audit regression tests:
// qau-consensus-slashing-evidence-session-key-not-resolved.
//
// A validator that rotated to an on-chain session key signs its attestations
// and votes with that session key, and consensus accepts those signatures.
// SlashingManager evidence verification used to resolve only the base
// identity key from ValidatorManager.GetPublicKey, so every SlashingEvidence
// built from session-key-signed equivocating votes failed verification and
// SubmitEvidence rejected it. The validator was never slashed or jailed.

import (
	"testing"
	"time"

	"github.com/quantaureum/qau/crypto"
	"github.com/quantaureum/qau/types"
)

const run15SessionKeyEpoch = uint64(5)

// setupRun15SessionKeySlashing registers a session key for the validator that
// activates at run15SessionKeyEpoch and returns the session signing keypair.
func setupRun15SessionKeySlashing(t *testing.T) (*QPOS, *SlashingManager, *crypto.PrivateKey, types.Address, int) {
	t.Helper()
	qpos, sm, _, _, _, _, targetAddr, targetIndex := setupR4GOV02Test(t)
	sessKP, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	if err := qpos.ApplyValidatorKeyTx(targetAddr, EncodeVKRotateSession(targetAddr, run15SessionKeyEpoch, sessKP.Public.Bytes()), 100, 3); err != nil {
		t.Fatalf("ApplyValidatorKeyTx(rotate session): %v", err)
	}
	return qpos, sm, sessKP.Private, targetAddr, targetIndex
}

func TestRun15Slashing_SessionKeyDoubleVoteEvidence(t *testing.T) {
	qpos, sm, sessionPriv, targetAddr, targetIndex := setupRun15SessionKeySlashing(t)

	att1 := &Attestation{
		Slot:           SlotsPerEpoch * run15SessionKeyEpoch,
		ValidatorIndex: targetIndex,
		Source:         AttestationCheckpoint{Epoch: 4, Root: types.Hash{0xa1}},
		Target:         AttestationCheckpoint{Epoch: run15SessionKeyEpoch, Root: types.Hash{0xb1}},
	}
	att2 := &Attestation{
		Slot:           SlotsPerEpoch*run15SessionKeyEpoch + 1,
		ValidatorIndex: targetIndex,
		Source:         AttestationCheckpoint{Epoch: 4, Root: types.Hash{0xa1}},
		Target:         AttestationCheckpoint{Epoch: run15SessionKeyEpoch, Root: types.Hash{0xb2}},
	}
	if err := qpos.SignAttestation(att1, sessionPriv); err != nil {
		t.Fatalf("SignAttestation(att1): %v", err)
	}
	if err := qpos.SignAttestation(att2, sessionPriv); err != nil {
		t.Fatalf("SignAttestation(att2): %v", err)
	}

	evidence := &SlashingEvidence{
		Reason:        SlashingReasonDoubleVote,
		ValidatorAddr: targetAddr,
		Height:        att1.Slot,
		Timestamp:     time.Now().Unix(),
		Vote1:         attestationToVote(att1, targetAddr),
		Vote2:         attestationToVote(att2, targetAddr),
	}
	if err := sm.VerifyDoubleVoteEvidence(evidence); err == nil {
		t.Fatal("VerifyDoubleVoteEvidence accepted session-key-signed evidence without a coordinated activation gate")
	}
	if _, err := sm.SubmitEvidence(evidence, sm.systemCaller, time.Now().Unix()); err == nil {
		t.Fatal("SubmitEvidence accepted session-key-signed evidence without a coordinated activation gate")
	}
}

func TestRun15Slashing_SessionKeySurroundVoteEvidence(t *testing.T) {
	qpos, sm, sessionPriv, targetAddr, targetIndex := setupRun15SessionKeySlashing(t)

	att1 := &Attestation{
		Slot:           SlotsPerEpoch*run15SessionKeyEpoch + 1,
		ValidatorIndex: targetIndex,
		Source:         AttestationCheckpoint{Epoch: 3, Root: types.Hash{0xc1}},
		Target:         AttestationCheckpoint{Epoch: 6, Root: types.Hash{0xd1}},
	}
	att2 := &Attestation{
		Slot:           SlotsPerEpoch*run15SessionKeyEpoch + 1,
		ValidatorIndex: targetIndex,
		Source:         AttestationCheckpoint{Epoch: 4, Root: types.Hash{0xc2}},
		Target:         AttestationCheckpoint{Epoch: 5, Root: types.Hash{0xd2}},
	}
	if err := qpos.SignAttestation(att1, sessionPriv); err != nil {
		t.Fatalf("SignAttestation(att1): %v", err)
	}
	if err := qpos.SignAttestation(att2, sessionPriv); err != nil {
		t.Fatalf("SignAttestation(att2): %v", err)
	}

	evidence := &SlashingEvidence{
		Reason:        SlashingReasonSurroundVote,
		ValidatorAddr: targetAddr,
		Height:        att1.Slot,
		Timestamp:     time.Now().Unix(),
		Vote1:         attestationToVote(att1, targetAddr),
		Vote2:         attestationToVote(att2, targetAddr),
	}
	if err := sm.VerifySurroundVoteEvidence(evidence); err == nil {
		t.Fatal("VerifySurroundVoteEvidence accepted session-key-signed evidence without a coordinated activation gate")
	}
}

func TestRun15Slashing_SessionKeyDoubleSigningEvidence(t *testing.T) {
	_, sm, sessionPriv, targetAddr, _ := setupRun15SessionKeySlashing(t)

	height := SlotsPerEpoch * run15SessionKeyEpoch
	vote1 := &Vote{
		Type:          VoteTypePrecommit,
		Height:        height,
		Round:         0,
		BlockHash:     types.Hash{0x01},
		ValidatorAddr: targetAddr,
	}
	vote2 := &Vote{
		Type:          VoteTypePrecommit,
		Height:        height,
		Round:         0,
		BlockHash:     types.Hash{0x02},
		ValidatorAddr: targetAddr,
	}
	if err := vote1.Sign(sessionPriv); err != nil {
		t.Fatalf("vote1.Sign: %v", err)
	}
	if err := vote2.Sign(sessionPriv); err != nil {
		t.Fatalf("vote2.Sign: %v", err)
	}

	evidence := &SlashingEvidence{
		Reason:        SlashingReasonDoubleSigning,
		ValidatorAddr: targetAddr,
		Height:        height,
		Timestamp:     time.Now().Unix(),
		Vote1:         vote1,
		Vote2:         vote2,
	}
	if err := sm.VerifyDoubleSigningEvidence(evidence); err == nil {
		t.Fatal("VerifyDoubleSigningEvidence accepted session-key-signed evidence without a coordinated activation gate")
	}
}

func TestRun15Slashing_SessionKeyInvalidVRFEvidence(t *testing.T) {
	_, sm, sessionPriv, targetAddr, _ := setupRun15SessionKeySlashing(t)

	height := SlotsPerEpoch * run15SessionKeyEpoch
	vote := &Vote{
		Type:          VoteTypePrecommit,
		Height:        height,
		Round:         0,
		BlockHash:     types.Hash{0x03},
		ValidatorAddr: targetAddr,
	}
	if err := vote.Sign(sessionPriv); err != nil {
		t.Fatalf("vote.Sign: %v", err)
	}

	evidence := &SlashingEvidence{
		Reason:        SlashingReasonInvalidVRF,
		ValidatorAddr: targetAddr,
		Height:        height,
		Timestamp:     time.Now().Unix(),
		Vote1:         vote,
	}
	if err := sm.VerifyInvalidVRFEvidence(evidence); err == nil {
		t.Fatal("VerifyInvalidVRFEvidence accepted session-key-signed evidence without a coordinated activation gate")
	}
}
