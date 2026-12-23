// Quantaureum Node source, version 1.0.0.
package node

import (
	"testing"

	"github.com/quantaureum/qau/consensus"
	"github.com/quantaureum/qau/crypto"
	"github.com/quantaureum/qau/qaudb/state"
	"github.com/quantaureum/qau/types"
)

func TestAudit2_ProducerActiveSigningKeyRotationAndRevocation(t *testing.T) {
	q, kps, addr0, _ := buildCensusVerifyNodeQPOS(t)
	sessionKP, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if err := q.ApplyValidatorKeyTx(addr0,
		consensus.EncodeVKRotateSession(addr0, 2, sessionKP.Public.Bytes()), 10, 1); err != nil {
		t.Fatalf("rotate session key: %v", err)
	}
	bp := &BlockProducer{
		qpos:          q,
		validatorAddr: addr0,
		validatorKey:  kps[0].Private,
	}

	// Session active at epoch 2 but local session key not loaded: fail closed.
	if _, err := bp.activeSigningKey(2); err == nil {
		t.Fatal("activeSigningKey must refuse when on-chain session key is active but local key missing")
	}
	bp.sessionKey = sessionKP.Private
	bp.sessionPub = sessionKP.Public.Bytes()

	key, err := bp.activeSigningKey(2)
	if err != nil {
		t.Fatalf("activeSigningKey epoch 2: %v", err)
	}
	if key != sessionKP.Private {
		t.Fatal("activeSigningKey did not return the session key at epoch 2")
	}
	key, err = bp.activeSigningKey(1)
	if err != nil {
		t.Fatalf("activeSigningKey epoch 1: %v", err)
	}
	if key != kps[0].Private {
		t.Fatal("activeSigningKey did not return the base key before activation")
	}

	master := types.Address{0xAB, 0xCD}
	if err := q.ApplyValidatorKeyTx(addr0, consensus.EncodeVKBindMaster(addr0, master), 11, 1); err != nil {
		t.Fatalf("bind master: %v", err)
	}
	if err := q.ApplyValidatorKeyTx(master, consensus.EncodeVKRevoke(addr0), 12, 3); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if _, err := bp.activeSigningKey(2); err != nil {
		t.Fatalf("pre-revocation epoch 2 must remain signable: %v", err)
	}
	if _, err := bp.activeSigningKey(3); err == nil {
		t.Fatal("activeSigningKey must fail closed at/after the revocation epoch")
	}
}

func TestAudit2_BlockProducerSignsHeaderWithSessionKey(t *testing.T) {
	prevGate := consensus.BlockSessionKeyEnforcementActivation()
	consensus.SetBlockSessionKeyEnforcementActivation(2)
	t.Cleanup(func() { consensus.SetBlockSessionKeyEnforcementActivation(prevGate) })
	q, kps, addr0, _ := buildCensusVerifyNodeQPOS(t)
	sessionKP, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if err := q.ApplyValidatorKeyTx(addr0,
		consensus.EncodeVKRotateSession(addr0, 2, sessionKP.Public.Bytes()), 10, 1); err != nil {
		t.Fatalf("rotate session key: %v", err)
	}
	bp := &BlockProducer{
		node: &Node{
			config:       &Config{Name: "audit2-session-sign", MaxGasLimit: 30_000_000},
			chainID:      1333,
			receiptCache: make(map[types.Hash]uint64),
		},
		validatorAddr: addr0,
		validatorKey:  kps[0].Private,
		qpos:          q,
		sessionKey:    sessionKP.Private,
		sessionPub:    sessionKP.Public.Bytes(),
	}
	blk := bp.buildBlock(64, 63, types.Hash{0x50}, nil, &blockBuildState{stateDB: state.NewStateDB()})
	if blk == nil {
		t.Fatal("buildBlock returned nil with matching session key")
	}
	signingData := bp.computeSigningData(blk.Header)
	if !sessionKP.Public.Verify(signingData, blk.Header.Signature) {
		t.Fatal("block header was not signed by the active session key")
	}
	if kps[0].Public.Verify(signingData, blk.Header.Signature) {
		t.Fatal("block header must not be valid under the base identity key after rotation")
	}
}

func TestAudit2_BlockProducerSessionKeyGateLegacyBaseSigning(t *testing.T) {
	prevGate := consensus.BlockSessionKeyEnforcementActivation()
	consensus.SetBlockSessionKeyEnforcementActivation(0)
	t.Cleanup(func() { consensus.SetBlockSessionKeyEnforcementActivation(prevGate) })

	q, kps, addr0, _ := buildCensusVerifyNodeQPOS(t)
	sessionKP, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if err := q.ApplyValidatorKeyTx(addr0,
		consensus.EncodeVKRotateSession(addr0, 2, sessionKP.Public.Bytes()), 10, 1); err != nil {
		t.Fatalf("rotate session key: %v", err)
	}
	bp := &BlockProducer{
		node: &Node{
			config:       &Config{Name: "audit2-session-legacy", MaxGasLimit: 30_000_000},
			chainID:      1333,
			receiptCache: make(map[types.Hash]uint64),
		},
		validatorAddr: addr0,
		validatorKey:  kps[0].Private,
		qpos:          q,
		sessionKey:    sessionKP.Private,
		sessionPub:    sessionKP.Public.Bytes(),
	}
	blk := bp.buildBlock(64, 63, types.Hash{0x51}, nil, &blockBuildState{stateDB: state.NewStateDB()})
	if blk == nil {
		t.Fatal("buildBlock returned nil")
	}
	signingData := bp.computeSigningData(blk.Header)
	if !kps[0].Public.Verify(signingData, blk.Header.Signature) {
		t.Fatal("legacy gate-off block header must remain valid under the base identity key")
	}
}
