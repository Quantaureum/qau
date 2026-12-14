// Quantaureum Node source, version 1.0.0.
package node

// GHSA-g4gm-xw89-x8gf cross-epoch regression: a member revocation re-keys the
// committee, and the epoch key history must follow. The tests drive the
// production registration (registerTDilithium3SigningFinalitySigner ->
// ReRootGroupKeyCustody + SetQTDSignerForEpoch -> groupKeyHistory) and the
// production seal-verification surface (VerifyInstantFinality ->
// getGroupPublicKeyForEpochLocked -> qtdVerifyMessageLocked -> VerifyBlock),
// and pin two invariants across two consecutive epochs:
//
//  1. Re-key epoch (the epoch after a revocation mints a fresh group secret):
//     the new epoch's registered key differs from the retired epoch's key, the
//     new era's seals verify, the retired era's key is NOT resurrected from
//     history (the custody re-root purges it, so the past-epoch lookup fails
//     closed), and the new signer refuses a seal steered back to the retired
//     key — the Root B caller-supplied-key shape.
//
//  2. Same-key epoch continuation (no membership change, the leaver=0 shape
//     that keeps the R77 same-key behavior): the key is unchanged, so the
//     served floor key stays byte-identical to the registered key and the
//     GHSA-g4gm VerifyBlock gate must not break cross-epoch seal
//     verification of the previous epoch's final slot.

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/cloudflare/circl/sign/dilithium/mode3"
	"github.com/quantaureum/qau/consensus"
	"github.com/quantaureum/qau/types"
)

// rekeyHistoryTestKey returns one DEVNET ONLY mode3 key pair for the named
// epoch era. Two distinct seeds give two distinct ceremony-grade group keys.
func rekeyHistoryTestKey(t *testing.T, era string) (*mode3.PublicKey, *mode3.PrivateKey) {
	t.Helper()
	var seed [mode3.SeedSize]byte
	copy(seed[:], "DEVNET ONLY rekey epoch "+era+" group key")
	publicKey, privateKey := mode3.NewKeyFromSeed(&seed)
	return publicKey, privateKey
}

// rekeyHistorySealMessage rebuilds the canonical domain-separated QTD seal
// message (consensus.qtdSignedMessage layout) for the given tuple: the node
// package cannot import the unexported consensus helper, and the byte layout
// is pinned by the R39-P0-01 domain-separation contract.
func rekeyHistorySealMessage(chainID, epoch, slot uint64, blockHash types.Hash) []byte {
	const (
		domainSepLen = len(consensus.QTDDomainSep)
		messageLen   = domainSepLen + 8 + 8 + 8 + 32
	)
	message := make([]byte, messageLen)
	copy(message, consensus.QTDDomainSep)
	binary.BigEndian.PutUint64(message[domainSepLen:domainSepLen+8], chainID)
	binary.BigEndian.PutUint64(message[domainSepLen+8:domainSepLen+16], epoch)
	binary.BigEndian.PutUint64(message[domainSepLen+16:domainSepLen+24], slot)
	copy(message[domainSepLen+24:], blockHash[:])
	return message
}

// rekeyHistoryNode assembles the node under test: an experimental-gate node
// with a live QPOS engine and QTD finality state, no share store (the DataDir
// is an empty temp directory). The wall-clock epoch is pinned by the custody
// QPOS helper the caller runs first.
func rekeyHistoryNode(t *testing.T, qpos *consensus.QPOS) *Node {
	t.Helper()
	n := &Node{
		config: &Config{
			NetworkID: TestnetNetworkID,
			DataDir:   t.TempDir(),
		},
	}
	n.blockProducer = &BlockProducer{node: n, qpos: qpos}
	return n
}

// TestTDilithium3RekeyEpochKeyHistoryRetiresTheOldKey is the GHSA-g4gm
// two-epoch pin for the re-key world. Epoch 1 runs under key1; the revocation
// epoch (2) re-keys to key2. After the re-key:
//
//   - the epoch-2 registration serves key2 and only key2 for the new epoch;
//   - an epoch-2 seal verifies (nil key and explicit epoch key);
//   - the epoch-1 seal that verified before the re-key no longer verifies:
//     the custody re-root purged the retired key, so the past-epoch lookup
//     fails closed instead of serving the dead era's key;
//   - the epoch-2 signer refuses the epoch-1 seal even when the caller
//     supplies the retired key as the verification key (Root B steer), and
//     with no key named.
func TestTDilithium3RekeyEpochKeyHistoryRetiresTheOldKey(t *testing.T) {
	t.Setenv("QAU_ENABLE_EXPERIMENTAL_TDILITHIUM3_V1", "1")
	const rekeyEpoch = uint64(2)
	qpos := custodyRebuildQPOS(t, rekeyEpoch)
	qfs := qpos.GetQTDFinality()
	if qfs == nil {
		t.Fatal("no QTD finality engine")
	}
	chainID := uint64(TestnetNetworkID)
	qfs.SetChainID(chainID)
	n := rekeyHistoryNode(t, qpos)

	epoch1Key, epoch1Private := rekeyHistoryTestKey(t, "one")
	epoch2Key, epoch2Private := rekeyHistoryTestKey(t, "two")
	epoch1KeyBytes := epoch1Key.Bytes()
	epoch2KeyBytes := epoch2Key.Bytes()
	if bytes.Equal(epoch1KeyBytes, epoch2KeyBytes) {
		t.Fatal("the two epoch keys are identical; the re-key pin is vacuous")
	}

	// Epoch 1 era: the pre-revocation committee's key registered for epoch 1.
	if err := n.registerTDilithium3SigningFinalitySigner(1, epoch1KeyBytes, 5); err != nil {
		t.Fatalf("epoch-1 registration: %v", err)
	}
	if served := qfs.GroupPublicKeyForEpoch(1); !bytes.Equal(served, epoch1KeyBytes) {
		t.Fatal("epoch-1 registration did not install its key for epoch 1")
	}
	// The final slot of epoch 1, verified while the chain clock already runs
	// in epoch 2: the historical-key path (QTD-H03 floor) plus the epoch-1
	// signer's byte-identical gate.
	epoch1Slot := consensus.EpochStartSlot(1) + consensus.SlotsPerEpoch - 1
	var epoch1Hash types.Hash
	epoch1Hash[0] = 0xE1
	epoch1Message := rekeyHistorySealMessage(chainID, 1, epoch1Slot, epoch1Hash)
	epoch1Signature := make([]byte, mode3.SignatureSize)
	mode3.SignTo(epoch1Private, epoch1Message, epoch1Signature)
	if !qfs.VerifyInstantFinality(epoch1Slot, epoch1Hash, epoch1Signature) {
		t.Fatal("epoch-1 seal refused before the re-key (control failed)")
	}

	// The revocation epoch: a fresh group secret takes effect at epoch 2.
	if err := n.registerTDilithium3SigningFinalitySigner(rekeyEpoch, epoch2KeyBytes, 5); err != nil {
		t.Fatalf("epoch-2 re-key registration: %v", err)
	}
	if served := qfs.GroupPublicKeyForEpoch(rekeyEpoch); !bytes.Equal(served, epoch2KeyBytes) {
		t.Fatal("the re-key epoch does not serve the fresh key")
	}
	if bytes.Equal(qfs.GroupPublicKeyForEpoch(rekeyEpoch), epoch1KeyBytes) {
		t.Fatal("the re-key epoch still serves the retired epoch key")
	}

	epoch2Slot := consensus.EpochStartSlot(rekeyEpoch) + 5
	var epoch2Hash types.Hash
	epoch2Hash[0] = 0xE2
	epoch2Message := rekeyHistorySealMessage(chainID, rekeyEpoch, epoch2Slot, epoch2Hash)
	epoch2Signature := make([]byte, mode3.SignatureSize)
	mode3.SignTo(epoch2Private, epoch2Message, epoch2Signature)
	if !qfs.VerifyInstantFinality(epoch2Slot, epoch2Hash, epoch2Signature) {
		t.Fatal("the re-key epoch refused its own seal under the fresh key")
	}

	// The retired era is dead: the same epoch-1 seal that verified before the
	// re-key must fail now. The custody re-root purged the retired key, so
	// the past-epoch lookup fails closed — the old quorum's key is gone from
	// the verification surface entirely.
	if qfs.VerifyInstantFinality(epoch1Slot, epoch1Hash, epoch1Signature) {
		t.Fatal("the retired epoch key survived the re-key in the verification surface")
	}

	// Root B steer, signer-level: the epoch-2 signer must refuse the epoch-1
	// seal whether or not the caller names the retired key explicitly.
	epoch2Signer, err := newTDilithium3SigningFinalitySigner(epoch2KeyBytes, 5)
	if err != nil {
		t.Fatalf("epoch-2 signer: %v", err)
	}
	if epoch2Signer.VerifyBlock(epoch1KeyBytes, epoch1Message, epoch1Signature) {
		t.Fatal("the re-key signer accepted a retired-era seal via the caller-supplied key")
	}
	if epoch2Signer.VerifyBlock(nil, epoch1Message, epoch1Signature) {
		t.Fatal("the re-key signer accepted a retired-era seal against the fresh key")
	}
}

// TestTDilithium3SameKeyEpochContinuationKeepsHistoryVerifiable pins the
// leaver=0 compatibility shape: with no membership change the committee keeps
// its group key, and the GHSA-g4gm verification gate must not break the
// cross-epoch verification of the previous epoch's final slot — the served
// floor key is byte-identical to the registered key, so the gate passes.
func TestTDilithium3SameKeyEpochContinuationKeepsHistoryVerifiable(t *testing.T) {
	t.Setenv("QAU_ENABLE_EXPERIMENTAL_TDILITHIUM3_V1", "1")
	const nextEpoch = uint64(2)
	qpos := custodyRebuildQPOS(t, nextEpoch)
	qfs := qpos.GetQTDFinality()
	if qfs == nil {
		t.Fatal("no QTD finality engine")
	}
	chainID := uint64(TestnetNetworkID)
	qfs.SetChainID(chainID)
	n := rekeyHistoryNode(t, qpos)

	key, private := rekeyHistoryTestKey(t, "same")
	keyBytes := key.Bytes()

	// Two consecutive registrations with the SAME key: epoch 1's committee
	// continues into epoch 2 unchanged (the unchanged-roster adoption keeps
	// the share and the key).
	if err := n.registerTDilithium3SigningFinalitySigner(1, keyBytes, 5); err != nil {
		t.Fatalf("epoch-1 registration: %v", err)
	}
	if err := n.registerTDilithium3SigningFinalitySigner(nextEpoch, keyBytes, 5); err != nil {
		t.Fatalf("epoch-2 same-key registration: %v", err)
	}
	if served := qfs.GroupPublicKeyForEpoch(nextEpoch); !bytes.Equal(served, keyBytes) {
		t.Fatal("the same-key continuation changed the epoch key")
	}

	// The final slot of epoch 1 must still verify after the chain advanced
	// into epoch 2: the historical floor serves the same key, and the
	// byte-identical gate passes.
	epoch1Slot := consensus.EpochStartSlot(1) + consensus.SlotsPerEpoch - 1
	var epoch1Hash types.Hash
	epoch1Hash[0] = 0xE1
	epoch1Message := rekeyHistorySealMessage(chainID, 1, epoch1Slot, epoch1Hash)
	epoch1Signature := make([]byte, mode3.SignatureSize)
	mode3.SignTo(private, epoch1Message, epoch1Signature)
	if !qfs.VerifyInstantFinality(epoch1Slot, epoch1Hash, epoch1Signature) {
		t.Fatal("same-key continuation broke historical seal verification")
	}

	// The new epoch's own seal verifies under the unchanged key.
	nextSlot := consensus.EpochStartSlot(nextEpoch) + 5
	var nextHash types.Hash
	nextHash[0] = 0xE2
	nextMessage := rekeyHistorySealMessage(chainID, nextEpoch, nextSlot, nextHash)
	nextSignature := make([]byte, mode3.SignatureSize)
	mode3.SignTo(private, nextMessage, nextSignature)
	if !qfs.VerifyInstantFinality(nextSlot, nextHash, nextSignature) {
		t.Fatal("same-key continuation refused the new epoch's seal")
	}
}
