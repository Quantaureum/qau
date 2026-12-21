// Quantaureum Node source, version 1.0.0.
package consensus

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/quantaureum/qau/crypto"
	"github.com/quantaureum/qau/types"
)

// R8-GHSA-67cm-hwjw-45mx regression tests: session key lookup must be pure,
// history must retain prior keys, and revocation must be epoch-bounded.

func r8TestSessionKeys() (pk1, pk2 []byte) {
	pk1 = make([]byte, crypto.Dilithium3PublicKeySize)
	pk1[0] = 0xA1
	pk2 = make([]byte, crypto.Dilithium3PublicKeySize)
	pk2[0] = 0xA2
	return
}

func TestR8_SessionKeyLookupPureAndGossipNoPromotion(t *testing.T) {
	vs, addrs, _ := vkTestValidatorSet(t, 2)
	q, err := NewQPOS(vs)
	if err != nil {
		t.Fatal(err)
	}
	v := addrs[0]
	pk1, pk2 := r8TestSessionKeys()
	if err := q.ApplyValidatorKeyTx(v, EncodeVKRotateSession(v, 5, pk1), 100, 3); err != nil {
		t.Fatal(err)
	}
	if err := q.ApplyValidatorKeyTx(v, EncodeVKRotateSession(v, 50, pk2), 101, 5); err != nil {
		t.Fatal(err)
	}
	victimIdx := -1
	for i, val := range vs.Validators() {
		if val.Address == v {
			victimIdx = i
		}
	}
	// Garbage attestation with a target epoch that does not match its slot
	// must be rejected before any key lookup and must not mutate the registry.
	garbage := &Attestation{Slot: 160, ValidatorIndex: victimIdx,
		Source:    AttestationCheckpoint{Epoch: 4},
		Target:    AttestationCheckpoint{Epoch: 50},
		Signature: []byte{0xDE, 0xAD, 0xBE, 0xEF}}
	if err := q.VerifyAttestationSignature(garbage); err == nil {
		t.Fatal("garbage attestation unexpectedly accepted")
	}
	if got, ok := q.EffectiveSessionPubKey(v, 5); !ok || !bytes.Equal(got, pk1) {
		t.Fatalf("epoch5 pk1 lost after rejected gossip (ok=%v)", ok)
	}
	// Pure lookup at a future epoch returns pk2 and must not discard pk1.
	if got, ok := q.EffectiveSessionPubKey(v, 50); !ok || !bytes.Equal(got, pk2) {
		t.Fatalf("epoch50 pk2 not resolved (ok=%v)", ok)
	}
	if got, ok := q.EffectiveSessionPubKey(v, 5); !ok || !bytes.Equal(got, pk1) {
		t.Fatalf("lookup at epoch50 mutated history: epoch5 pk1 lost (ok=%v)", ok)
	}
}

func TestR8_SessionKeyHistoryAndRevocationEpoch(t *testing.T) {
	vs, addrs, _ := vkTestValidatorSet(t, 2)
	q, _ := NewQPOS(vs)
	v, master := addrs[0], addrs[1]
	pk1, pk2 := r8TestSessionKeys()
	if err := q.ApplyValidatorKeyTx(v, EncodeVKRotateSession(v, 5, pk1), 100, 3); err != nil {
		t.Fatal(err)
	}
	// A second rotation after the first key became active must keep both.
	if err := q.ApplyValidatorKeyTx(v, EncodeVKRotateSession(v, 6, pk2), 101, 5); err != nil {
		t.Fatal(err)
	}
	if got, ok := q.EffectiveSessionPubKey(v, 5); !ok || !bytes.Equal(got, pk1) {
		t.Fatal("first session key lost after second rotation")
	}
	if got, ok := q.EffectiveSessionPubKey(v, 6); !ok || !bytes.Equal(got, pk2) {
		t.Fatal("second session key not effective at its epoch")
	}
	if err := q.ApplyValidatorKeyTx(v, EncodeVKBindMaster(v, master), 102, 5); err != nil {
		t.Fatal(err)
	}
	if err := q.ApplyValidatorKeyTx(master, EncodeVKRevoke(v), 103, 6); err != nil {
		t.Fatal(err)
	}
	if !q.IsValidatorRevokedAtEpoch(v, 6) || !q.IsValidatorRevokedAtEpoch(v, 7) {
		t.Fatal("revocation must apply at/after RevocationEpoch")
	}
	if q.IsValidatorRevokedAtEpoch(v, 5) {
		t.Fatal("revocation must not reject pre-revocation epoch 5")
	}
	if got, ok := q.EffectiveSessionPubKey(v, 5); !ok || !bytes.Equal(got, pk1) {
		t.Fatal("pre-revocation epoch 5 must resolve historical key")
	}
	if _, ok := q.EffectiveSessionPubKey(v, 6); ok {
		t.Fatal("epoch 6 at revocation must not resolve a session key")
	}
}

func TestR8_SessionKeyPendingReplacedByLaterOp(t *testing.T) {
	vs, addrs, _ := vkTestValidatorSet(t, 2)
	q, _ := NewQPOS(vs)
	v := addrs[0]
	pk1, pk2 := r8TestSessionKeys()
	if err := q.ApplyValidatorKeyTx(v, EncodeVKRotateSession(v, 5, pk1), 100, 3); err != nil {
		t.Fatal(err)
	}
	// Still pending (no activation at currentEpoch 3): later op replaces it.
	if err := q.ApplyValidatorKeyTx(v, EncodeVKRotateSession(v, 6, pk2), 101, 3); err != nil {
		t.Fatal(err)
	}
	if _, ok := q.EffectiveSessionPubKey(v, 5); ok {
		t.Fatal("replaced pending key must not be resolvable at epoch 5")
	}
	if got, ok := q.EffectiveSessionPubKey(v, 6); !ok || !bytes.Equal(got, pk2) {
		t.Fatal("replacement pending key must resolve at epoch 6")
	}
}

func TestR8_SessionKeyLegacySnapshotMigration(t *testing.T) {
	vs, addrs, _ := vkTestValidatorSet(t, 2)
	q, _ := NewQPOS(vs)
	v := addrs[0]
	// Legacy snapshot: only SessionPubKey and PendingPubKey fields exist.
	legacy := &ValidatorKeyState{
		ValidatorAddress: v,
		SessionPubKey:    make([]byte, crypto.Dilithium3PublicKeySize),
		ActivationEpoch:  5,
		PendingPubKey:    make([]byte, crypto.Dilithium3PublicKeySize),
		PendingEpoch:     50,
	}
	legacy.SessionPubKey[0] = 0xA1
	legacy.PendingPubKey[0] = 0xA2
	blob, err := json.Marshal(vkRegistrySnapshot{Entries: []*ValidatorKeyState{legacy}})
	if err != nil {
		t.Fatal(err)
	}
	if err := q.LoadVKSnapshot(blob); err != nil {
		t.Fatal(err)
	}
	if _, ok := q.EffectiveSessionPubKey(v, 4); ok {
		t.Fatal("legacy snapshot: epoch before activation must not resolve")
	}
	if got, ok := q.EffectiveSessionPubKey(v, 5); !ok || got[0] != 0xA1 {
		t.Fatal("legacy snapshot: epoch 5 must resolve session key")
	}
	if got, ok := q.EffectiveSessionPubKey(v, 50); !ok || got[0] != 0xA2 {
		t.Fatal("legacy snapshot: epoch 50 must resolve pending key")
	}
	if got, ok := q.EffectiveSessionPubKey(v, 5); !ok || got[0] != 0xA1 {
		t.Fatal("legacy snapshot: epoch 50 lookup must not discard epoch 5 key")
	}
	_ = types.Address{}
}
