// Quantaureum Node source, version 1.0.0.
package consensus

import (
	"bytes"
	"testing"

	"github.com/quantaureum/qau/types"
)

// R123-GHSA-x52v regression tests: from the activation epoch onward the QTD
// seal signature must commit to the sealer list, so a valid signature cannot
// be paired with a forged high-stake sealer list.

func TestR123_QTDSealerBindingMessage(t *testing.T) {
	old := QTDSealerBindingActivation()
	SetQTDSealerBindingActivation(0)
	t.Cleanup(func() { SetQTDSealerBindingActivation(old) })

	var bh types.Hash
	for i := range bh {
		bh[i] = byte(i + 1)
	}
	const chainID, epoch, slot = uint64(1668), uint64(5), uint64(160)

	// Unset activation (0) is fail-closed: binding applies from epoch 0.
	legacyMsg := qtdSignedMessage(chainID, epoch, slot, bh)
	if got := qtdSignedMessageFor(chainID, epoch, slot, bh, []int{9}); bytes.Equal(got, legacyMsg) {
		t.Fatal("unset activation: message must bind the sealer list")
	}

	SetQTDSealerBindingActivation(epoch)
	bound := qtdSignedMessageFor(chainID, epoch, slot, bh, []int{9})
	if bytes.Equal(bound, legacyMsg) {
		t.Fatal("binding active: message must differ from legacy message")
	}
	if len(bound) <= len(legacyMsg) {
		t.Fatalf("binding active: message length %d must exceed legacy %d", len(bound), len(legacyMsg))
	}
	// Order-insensitive and duplicate-insensitive canonicalization.
	if got := qtdSignedMessageFor(chainID, epoch, slot, bh, []int{3, 1, 2, 1}); !bytes.Equal(
		got, qtdSignedMessageFor(chainID, epoch, slot, bh, []int{1, 2, 3})) {
		t.Fatal("sealer commitment must be order/duplicate insensitive")
	}
	// Different sealer set -> different message.
	if bytes.Equal(bound, qtdSignedMessageFor(chainID, epoch, slot, bh, []int{0, 1, 2, 3, 4, 5})) {
		t.Fatal("different sealer sets must produce different signed messages")
	}
	// Epoch below activation stays on the legacy message.
	if got := qtdSignedMessageFor(chainID, epoch-1, slot-1, bh, []int{9}); !bytes.Equal(got, qtdSignedMessage(chainID, epoch-1, slot-1, bh)) {
		t.Fatal("epoch below activation must keep the legacy message")
	}
	// chainID == 0 keeps the raw-blockHash legacy convention.
	if got := qtdSignedMessageFor(0, epoch, slot, bh, []int{9}); !bytes.Equal(got, bh[:]) {
		t.Fatal("chainID 0 must stay on raw blockHash")
	}
}

func TestR123_QTDSealerBindingVerification(t *testing.T) {
	old := QTDSealerBindingActivation()
	SetQTDSealerBindingActivation(0)
	t.Cleanup(func() { SetQTDSealerBindingActivation(old) })

	qfs := newR39P001Finality(t)
	qfs.SetChainID(1668)
	groupKey := []byte{0x42}
	var bh types.Hash
	for i := range bh {
		bh[i] = byte(0xA0 + i)
	}
	const epoch, slot = uint64(5), uint64(160)

	SetQTDSealerBindingActivation(epoch)
	// Honest signature naming its real signer set {9}.
	honestSig := qtdSignedMessageFor(1668, epoch, slot, bh, []int{9})
	if !qfs.qtdVerifyMessageWithSealersLocked(groupKey, 1668, epoch, slot, bh, honestSig, []int{9}) {
		t.Fatal("sealer-bound signature with matching list must verify")
	}
	// Same signature paired with a forged list of non-signers must fail.
	forged := []int{0, 1, 2, 3, 4, 5}
	if qfs.qtdVerifyMessageWithSealersLocked(groupKey, 1668, epoch, slot, bh, honestSig, forged) {
		t.Fatal("forged sealer list must not verify with an unbound signature")
	}
	// Legacy unbound signature must NOT verify once binding is active.
	legacySig := append([]byte(nil), qtdSignedMessage(1668, epoch, slot, bh)...)
	if qfs.qtdVerifyMessageWithSealersLocked(groupKey, 1668, epoch, slot, bh, legacySig, []int{9}) {
		t.Fatal("legacy unbound signature must be rejected at/after the binding activation epoch")
	}
	// Before activation the legacy message still verifies unchanged.
	legacySigBefore := append([]byte(nil), qtdSignedMessage(1668, epoch-1, slot-1, bh)...)
	if !qfs.qtdVerifyMessageWithSealersLocked(groupKey, 1668, epoch-1, slot-1, bh, legacySigBefore, []int{9}) {
		t.Fatal("legacy verification must be unchanged below the activation epoch")
	}
}
