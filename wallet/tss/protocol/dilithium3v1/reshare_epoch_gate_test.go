// Quantaureum Node source, version 1.0.0.
package dilithium3v1

// GHSA-g4gm-xw89-x8gf regression coverage at the signing-engine layer.
//
// Since the fix, a member revocation no longer folds into the same group key:
// the epoch DKG ceremony mints a FRESH group secret, and the new epoch's seal
// requests carry that fresh key. These tests pin the two refusal invariants
// that make the re-key effective for shares of the OLD committee:
//
//  1. five pre-rotation shares of a seven-member committee — including the
//     future leaver's — cannot construct a signing attempt when the request is
//     keyed under the fresh epoch key (the share/request key binding), while
//     the same five shares remain a live signing set under the key they were
//     minted under (the pre-fix same-key world this fix retires); and
//  2. a share whose key field was forged onto the fresh key is still refused
//     by the rho gate, because its Rho still names the old ceremony key.

import (
	"errors"
	"math/rand"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/dilithium/mode3"
	"github.com/quantaureum/qau/wallet/tss/protocol"
)

// signingTestFreshEpochKeyAfterRevocation returns a real mode3 key distinct
// from any ceremony key: the shape the fresh-key DKG ceremony registers for
// the epoch that follows a member revocation. DEVNET ONLY.
func signingTestFreshEpochKeyAfterRevocation() []byte {
	var seed [mode3.SeedSize]byte
	copy(seed[:], "DEVNET ONLY fresh epoch key after revocation")
	publicKey, _ := mode3.NewKeyFromSeed(&seed)
	return publicKey.Bytes()
}

// TestOldSharesCannotSignFreshEpochKey drives the attack repro: five OLD
// shares (including the leaver's) against a new-epoch seal request keyed
// under the fresh group key must fail, and the identical share set keyed
// under its own ceremony key must still assemble (proving the refusal is
// about the key binding, not the share set).
func TestOldSharesCannotSignFreshEpochKey(t *testing.T) {
	if testing.Short() {
		t.Skip("load-sensitive signing-family test")
	}
	shares, key := signingTestSharesFor(t, 7, 5)
	freshKey := signingTestFreshEpochKeyAfterRevocation()

	// Five pre-rotation shares including the future leaver (position 6 /
	// participant 7): the exact attacker shape after a member revocation.
	active := append([]*LocalShare(nil), shares[:4]...)
	active = append(active, shares[6])

	source := rand.New(rand.NewSource(0xC7))
	params, err := SigningParametersForParticipants(7)
	if err != nil {
		t.Fatal(err)
	}
	randomness := make([]*signingRandomness, len(active))
	for index := range randomness {
		point, drawErr := sampleSigningRandomness(source, params)
		if drawErr != nil {
			t.Fatalf("sampleSigningRandomness(): %v", drawErr)
		}
		randomness[index] = point
	}

	// Control (the pre-fix world): keyed under the shares' own ceremony key,
	// the five old shares assemble a signing attempt — this is exactly why the
	// same-key fold was dangerous, and why the epoch must not reuse the key.
	sameKeyRequest := protocol.SignRequest{
		Protocol: protocol.ThresholdProtocolDilithium3V1, Key: key.Clone(),
		Committee: active[0].Committee.Clone(), ChainID: 1669, Epoch: 1, Slot: 64,
		Domain: protocol.SigningDomainFinality, Message: []byte("GHSA-g4gm same-key control"),
		AttemptNonce: [32]byte{0xA1, 0x02, 0x03},
	}
	if err := sameKeyRequest.Validate(); err != nil {
		t.Fatalf("same-key control request rejected: %v", err)
	}
	if _, err := newSigningAttempt(
		signingTestJournal(t), signingTestAttemptRecord(t, 1),
		signingExecutorSlotRequest(sameKeyRequest, 1),
		active, signingTestCoordinator, randomness,
	); err != nil {
		t.Fatalf("same-key control: old shares refused under their own key: %v", err)
	}

	// Attack (the post-fix world): the new epoch's seal request carries the
	// fresh group key. The old shares' key binding names a different ceremony
	// key, so the signing engine must refuse the attempt.
	freshRequest := sameKeyRequest
	freshRequest.Key = key.Clone()
	freshRequest.Key.PublicKey = append([]byte(nil), freshKey...)
	freshRequest.Message = []byte("GHSA-g4gm fresh-epoch seal")
	if err := freshRequest.Validate(); err != nil {
		t.Fatalf("fresh-key request rejected: %v", err)
	}
	_, attemptErr := newSigningAttempt(
		signingTestJournal(t), signingTestAttemptRecord(t, 2),
		signingExecutorSlotRequest(freshRequest, 2),
		active, signingTestCoordinator, randomness,
	)
	if attemptErr == nil {
		t.Fatal("old shares assembled a signing attempt against the fresh epoch key")
	}
	if !errors.Is(attemptErr, errInvalidSigningAttempt) {
		t.Fatalf("fresh-key refusal: %v", attemptErr)
	}
	if msg := attemptErr.Error(); !strings.Contains(msg, "does not match the request") && !strings.Contains(msg, "rho does not match") {
		t.Fatalf("fresh-key refusal named neither the key binding nor the rho gate: %v", attemptErr)
	}
}

// TestForgedShareKeyFieldHitsRhoGate pins the rho gate as defense in depth:
// even when a share's key field is rewritten onto the fresh epoch key, its
// Rho still names the old ceremony key and the attempt is refused.
func TestForgedShareKeyFieldHitsRhoGate(t *testing.T) {
	if testing.Short() {
		t.Skip("load-sensitive signing-family test")
	}
	shares, key := signingTestSharesFor(t, 7, 5)
	freshKey := signingTestFreshEpochKeyAfterRevocation()

	active := append([]*LocalShare(nil), shares[:4]...)
	active = append(active, shares[6])
	forged := make([]*LocalShare, len(active))
	for index, share := range active {
		mutated := share.Clone()
		mutated.Key = key.Clone()
		mutated.Key.PublicKey = append([]byte(nil), freshKey...)
		forged[index] = mutated
		if err := mutated.Validate(); err != nil {
			t.Fatalf("forged share %d rejected before the gate: %v", index, err)
		}
	}

	source := rand.New(rand.NewSource(0xC8))
	params, err := SigningParametersForParticipants(7)
	if err != nil {
		t.Fatal(err)
	}
	randomness := make([]*signingRandomness, len(forged))
	for index := range randomness {
		point, drawErr := sampleSigningRandomness(source, params)
		if drawErr != nil {
			t.Fatalf("sampleSigningRandomness(): %v", drawErr)
		}
		randomness[index] = point
	}

	request := protocol.SignRequest{
		Protocol: protocol.ThresholdProtocolDilithium3V1, Key: key.Clone(),
		Committee: forged[0].Committee.Clone(), ChainID: 1669, Epoch: 1, Slot: 64,
		Domain: protocol.SigningDomainFinality, Message: []byte("GHSA-g4gm forged key field"),
		AttemptNonce: [32]byte{0xA1, 0x02, 0x03},
	}
	request.Key.PublicKey = append([]byte(nil), freshKey...)

	_, attemptErr := newSigningAttempt(
		signingTestJournal(t), signingTestAttemptRecord(t, 3),
		signingExecutorSlotRequest(request, 3),
		forged, signingTestCoordinator, randomness,
	)
	if attemptErr == nil {
		t.Fatal("forged share key fields bypassed the rho gate")
	}
	if !errors.Is(attemptErr, errInvalidSigningAttempt) {
		t.Fatalf("forged-key refusal: %v", attemptErr)
	}
	if msg := attemptErr.Error(); !strings.Contains(msg, "rho does not match") {
		t.Fatalf("refusal did not come from the rho gate: %v", attemptErr)
	}
}
