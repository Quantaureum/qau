// Quantaureum Node source, version 1.0.0.
package node

import (
	"path/filepath"
	"testing"
)

// Run-11 audit: the idempotent activation-certificate path jumps straight to
// the durable write whenever active/ledger differ from the current candidate
// head. Once a next-epoch DKG ceremony has stored its candidate share, a
// replay of the previous (unchanged) certificate therefore promotes that
// unactivated candidate into active.enc.
func TestRun11_ActivationReplayDoesNotPromoteNewerCandidate(t *testing.T) {
	base := filepath.Join(t.TempDir(), "shares.enc")
	store := newThresholdShareStore(base)
	password := []byte("DEVNET ONLY replayed activation password")

	first := testThresholdStoreShare(t, 2)
	if err := store.Store(first, password); err != nil {
		t.Fatalf("store first candidate: %v", err)
	}
	certificate, sessionDigest, verifier, bindings := testThresholdActivationCertificate(t, first)
	if err := store.ActivateCandidate(certificate, sessionDigest, first.ActivationEpoch, verifier, bindings, password); err != nil {
		t.Fatalf("activate first candidate: %v", err)
	}

	// The next epoch's ceremony persists its candidate share while the
	// previous activation certificate is still the stored one.
	next := testThresholdStoreShare(t, 3)
	if err := store.Store(next, password); err != nil {
		t.Fatalf("store next candidate: %v", err)
	}

	if err := store.ActivateCandidate(certificate, sessionDigest, first.ActivationEpoch, verifier, bindings, password); err == nil {
		t.Fatal("replayed activation certificate must not report success while promoting a candidate it did not certify")
	}

	active, err := store.LoadActiveAtEpoch(first.ActivationEpoch, verifier, password)
	if err != nil {
		t.Fatalf("active share after replayed activation: %v", err)
	}
	defer active.Zeroize()
	if active.Key.Generation != first.Key.Generation || !tdilithium3ComponentsEqual(active.Components, first.Components) {
		t.Fatal("replayed activation certificate promoted the newer candidate over the active share")
	}
}
