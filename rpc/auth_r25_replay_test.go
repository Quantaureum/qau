// Quantaureum Node source, version 1.0.0.
package rpc

import (
	"path/filepath"
	"testing"
	"time"
)

func TestR25_HMACNonceReplaySurvivesRestart(t *testing.T) {
	store, err := openAuthReplayStore(filepath.Join(t.TempDir(), "auth_replay.db"), time.Hour)
	if err != nil {
		t.Fatalf("open replay store: %v", err)
	}
	defer store.Close()

	keyHash := hashAPIKey("r25-test-api-key")
	nonce := "r25-replay-nonce"
	now := time.Now()

	am1 := NewAuthManager(&AuthConfig{Enabled: true})
	am1.SetAuthReplayStore(store)
	if err := am1.consumeNonce(keyHash, nonce, now); err != nil {
		t.Fatalf("first consumeNonce failed: %v", err)
	}
	am1.Stop()

	am2 := NewAuthManager(&AuthConfig{Enabled: true})
	am2.SetAuthReplayStore(store)
	defer am2.Stop()
	if err := am2.checkNonceReplayAndCapacity(keyHash, nonce); err != nil {
		t.Fatalf("fresh process should not see the nonce in memory: %v", err)
	}
	if err := am2.consumeNonce(keyHash, nonce, now); err == nil {
		t.Fatal("nonce accepted again after restart: persistent replay store is not enforcing replay protection")
	}
}
