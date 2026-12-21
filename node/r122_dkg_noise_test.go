// Quantaureum Node source, version 1.0.0.
package node

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/quantaureum/qau/wallet/tss/protocol"
)

// R122-DKG-NOISE regression test (2026-12-21): with the offline v1 sealing
// path armed but no local candidate/active share artifacts installed, the
// producer must detect that no local sealing is possible and skip the doomed
// per-slot distributed DKG runner call (which otherwise logs a WARN every
// ~12s per node). Any installed candidate or active share re-enables it.
func TestR122_OfflineSharesAvailableGate(t *testing.T) {
	dir := t.TempDir()
	n := &Node{config: &Config{DataDir: dir, TSSV1SealingActivationEpoch: 8275}}
	if n.offlineTDilithium3LocalSharesAvailable() {
		t.Fatal("no share artifacts: want false")
	}

	paths, err := newThresholdProtocolPaths(dir, protocol.ThresholdProtocolDilithium3V1, 1, 1, 1)
	if err != nil {
		t.Fatalf("paths: %v", err)
	}

	if err := os.MkdirAll(filepath.Dir(paths.CandidateHead), 0700); err != nil {
		t.Fatalf("mkdir candidate dir: %v", err)
	}
	if err := os.WriteFile(paths.CandidateHead, []byte("candidate"), 0600); err != nil {
		t.Fatalf("write candidate: %v", err)
	}
	if !n.offlineTDilithium3LocalSharesAvailable() {
		t.Fatal("candidate present: want true")
	}

	if err := os.Remove(paths.CandidateHead); err != nil {
		t.Fatalf("remove candidate: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(paths.Active), 0700); err != nil {
		t.Fatalf("mkdir active dir: %v", err)
	}
	if err := os.WriteFile(paths.Active, []byte("active"), 0600); err != nil {
		t.Fatalf("write active: %v", err)
	}
	if !n.offlineTDilithium3LocalSharesAvailable() {
		t.Fatal("active share present: want true")
	}

	var nilNode *Node
	if nilNode.offlineTDilithium3LocalSharesAvailable() {
		t.Fatal("nil node: want false")
	}
	if (&Node{config: &Config{}}).offlineTDilithium3LocalSharesAvailable() {
		t.Fatal("empty data dir: want false")
	}
}
