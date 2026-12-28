// Quantaureum Node source, version 1.0.0.
package cmd

import (
	"os"
	"path/filepath"
	"testing"
)

// TestRun17_RestoreSkipKeystoreCaseInsensitive verifies that --skip-keystore
// refuses case variants of the keystore directory.
func TestRun17_RestoreSkipKeystoreCaseInsensitive(t *testing.T) {
	dir := t.TempDir()
	withRestoreDataDir(t, dir)

	archive := writeRestoreTestArchive(t, []restoreTestEntry{
		{name: "Keystore/evil.json", body: "overwrite", mode: 0o644},
		{name: "chaindata/ok.txt", body: "restored", mode: 0o644},
	})
	if err := restoreBackup(archive, true, true); err != nil {
		t.Fatalf("restoreBackup: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "Keystore", "evil.json")); !os.IsNotExist(err) {
		t.Fatalf("Keystore/evil.json must not be restored, stat err=%v", err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "chaindata", "ok.txt")); err != nil || string(b) != "restored" {
		t.Fatalf("non-keystore entry not restored: %q err=%v", b, err)
	}
}

// TestRun17_RestorePathAliasFree pins the platform-alias component filter.
func TestRun17_RestorePathAliasFree(t *testing.T) {
	bad := []string{".. /escape.txt", "keystore /evil.json", "dir./file", "a/b. /c"}
	for _, name := range bad {
		if restorePathAliasFree(name) {
			t.Errorf("restorePathAliasFree(%q) = true, want false", name)
		}
	}
	good := []string{"chaindata/ok.txt", "keystore/plain.json", "a.b/c..d"}
	for _, name := range good {
		if !restorePathAliasFree(name) {
			t.Errorf("restorePathAliasFree(%q) = false, want true", name)
		}
	}
}
