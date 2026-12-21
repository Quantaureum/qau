// Quantaureum Node source, version 1.0.0.
package cmd

import (
	"archive/tar"
	"compress/gzip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// R123-GHSA-22x9 regression tests for qauctl restore hardening.

type restoreTestEntry struct {
	name     string
	body     string
	mode     int64
	typeflag byte
	linkname string
}

func writeRestoreTestArchive(t *testing.T, entries []restoreTestEntry) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "backup.tar.gz")
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("create archive: %v", err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		tf := e.typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		hdr := &tar.Header{
			Name:     e.name,
			Mode:     e.mode,
			Size:     int64(len(e.body)),
			Typeflag: tf,
			Linkname: e.linkname,
		}
		if tf != tar.TypeReg {
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("write header %s: %v", e.name, err)
		}
		if tf == tar.TypeReg {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatalf("write body %s: %v", e.name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("close gzip: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close file: %v", err)
	}
	return path
}

func withRestoreDataDir(t *testing.T, dir string) {
	t.Helper()
	old := dataDir
	dataDir = dir
	t.Cleanup(func() { dataDir = old })
}

func TestR123_RestoreSkipKeystoreCanonicalPath(t *testing.T) {
	dir := t.TempDir()
	withRestoreDataDir(t, dir)

	if err := os.MkdirAll(filepath.Join(dir, "keystore"), 0o700); err != nil {
		t.Fatal(err)
	}
	keepPath := filepath.Join(dir, "keystore", "keep.json")
	if err := os.WriteFile(keepPath, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}

	archive := writeRestoreTestArchive(t, []restoreTestEntry{
		{name: "keystore/plain.json", body: "skipped", mode: 0o644},
		{name: "./keystore/evil.json", body: "overwrite", mode: 0o644},
		{name: "chaindata/../keystore/evil2.json", body: "overwrite", mode: 0o644},
		{name: "chaindata/ok.txt", body: "restored", mode: 0o644},
	})
	if err := restoreBackup(archive, true, true); err != nil {
		t.Fatalf("restoreBackup: %v", err)
	}
	for _, name := range []string{"plain.json", "evil.json", "evil2.json"} {
		if _, err := os.Stat(filepath.Join(dir, "keystore", name)); !os.IsNotExist(err) {
			t.Fatalf("keystore/%s must not be restored, stat err=%v", name, err)
		}
	}
	if b, err := os.ReadFile(keepPath); err != nil || string(b) != "original" {
		t.Fatalf("existing keystore file modified: %q err=%v", b, err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "chaindata", "ok.txt")); err != nil || string(b) != "restored" {
		t.Fatalf("non-keystore entry not restored: %q err=%v", b, err)
	}
}

func TestR123_RestoreRejectsTraversalAndLinks(t *testing.T) {
	dir := t.TempDir()
	withRestoreDataDir(t, dir)

	archive := writeRestoreTestArchive(t, []restoreTestEntry{
		{name: "../escape.txt", body: "x", mode: 0o644},
	})
	if err := restoreBackup(archive, true, false); err == nil {
		t.Fatal("traversal entry must be rejected")
	}

	archive = writeRestoreTestArchive(t, []restoreTestEntry{
		{name: "state/link", mode: 0o777, typeflag: tar.TypeSymlink, linkname: "/etc/passwd"},
	})
	if err := restoreBackup(archive, true, false); err == nil || !strings.Contains(err.Error(), "link") {
		t.Fatalf("symlink tar entry must be rejected, got %v", err)
	}
}

func TestR123_RestoreSanitizesModeAndCapsSize(t *testing.T) {
	dir := t.TempDir()
	withRestoreDataDir(t, dir)

	archive := writeRestoreTestArchive(t, []restoreTestEntry{
		{name: "state/data.bin", body: "payload", mode: 0o777},
	})
	if err := restoreBackup(archive, true, false); err != nil {
		t.Fatalf("restoreBackup: %v", err)
	}
	info, err := os.Stat(filepath.Join(dir, "state", "data.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); runtime.GOOS != "windows" && perm != restoreFileMode {
		t.Fatalf("restored file mode = %o, want %o", perm, restoreFileMode)
	} else if perm&0o111 != 0 {
		t.Fatalf("restored file mode = %o must not carry executable bits", perm)
	}

	oldMax := restoreMaxTotalBytes
	restoreMaxTotalBytes = 10
	defer func() { restoreMaxTotalBytes = oldMax }()
	archive = writeRestoreTestArchive(t, []restoreTestEntry{
		{name: "state/big.bin", body: strings.Repeat("a", 11), mode: 0o600},
	})
	if err := restoreBackup(archive, true, false); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("oversized archive must be rejected by total cap, got %v", err)
	}
}

func TestR123_RestoreRefusesExistingSymlinkPath(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	withRestoreDataDir(t, dir)

	if err := os.MkdirAll(filepath.Join(dir, "chaindata"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "chaindata", "link")); err != nil {
		t.Skipf("symlink creation unavailable on this platform: %v", err)
	}
	archive := writeRestoreTestArchive(t, []restoreTestEntry{
		{name: "chaindata/link/evil.txt", body: "escape", mode: 0o600},
	})
	if err := restoreBackup(archive, true, false); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("restore through existing symlink must be rejected, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(outside, "evil.txt")); !os.IsNotExist(err) {
		t.Fatalf("file escaped through symlink: %v", err)
	}
}
