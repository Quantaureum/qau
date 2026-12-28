// Quantaureum Node source, version 1.0.0.
package main

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/quantaureum/qau/crypto"
)

var testBin string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "verify_validator_key_test")
	if err != nil {
		panic(err)
	}
	testBin = filepath.Join(dir, "verify_validator_key")
	if runtime.GOOS == "windows" {
		testBin += ".exe"
	}
	if out, err := exec.Command("go", "build", "-o", testBin, ".").CombinedOutput(); err != nil {
		panic("go build failed: " + err.Error() + "\n" + string(out))
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

func writeTestKeystore(t *testing.T, password string) (string, []byte) {
	t.Helper()
	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	kf, err := crypto.EncryptKeyBytes(kp.Private, []byte(password))
	if err != nil {
		t.Fatalf("EncryptKeyBytes: %v", err)
	}
	data, err := json.Marshal(kf)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	path := filepath.Join(t.TempDir(), "validator.key")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	return path, kp.Public.Address().Bytes()
}

// Regression test for fresh-2026-12-16 run-06 batch r6-qau-c
// (qau/cmd/verify_validator_key:keystore-password-in-argv): the password must
// never be accepted as a command-line argument.
func TestRun06QauC_RejectsPasswordInArgv(t *testing.T) {
	keyPath, _ := writeTestKeystore(t, "s3cret")
	cmd := exec.Command(testBin, keyPath, "s3cret")
	cmd.Stdin = strings.NewReader("s3cret\n")
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("argv password was accepted; output=%q", out)
	}
	if !strings.Contains(string(out), "stdin") {
		t.Fatalf("usage error should point to stdin, got %q", out)
	}
}

// Regression test for fresh-2026-12-16 run-06 batch r6-qau-c
// (qau/cmd/verify_validator_key:keystore-password-in-argv): the password read
// from stdin must decrypt the keystore and print the matching address.
func TestRun06QauC_ReadsPasswordFromStdin(t *testing.T) {
	keyPath, wantAddr := writeTestKeystore(t, "s3cret")
	cmd := exec.Command(testBin, keyPath)
	cmd.Stdin = strings.NewReader("s3cret\n")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("run with stdin password failed: %v\n%s", err, out)
	}
	want := "decrypted address: 0x" + hex.EncodeToString(wantAddr)
	if !strings.Contains(string(out), want) {
		t.Fatalf("output %q does not contain %q", out, want)
	}

	cmd = exec.Command(testBin, keyPath)
	cmd.Stdin = strings.NewReader("wrong-password\n")
	if out, err := cmd.CombinedOutput(); err == nil {
		t.Fatalf("expected decryption failure for wrong stdin password; output=%q", out)
	}
}
