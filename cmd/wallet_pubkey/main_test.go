// Quantaureum Node source, version 1.0.0.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/dilithium/mode3"
	"github.com/quantaureum/qau/crypto"
	"golang.org/x/crypto/hkdf"
)

const testMnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

var testBin string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "wallet_pubkey_test")
	if err != nil {
		panic(err)
	}
	testBin = filepath.Join(dir, "wallet_pubkey")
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

func expectedKey(t *testing.T, mnemonic string) *crypto.KeyPair {
	t.Helper()
	const path = "m/44'/1668'/0'/0/0"
	mBytes := []byte(mnemonic)
	pBytes := []byte(path)
	mLen := make([]byte, 4)
	binary.LittleEndian.PutUint32(mLen, uint32(len(mBytes)))
	pLen := make([]byte, 4)
	binary.LittleEndian.PutUint32(pLen, uint32(len(pBytes)))
	ikm := make([]byte, 0, 4+len(mBytes)+4+len(pBytes))
	ikm = append(ikm, mLen...)
	ikm = append(ikm, mBytes...)
	ikm = append(ikm, pLen...)
	ikm = append(ikm, pBytes...)
	r := hkdf.New(sha256.New, ikm, []byte("quantaureum-dilithium3"), []byte("dilithium3-seed-v1"))
	seed := make([]byte, 32)
	if _, err := r.Read(seed); err != nil {
		t.Fatalf("hkdf: %v", err)
	}
	_, priv, err := mode3.GenerateKey(bytes.NewReader(seed))
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	kp, err := crypto.ImportKeyPair(priv.Bytes(), priv.Public().(*mode3.PublicKey).Bytes())
	if err != nil {
		t.Fatalf("ImportKeyPair: %v", err)
	}
	return kp
}

// Regression test for fresh-2026-12-16 run-06 batch r6-qau-c
// (qau/cmd/wallet_pubkey:mnemonic-in-argv): the mnemonic must not be accepted
// as a command-line argument.
func TestRun06QauC_RejectsMnemonicInArgv(t *testing.T) {
	cmd := exec.Command(testBin, testMnemonic)
	cmd.Stdin = strings.NewReader(testMnemonic + "\n")
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("argv mnemonic was accepted; output=%q", out)
	}
	if !strings.Contains(string(out), "stdin") {
		t.Fatalf("usage error should point to stdin, got %q", out)
	}
}

// Regression test for fresh-2026-12-16 run-06 batch r6-qau-c
// (qau/cmd/wallet_pubkey:mnemonic-in-argv): the mnemonic read from stdin must
// derive the same canonical index-0 address and pubkey.
func TestRun06QauC_ReadsMnemonicFromStdin(t *testing.T) {
	kp := expectedKey(t, testMnemonic)
	cmd := exec.Command(testBin)
	cmd.Stdin = strings.NewReader(testMnemonic + "\n")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("run with stdin mnemonic failed: %v\n%s", err, out)
	}
	wantAddr := "address: " + kp.Public.Address().ToHexAddress()
	if !strings.Contains(string(out), wantAddr) {
		t.Fatalf("output %q does not contain %q", out, wantAddr)
	}
	wantPub := "pubkey: " + hex.EncodeToString(kp.Public.Bytes())
	if !strings.Contains(string(out), wantPub) {
		t.Fatalf("output %q does not contain %q", out, wantPub)
	}

	cmd = exec.Command(testBin)
	cmd.Stdin = strings.NewReader("\n")
	if out, err := cmd.CombinedOutput(); err == nil {
		t.Fatalf("expected error for empty stdin mnemonic; output=%q", out)
	}
}
