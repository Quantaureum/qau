// Quantaureum Node source, version 1.0.0.
// export_key reads a Dilithium3 keystore file and outputs the raw key
// in dilithium3:privkey:pubkey format.
//
// Usage: export_key <keystore_file>
//
// The password is read from stdin (echo disabled when stdin is a terminal)
// so it does not appear in shell history or process listings.
//
// AUDIT (2026) KEYS-12 FIX: Previously the password was taken from
// os.Args[2], exposing it in shell history, ps(1)/Process Explorer output,
// and crash dumps. Read it from stdin via term.ReadPassword instead.
//
// AUDIT FIX qau-cli-export-key-ungated-plaintext: this tool now enforces the
// shared fail-closed mainnet plaintext-export gate (keyexportgate.Mainnet)
// and requires QAU_ALLOW_PLAINTEXT_KEY_EXPORT=1 before decrypting or printing
// a key, matching cmd/keystore_to_plainkey and cmd/dev_export_keys. It also
// accepts keystores carrying the "dilithium3:" prefix and zeroizes the
// password buffer without creating an immutable string copy.
package main

import (
	"encoding/hex"
	"fmt"
	"os"

	"github.com/quantaureum/qau/cmd/internal/keyexportgate"
	"github.com/quantaureum/qau/crypto"

	"golang.org/x/term"
)

const plaintextExportOptInEnv = "QAU_ALLOW_PLAINTEXT_KEY_EXPORT"

func requirePlaintextExportOptIn() error {
	if os.Getenv(plaintextExportOptInEnv) == "1" {
		return nil
	}
	if keyexportgate.Mainnet() {
		return fmt.Errorf("refusing to print a plaintext private key on mainnet (an undeclared network defaults to chain 1668): set %s=1 to confirm", plaintextExportOptInEnv)
	}
	return fmt.Errorf("refusing to print a plaintext private key to stdout: set %s=1 if this is intentional", plaintextExportOptInEnv)
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, "Usage: export_key <keystore_file>\n")
		fmt.Fprintf(os.Stderr, "Password will be prompted on stdin.\n")
		os.Exit(1)
	}
	if err := requirePlaintextExportOptIn(); err != nil {
		fmt.Fprintf(os.Stderr, "SECURITY: %v\n", err)
		os.Exit(2)
	}

	keyPath := os.Args[1]

	fmt.Fprint(os.Stderr, "Keystore password: ")
	pwBytes, err := term.ReadPassword(int(os.Stdin.Fd())) // #nosec G115 -- stdin fd is always a small positive int
	fmt.Fprintln(os.Stderr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to read password: %v\n", err)
		os.Exit(1)
	}
	defer func() { _ = crypto.ZeroBytesSecure(pwBytes) }()

	data, err := os.ReadFile(keyPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to read keystore file: %v\n", err)
		os.Exit(1)
	}
	// Strip the "dilithium3:" prefix embedded in keystore files written by
	// qaud, matching cmd/keystore_to_plainkey.
	for i := 0; i < len(data); i++ {
		if data[i] == '{' {
			data = data[i:]
			break
		}
	}

	keyFile, err := crypto.KeyFileFromJSON(data)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to parse keystore JSON: %v\n", err)
		os.Exit(1)
	}

	privKey, err := crypto.DecryptKeyBytes(keyFile, pwBytes)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to decrypt key: %v\n", err)
		os.Exit(1)
	}
	defer privKey.Destroy() //nolint:errcheck // best-effort zeroization on exit

	privHex := hex.EncodeToString(privKey.Bytes())
	pubHex := hex.EncodeToString(privKey.PublicKey().Bytes())

	fmt.Printf("dilithium3:%s:%s\n", privHex, pubHex)
}
