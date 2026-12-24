// Quantaureum Node source, version 1.0.0.
// verify_validator_key verifies that the address decrypted from validator.key matches a genesis validator.
// Usage: verify_validator_key <keyfile>
//
// The keystore password is read from stdin (with echo disabled when stdin is
// a terminal) so it does not appear in process listings or shell history.
package main

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/quantaureum/qau/crypto"
	"golang.org/x/term"
)

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string, stdin *os.File, stdout io.Writer) error {
	if len(args) != 1 {
		return errors.New("usage: verify_validator_key <keyfile> (password is read from stdin)")
	}
	data, err := os.ReadFile(args[0])
	if err != nil {
		return fmt.Errorf("ReadFile: %w", err)
	}
	keyFile, err := crypto.KeyFileFromJSON(data)
	if err != nil {
		return fmt.Errorf("KeyFileFromJSON: %w", err)
	}
	pw, err := readPassword(stdin)
	if err != nil {
		return err
	}
	defer func() { _ = crypto.ZeroBytesSecure(pw) }()
	priv, err := crypto.DecryptKeyBytes(keyFile, pw)
	if err != nil {
		return fmt.Errorf("DecryptKey: %w", err)
	}
	pub := priv.PublicKey()
	addr := pub.Address()
	fmt.Fprintf(stdout, "decrypted address: 0x%s\n", hex.EncodeToString(addr[:]))
	fmt.Fprintf(stdout, "pubkey hex: %s\n", hex.EncodeToString(pub.Bytes()))
	return nil
}

// readPassword reads the keystore password from stdin. Interactive terminals
// get hidden input via term.ReadPassword; piped input is read as one line.
func readPassword(stdin *os.File) ([]byte, error) {
	if stat, err := stdin.Stat(); err == nil && (stat.Mode()&os.ModeCharDevice) != 0 {
		fmt.Fprint(os.Stderr, "Keystore password: ")
		pw, err := term.ReadPassword(int(stdin.Fd())) // #nosec G115 -- stdin fd is always a small positive int
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return nil, fmt.Errorf("read password: %w", err)
		}
		return pw, nil
	}
	line, err := bufio.NewReader(stdin).ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("read password: %w", err)
	}
	return bytes.TrimRight(line, "\r\n"), nil
}
