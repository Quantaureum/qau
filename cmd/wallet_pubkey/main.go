// Quantaureum Node source, version 1.0.0.
// Wallet HD derivation mirror (quantaureum-wallet-mobile src/wallet/hd.ts):
// mnemonic -> BIP-39 seed (PBKDF2-SHA512, 2048, salt "mnemonic") -> first 32B
// -> crypto.GenerateKeyPairFromSeed -> Dilithium3 keypair. Prints the
// app's index-0 address + pubkey so we can add the wallet account to a
// local devnet genesis for allowlist-gated staking tests.
//
// The mnemonic is read from stdin (with echo disabled when stdin is a
// terminal) so it does not appear in process listings or shell history.
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/cloudflare/circl/sign/dilithium/mode3"
	"github.com/quantaureum/qau/crypto"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/term"
)

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string, stdin *os.File, stdout io.Writer) error {
	if len(args) != 0 {
		return errors.New("usage: wallet_pubkey (mnemonic is read from stdin)")
	}
	mnemonic, err := readMnemonic(stdin)
	if err != nil {
		return err
	}
	// Canonical derivation (sdks/DERIVATION.md): HKDF-SHA256 over
	// le32(len(mnemonic))||mnemonic||le32(len(path))||path -> mode3 seed.
	// Audit 2026-12-15: the old PBKDF2+GenerateKeyPairFromSeed path produced
	// an address incompatible with qau-cli / mnemonic2key / go-sdk / wallets.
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
	if _, err := io.ReadFull(r, seed); err != nil {
		return fmt.Errorf("HKDF seed derivation: %w", err)
	}
	_, priv, err := mode3.GenerateKey(bytes.NewReader(seed))
	if err != nil {
		return fmt.Errorf("mode3.GenerateKey: %w", err)
	}
	kp, err := crypto.ImportKeyPair(priv.Bytes(), priv.Public().(*mode3.PublicKey).Bytes())
	if err != nil {
		return fmt.Errorf("ImportKeyPair: %w", err)
	}
	pub := kp.Public
	fmt.Fprintln(stdout, "address:", pub.Address().ToHexAddress())
	fmt.Fprintln(stdout, "pubkey:", hex.EncodeToString(pub.Bytes()))
	return nil
}

// readMnemonic reads the mnemonic from stdin. Interactive terminals get
// hidden input via term.ReadPassword; piped input is read as one line.
func readMnemonic(stdin *os.File) (string, error) {
	var raw []byte
	if stat, err := stdin.Stat(); err == nil && (stat.Mode()&os.ModeCharDevice) != 0 {
		fmt.Fprint(os.Stderr, "Mnemonic: ")
		raw, err = term.ReadPassword(int(stdin.Fd())) // #nosec G115 -- stdin fd is always a small positive int
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", fmt.Errorf("read mnemonic: %w", err)
		}
	} else {
		line, err := bufio.NewReader(stdin).ReadBytes('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", fmt.Errorf("read mnemonic: %w", err)
		}
		raw = bytes.TrimRight(line, "\r\n")
	}
	mnemonic := strings.TrimSpace(string(raw))
	if mnemonic == "" {
		return "", errors.New("mnemonic is empty")
	}
	return mnemonic, nil
}
