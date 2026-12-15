// Quantaureum Node source, version 1.0.0.
// Wallet HD derivation mirror (quantaureum-wallet-mobile src/wallet/hd.ts):
// mnemonic -> BIP-39 seed (PBKDF2-SHA512, 2048, salt "mnemonic") -> first 32B
// -> crypto.GenerateKeyPairFromSeed -> Dilithium3 keypair. Prints the
// app's index-0 address + pubkey so we can add the wallet account to a
// local devnet genesis for allowlist-gated staking tests.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"os"

	"github.com/cloudflare/circl/sign/dilithium/mode3"
	"github.com/quantaureum/qau/crypto"
	"golang.org/x/crypto/hkdf"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: wallet_pubkey '<mnemonic-12-words>'")
		os.Exit(1)
	}
	mnemonic := os.Args[1]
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
		fmt.Fprintln(os.Stderr, "HKDF seed derivation:", err)
		os.Exit(1)
	}
	_, priv, err := mode3.GenerateKey(bytes.NewReader(seed))
	if err != nil {
		fmt.Fprintln(os.Stderr, "mode3.GenerateKey:", err)
		os.Exit(1)
	}
	kp, err := crypto.ImportKeyPair(priv.Bytes(), priv.Public().(*mode3.PublicKey).Bytes())
	if err != nil {
		fmt.Fprintln(os.Stderr, "ImportKeyPair:", err)
		os.Exit(1)
	}
	pub := kp.Public
	fmt.Println("address:", pub.Address().ToHexAddress())
	fmt.Println("pubkey:", hex.EncodeToString(pub.Bytes()))
}
