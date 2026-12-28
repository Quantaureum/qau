// Quantaureum Go SDK source, version 1.0.0.
// Cross-SDK mnemonic derivation vectors (GHSA-v5c2-h66v-2mw4 regression tests).
//
// The Go SDK is the reference implementation of the canonical Quantaureum
// mnemonic derivation. Every SDK that offers mnemonic-based account creation
// must derive the SAME account as this package, or fail closed (refuse to
// return an address) when it cannot reproduce this derivation.
//
// Canonical derivation (matches node cmd/mnemonic2key and the wallet):
//
//	path     = m/44'/1668'/0'/0/{index}   (coin type 1668, validated)
//	ikm      = LE32(len(mnemonic)) || mnemonic || LE32(len(path)) || path
//	salt     = "quantaureum-dilithium3"
//	info     = "dilithium3-seed-v1"
//	material = HKDF-SHA256(ikm, salt, info, 8160 bytes)
//	seed     = material[:32]              (circl SeedSize)
//	keypair  = Dilithium3.NewKeyFromSeed(seed)   (circl mode3)
//	address  = SHA3-256(1952-byte pubkey)[12:32]
//
// Vectors use the public BIP-39 test mnemonic ("abandon ... about"); it
// carries no real funds and is safe to publish.
package accounts

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/dilithium/mode3"
	"golang.org/x/crypto/sha3"
)

// testMnemonic is the standard public BIP-39 test vector mnemonic. It is
// intentionally public (every BIP-39 implementation's test suite uses it)
// and must never hold funds.
const testMnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

// derivationVector is one cross-SDK reference vector. Seed is the first
// circl.SeedSize bytes of the HKDF key material stream (the canonical
// Dilithium3 generation seed); address is the resulting account address.
type derivationVector struct {
	index   int
	path    string
	seed    string // hex, 32 bytes
	address string // hex with 0x prefix, 20 bytes
}

// referenceVectors were generated with this package (Go SDK, the reference
// implementation) and must be reproduced exactly by every other SDK.
// ts-sdk asserts the same seed and address in
// src/quantum-crypto/dilithium3.vectors.test.ts.
var referenceVectors = []derivationVector{
	{
		index:   0,
		path:    "m/44'/1668'/0'/0/0",
		seed:    "85f518b996d0d439e105ec2b303ad1cc6584cfd6cb6996fbe0721208abdf0de3",
		address: "0x30466ffd5365f76161af88c50e92d1aa8e85a8c0",
	},
	{
		index:   1,
		path:    "m/44'/1668'/0'/0/1",
		seed:    "8d8ef5c213927035574ad2e2f1a3c9aa283276e1508af3fcb21e5a4361960346",
		address: "0x805924969bacf0cb4cf64c1c31f513af9b364746",
	},
	{
		index:   2,
		path:    "m/44'/1668'/0'/0/2",
		seed:    "43d5f9c52b23379c12170115819bb99c6ee890f97e6c70a7e27f8177694f644f",
		address: "0x416e1d5fea0bd5a5b957693be358e36f214db7c0",
	},
}

// TestMnemonicDerivationVectorAddresses pins the canonical mnemonic-to-address
// derivation for the default path and explicit paths. If this test fails, the
// reference implementation changed and every SDK must be re-synchronized.
func TestMnemonicDerivationVectorAddresses(t *testing.T) {
	for _, v := range referenceVectors {
		t.Run(fmt.Sprintf("index_%d", v.index), func(t *testing.T) {
			var got *Account
			var err error
			if v.index == 0 {
				got, err = NewAccountFromMnemonic(testMnemonic)
			} else {
				got, err = NewAccountFromMnemonicWithPath(testMnemonic, v.path)
			}
			if err != nil {
				t.Fatalf("NewAccountFromMnemonic: %v", err)
			}
			if got.Address().Hex() != v.address {
				t.Fatalf("address mismatch for %s:\n  got  %s\n  want %s",
					v.path, got.Address().Hex(), v.address)
			}
		})
	}
}

// TestMnemonicDerivationVectorSeeds pins the canonical HKDF seed (first 32
// bytes of the HKDF-SHA256 stream). SDKs that implement the derivation in
// another language reproduce the key from exactly this seed, so it is part
// of the cross-SDK contract.
func TestMnemonicDerivationVectorSeeds(t *testing.T) {
	for _, v := range referenceVectors {
		t.Run(fmt.Sprintf("index_%d", v.index), func(t *testing.T) {
			material, err := deriveKeyMaterialHKDF([]byte(testMnemonic), v.path, "")
			if err != nil {
				t.Fatalf("deriveKeyMaterialHKDF: %v", err)
			}
			seed := material[:mode3.SeedSize]
			if hex.EncodeToString(seed) != v.seed {
				t.Fatalf("seed mismatch for %s:\n  got  %s\n  want %s",
					v.path, hex.EncodeToString(seed), v.seed)
			}
		})
	}
}

// TestMnemonicDerivationSeedEquivalence proves the canonical derivation only
// consumes the first circl.SeedSize bytes of the HKDF stream: generating the
// key from the full stream with mode3.GenerateKey is identical to
// mode3.NewKeyFromSeed over the pinned seed. This is what allows every other
// SDK (and the node's mnemonic2key tool) to reproduce the account from the
// 32-byte seed alone.
func TestMnemonicDerivationSeedEquivalence(t *testing.T) {
	for _, v := range referenceVectors {
		t.Run(fmt.Sprintf("index_%d", v.index), func(t *testing.T) {
			material, err := deriveKeyMaterialHKDF([]byte(testMnemonic), v.path, "")
			if err != nil {
				t.Fatalf("deriveKeyMaterialHKDF: %v", err)
			}
			reader := &deterministicReader{data: material, pos: 0}
			_, skStream, err := mode3.GenerateKey(reader)
			if err != nil {
				t.Fatalf("mode3.GenerateKey: %v", err)
			}

			var seed [mode3.SeedSize]byte
			copy(seed[:], material[:mode3.SeedSize])
			_, skSeed := mode3.NewKeyFromSeed(&seed)

			if !bytes.Equal(skStream.Bytes(), skSeed.Bytes()) {
				t.Fatalf("full-stream keygen != NewKeyFromSeed for %s", v.path)
			}

			// The address from the seed-only derivation must be the last 20
			// bytes of SHA3-256(pubkey) and must match the pinned vector.
			pub, ok := skSeed.Public().(*mode3.PublicKey)
			if !ok {
				t.Fatal("PrivateKey.Public() did not return *mode3.PublicKey")
			}
			h := sha3.Sum256(pub.Bytes())
			acct := NewAccountFromPrivateKey(skSeed)
			if !bytes.Equal(h[len(h)-20:], acct.Address().Bytes()) {
				t.Fatalf("address is not last-20-bytes-of-SHA3-256 for %s", v.path)
			}
			if acct.Address().Hex() != v.address {
				t.Fatalf("seed-derived address mismatch for %s:\n  got  %s\n  want %s",
					v.path, acct.Address().Hex(), v.address)
			}
		})
	}
}

// TestMnemonicEmptyPasswordSameAddress guards the KEYS-04 invariant: the
// password-based constructor with an empty password must produce the same
// account as the plain constructor, so one mnemonic can only ever recover
// one address.
func TestMnemonicEmptyPasswordSameAddress(t *testing.T) {
	v := referenceVectors[0]
	plain, err := NewAccountFromMnemonicWithPath(testMnemonic, v.path)
	if err != nil {
		t.Fatalf("NewAccountFromMnemonicWithPath: %v", err)
	}
	withPwd, err := NewAccountFromMnemonicWithPathAndPassword(testMnemonic, v.path, "")
	if err != nil {
		t.Fatalf("NewAccountFromMnemonicWithPassword: %v", err)
	}
	if plain.Address().Hex() != withPwd.Address().Hex() {
		t.Fatalf("empty password changed the address: %s != %s",
			plain.Address().Hex(), withPwd.Address().Hex())
	}
	if plain.Address().Hex() != v.address {
		t.Fatalf("default path no longer matches reference vector: %s != %s",
			plain.Address().Hex(), v.address)
	}
}

// TestMnemonicRejectsForeignCoinType guards the coin-type check: paths with
// a coin type other than 1668 must fail closed so keys are never derived for
// another chain.
func TestMnemonicRejectsForeignCoinType(t *testing.T) {
	for _, path := range []string{
		"m/44'/60'/0'/0/0",   // Ethereum coin type
		"m/44'/1669'/0'/0/0", // Quantaureum testnet (uses 1668 only on mainnet)
		"m/44'/1'/0'/0/0",    // SLIP-44 generic testnet
	} {
		if _, err := NewAccountFromMnemonicWithPath(testMnemonic, path); err == nil {
			t.Fatalf("expected rejection for path %s", path)
		} else if !strings.Contains(err.Error(), "coin type") {
			t.Fatalf("unexpected error for path %s: %v", path, err)
		}
	}
}

// TestMnemonicRejectsNonCanonicalCoinType guards Go/TS path parity: trailing
// garbage, whitespace and signs must be rejected just like the TS SDK's
// digits-only parser (audit finding: Go accepted "1668abc" / " 1668").
func TestMnemonicRejectsNonCanonicalCoinType(t *testing.T) {
	for _, path := range []string{
		"m/44'/1668abc'/0'/0/0",
		"m/44'/ 1668'/0'/0/0",
		"m/44'/1668 '/0'/0/0",
		"m/44'/+1668'/0'/0/0",
		"m/44'/0x684'/0'/0/0",
	} {
		if _, err := NewAccountFromMnemonicWithPath(testMnemonic, path); err == nil {
			t.Fatalf("expected rejection for non-canonical path %q", path)
		}
	}
	for _, s := range []string{"", "1668abc", " 1668", "1668 ", "+1", "-1", "0x1"} {
		if _, err := parseUint32(s); err == nil {
			t.Fatalf("parseUint32(%q) should fail", s)
		}
	}
}
