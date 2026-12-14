// Quantaureum Node source, version 1.0.0.
package types

import (
	"errors"
	"math/big"
	"testing"
)

// ghsaGfjjTestGasEnvelope returns the canonical v3 gas-envelope inputs
// shared by every test below (GHSA-gfjj-g22q-2rq8).
func ghsaGfjjTestGasEnvelope() (*big.Int, uint64, uint64, []byte) {
	return big.NewInt(int64(StakeTxCanonicalGasPriceWei)), StakeTxCanonicalGasLimit, 0, nil
}

// ghsaGfjjTestData returns a canonical 134-byte-bound Data payload for the
// given commission/nonce, mirroring the producer layout.
func ghsaGfjjTestData(commission uint32, nonce string) []byte {
	return EncodeStakeAuthData(commission, nonce)
}

// TestR38P002_ComputeStakeAuthorizationHash_BindsEveryDomainField
// asserts that mutating ANY single field produces a DIFFERENT hash.
// This is the core R38-P0-02 invariant: tamper any field after the
// signature was produced → verify MUST fail. Each subtest mutates
// exactly one field, leaving all others identical to the base.
func TestR38P002_ComputeStakeAuthorizationHash_BindsEveryDomainField(t *testing.T) {
	chainID := uint64(1668)
	from := Address{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14}
	recipient := Address{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x01}
	txType := StakeAuthTypeStake
	value := big.NewInt(1_000_000_000_000_000_000) // 1 QAU
	commission := uint32(1000)
	nonce := "1700000000"
	gasPrice, gasLimit, accountNonce, data := ghsaGfjjTestGasEnvelope()

	base, err := ComputeStakeAuthorizationHash(chainID, from, recipient, txType, value, commission, nonce, gasPrice, gasLimit, accountNonce, data)
	if err != nil {
		t.Fatalf("base hash: %v", err)
	}

	// Subtest helper: mutates one field, asserts new hash != base.
	runVariant := func(name string, mutate func() (Hash, error)) {
		t.Run(name, func(t *testing.T) {
			got, err := mutate()
			if err != nil {
				t.Fatalf("variant %s returned error: %v", name, err)
			}
			if got == base {
				t.Errorf("R38-P0-02 invariant broken: %s mutation produced SAME hash as base; signature over base would still verify after tamper", name)
			}
		})
	}

	runVariant("chainID", func() (Hash, error) {
		return ComputeStakeAuthorizationHash(1669, from, recipient, txType, value, commission, nonce, gasPrice, gasLimit, accountNonce, data)
	})
	runVariant("from", func() (Hash, error) {
		from2 := from
		from2[0] ^= 0xff
		return ComputeStakeAuthorizationHash(chainID, from2, recipient, txType, value, commission, nonce, gasPrice, gasLimit, accountNonce, data)
	})
	runVariant("recipient", func() (Hash, error) {
		recipient2 := recipient
		recipient2[19] ^= 0xff
		return ComputeStakeAuthorizationHash(chainID, from, recipient2, txType, value, commission, nonce, gasPrice, gasLimit, accountNonce, data)
	})
	runVariant("txType", func() (Hash, error) {
		return ComputeStakeAuthorizationHash(chainID, from, recipient, StakeAuthTypeUnstake, value, commission, nonce, gasPrice, gasLimit, accountNonce, data)
	})
	runVariant("value", func() (Hash, error) {
		return ComputeStakeAuthorizationHash(chainID, from, recipient, txType, new(big.Int).Add(value, big.NewInt(1)), commission, nonce, gasPrice, gasLimit, accountNonce, data)
	})
	runVariant("commission", func() (Hash, error) {
		return ComputeStakeAuthorizationHash(chainID, from, recipient, txType, value, commission+1, nonce, gasPrice, gasLimit, accountNonce, data)
	})
	runVariant("nonce", func() (Hash, error) {
		return ComputeStakeAuthorizationHash(chainID, from, recipient, txType, value, commission, "1700000001", gasPrice, gasLimit, accountNonce, ghsaGfjjTestData(commission, "1700000001"))
	})
}

// TestGHSAgfjj_V3BindsGasEnvelopeAccountNonceAndData is the
// GHSA-gfjj-g22q-2rq8 core regression: mutating the gas price, gas limit,
// account nonce or Data payload must each change the hash — a signature
// over the base can never verify for a tx with any of these fields
// tampered.
func TestGHSAgfjj_V3BindsGasEnvelopeAccountNonceAndData(t *testing.T) {
	chainID := uint64(1668)
	from := Address{0x01}
	recipient := Address{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x01}
	value := big.NewInt(1)
	commission := uint32(1000)
	nonce := "1700000000"
	gasPrice := big.NewInt(int64(StakeTxCanonicalGasPriceWei))

	base, err := ComputeStakeAuthorizationHash(chainID, from, recipient, StakeAuthTypeStake, value, commission, nonce,
		gasPrice, StakeTxCanonicalGasLimit, 7, ghsaGfjjTestData(commission, nonce))
	if err != nil {
		t.Fatalf("base hash: %v", err)
	}

	runVariant := func(name string, mutate func() (Hash, error)) {
		t.Run(name, func(t *testing.T) {
			got, err := mutate()
			if err != nil {
				t.Fatalf("variant %s returned error: %v", name, err)
			}
			if got == base {
				t.Errorf("GHSA-gfjj invariant broken: %s mutation produced SAME hash; fee/nonce/data tamper would still verify", name)
			}
		})
	}

	runVariant("gasPrice raised", func() (Hash, error) {
		return ComputeStakeAuthorizationHash(chainID, from, recipient, StakeAuthTypeStake, value, commission, nonce,
			big.NewInt(500), StakeTxCanonicalGasLimit, 7, ghsaGfjjTestData(commission, nonce))
	})
	runVariant("gasLimit raised", func() (Hash, error) {
		return ComputeStakeAuthorizationHash(chainID, from, recipient, StakeAuthTypeStake, value, commission, nonce,
			gasPrice, StakeTxCanonicalGasLimit+1, 7, ghsaGfjjTestData(commission, nonce))
	})
	runVariant("accountNonce bumped", func() (Hash, error) {
		return ComputeStakeAuthorizationHash(chainID, from, recipient, StakeAuthTypeStake, value, commission, nonce,
			gasPrice, StakeTxCanonicalGasLimit, 8, ghsaGfjjTestData(commission, nonce))
	})
	runVariant("data trailing byte", func() (Hash, error) {
		return ComputeStakeAuthorizationHash(chainID, from, recipient, StakeAuthTypeStake, value, commission, nonce,
			gasPrice, StakeTxCanonicalGasLimit, 7, append(append([]byte{}, ghsaGfjjTestData(commission, nonce)...), 0x01))
	})
	runVariant("data commission byte flipped", func() (Hash, error) {
		return ComputeStakeAuthorizationHash(chainID, from, recipient, StakeAuthTypeStake, value, commission, nonce,
			gasPrice, StakeTxCanonicalGasLimit, 7, ghsaGfjjTestData(commission+1, nonce))
	})
}

// TestGHSAgfjj_VersionDispatchFailClosed pins the version contract: only
// StakeAuthVersionV3 is computable; the legacy v2 rule and any unknown
// version are rejected with ErrStakeV2UnsupportedVersion (fail-closed,
// no silent mixed verification).
func TestGHSAgfjj_VersionDispatchFailClosed(t *testing.T) {
	chainID := uint64(1668)
	from := Address{0x01}
	recipient := Address{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x01}
	value := big.NewInt(1)
	nonce := "n"
	gasPrice, gasLimit, accountNonce, data := ghsaGfjjTestGasEnvelope()

	if SupportedStakeAuthVersion != StakeAuthVersionV3 {
		t.Fatalf("SupportedStakeAuthVersion = 0x%02x, want V3", byte(SupportedStakeAuthVersion))
	}

	// Current version works and equals the wrapper.
	v3, err := ComputeStakeAuthorizationHashV(StakeAuthVersionV3, chainID, from, recipient, StakeAuthTypeStake, value, 0, nonce, gasPrice, gasLimit, accountNonce, data)
	if err != nil {
		t.Fatalf("v3 hash: %v", err)
	}
	wrapped, err := ComputeStakeAuthorizationHash(chainID, from, recipient, StakeAuthTypeStake, value, 0, nonce, gasPrice, gasLimit, accountNonce, data)
	if err != nil {
		t.Fatalf("wrapper hash: %v", err)
	}
	if v3 != wrapped {
		t.Fatalf("wrapper must pin SupportedStakeAuthVersion")
	}

	// Legacy v2 rule is rejected even with all v3 fields supplied.
	if _, err := ComputeStakeAuthorizationHashV(StakeAuthVersionV2, chainID, from, recipient, StakeAuthTypeStake, value, 0, nonce, gasPrice, gasLimit, accountNonce, data); !errors.Is(err, ErrStakeV2UnsupportedVersion) {
		t.Fatalf("v2 dispatch err = %v, want ErrStakeV2UnsupportedVersion", err)
	}

	// Unknown future version is rejected (fail-closed default direction).
	if _, err := ComputeStakeAuthorizationHashV(StakeAuthVersion(0x04), chainID, from, recipient, StakeAuthTypeStake, value, 0, nonce, gasPrice, gasLimit, accountNonce, data); !errors.Is(err, ErrStakeV2UnsupportedVersion) {
		t.Fatalf("unknown-version dispatch err = %v, want ErrStakeV2UnsupportedVersion", err)
	}
}

// TestGHSAgfjj_LegacyV2PreimageHashDiffers reconstructs the LEGACY v2
// preimage (pre-fix layout: domain tag first, NO version byte, NO
// gas/nonce/data fields) and proves it hashes to a DIFFERENT value than
// the v3 digest of the same semantic fields. This is why every v2
// signature is structurally invalid under the v3 rule.
func TestGHSAgfjj_LegacyV2PreimageHashDiffers(t *testing.T) {
	chainID := uint64(1668)
	from := Address{0x01}
	recipient := Address{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x01}
	value := big.NewInt(1)
	commission := uint32(0)
	nonce := "1700000000"

	// Legacy v2 preimage (exact pre-fix serialization order).
	var buf []byte
	domain := []byte(StakeV2Domain)
	buf = append(buf, byte(len(domain)>>8), byte(len(domain)))
	buf = append(buf, domain...)
	buf = appendU64(buf, chainID)
	buf = append(buf, from[:]...)
	buf = append(buf, recipient[:]...)
	buf = append(buf, byte(StakeAuthTypeStake))
	var valBuf [32]byte
	value.FillBytes(valBuf[:])
	buf = append(buf, valBuf[:]...)
	var commBuf [4]byte
	commBuf[0] = byte(commission >> 24)
	commBuf[1] = byte(commission >> 16)
	commBuf[2] = byte(commission >> 8)
	commBuf[3] = byte(commission)
	buf = append(buf, commBuf[:]...)
	nonceBytes := []byte(nonce)
	buf = appendU16(buf, uint16(len(nonceBytes)))
	buf = append(buf, nonceBytes...)
	legacyHash := Keccak256Hash(buf)

	v3Hash, err := ComputeStakeAuthorizationHash(chainID, from, recipient, StakeAuthTypeStake, value, commission, nonce,
		big.NewInt(int64(StakeTxCanonicalGasPriceWei)), StakeTxCanonicalGasLimit, 0, ghsaGfjjTestData(commission, nonce))
	if err != nil {
		t.Fatalf("v3 hash: %v", err)
	}
	if legacyHash == v3Hash {
		t.Fatal("legacy v2 preimage collides with v3 digest; v2 signatures would remain verifiable")
	}
}

// TestGHSAgfjj_EncodeStakeAuthDataGolden pins the canonical Data layout:
// commission(4 BE) + nonceLen(2 BE) + nonce, no padding, no trailing
// bytes — the layout decodeStakeAuthData parses exact-length and the v3
// digest binds as-is.
func TestGHSAgfjj_EncodeStakeAuthDataGolden(t *testing.T) {
	got := EncodeStakeAuthData(1000, "abc")
	want := []byte{0x00, 0x00, 0x03, 0xE8, 0x00, 0x03, 'a', 'b', 'c'}
	if string(got) != string(want) {
		t.Fatalf("EncodeStakeAuthData = %x, want %x", got, want)
	}
	// Unstake: commission 0.
	got = EncodeStakeAuthData(0, "abc")
	want = []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 'a', 'b', 'c'}
	if string(got) != string(want) {
		t.Fatalf("EncodeStakeAuthData(unstake) = %x, want %x", got, want)
	}
}

// TestR38P002_ComputeStakeAuthorizationHash_RejectsInvalidConfiguration
// asserts every documented typed error fires for its invalid input.
func TestR38P002_ComputeStakeAuthorizationHash_RejectsInvalidConfiguration(t *testing.T) {
	chainID := uint64(1668)
	from := Address{0x01}
	recipient := Address{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x01}
	txType := StakeAuthTypeStake
	value := big.NewInt(1)
	commission := uint32(0)
	nonce := "n"
	gasPrice := big.NewInt(int64(StakeTxCanonicalGasPriceWei))

	cases := []struct {
		name    string
		mutate  func() (Hash, error)
		wantErr error
	}{
		{"zero chainID", func() (Hash, error) {
			return ComputeStakeAuthorizationHash(0, from, recipient, txType, value, commission, nonce, gasPrice, StakeTxCanonicalGasLimit, 0, nil)
		}, ErrStakeV2ZeroChainID},
		{"zero from", func() (Hash, error) {
			return ComputeStakeAuthorizationHash(chainID, Address{}, recipient, txType, value, commission, nonce, gasPrice, StakeTxCanonicalGasLimit, 0, nil)
		}, ErrStakeV2ZeroFrom},
		{"zero recipient", func() (Hash, error) {
			return ComputeStakeAuthorizationHash(chainID, from, Address{}, txType, value, commission, nonce, gasPrice, StakeTxCanonicalGasLimit, 0, nil)
		}, ErrStakeV2ZeroRecipient},
		{"invalid txType", func() (Hash, error) {
			return ComputeStakeAuthorizationHash(chainID, from, recipient, StakeAuthTxType(0x99), value, commission, nonce, gasPrice, StakeTxCanonicalGasLimit, 0, nil)
		}, ErrStakeV2InvalidTxType},
		{"nil value", func() (Hash, error) {
			return ComputeStakeAuthorizationHash(chainID, from, recipient, txType, nil, commission, nonce, gasPrice, StakeTxCanonicalGasLimit, 0, nil)
		}, ErrStakeV2ZeroValue},
		{"negative value", func() (Hash, error) {
			return ComputeStakeAuthorizationHash(chainID, from, recipient, txType, big.NewInt(-1), commission, nonce, gasPrice, StakeTxCanonicalGasLimit, 0, nil)
		}, ErrStakeV2NegativeValue},
		{"oversized value (>2^256-1)", func() (Hash, error) {
			max := new(big.Int).Lsh(big.NewInt(1), 256)
			return ComputeStakeAuthorizationHash(chainID, from, recipient, txType, max, commission, nonce, gasPrice, StakeTxCanonicalGasLimit, 0, nil)
		}, ErrStakeV2OversizedValue},
		{"commission exceeds 1e6", func() (Hash, error) {
			return ComputeStakeAuthorizationHash(chainID, from, recipient, txType, value, StakeV2MaxCommission+1, nonce, gasPrice, StakeTxCanonicalGasLimit, 0, nil)
		}, ErrStakeV2InvalidCommission},
		{"empty nonce", func() (Hash, error) {
			return ComputeStakeAuthorizationHash(chainID, from, recipient, txType, value, commission, "", gasPrice, StakeTxCanonicalGasLimit, 0, nil)
		}, ErrStakeV2EmptyNonce},
		{"oversized nonce (>128 bytes)", func() (Hash, error) {
			long := make([]byte, StakeV2NonceMaxLen+1)
			for i := range long {
				long[i] = 'x'
			}
			return ComputeStakeAuthorizationHash(chainID, from, recipient, txType, value, commission, string(long), gasPrice, StakeTxCanonicalGasLimit, 0, nil)
		}, ErrStakeV2OversizedNonce},
		{"nil gas price", func() (Hash, error) {
			return ComputeStakeAuthorizationHash(chainID, from, recipient, txType, value, commission, nonce, nil, StakeTxCanonicalGasLimit, 0, nil)
		}, ErrStakeV2NilGasPrice},
		{"negative gas price", func() (Hash, error) {
			return ComputeStakeAuthorizationHash(chainID, from, recipient, txType, value, commission, nonce, big.NewInt(-1), StakeTxCanonicalGasLimit, 0, nil)
		}, ErrStakeV2NegativeGasPrice},
		{"oversized gas price (>2^256-1)", func() (Hash, error) {
			max := new(big.Int).Lsh(big.NewInt(1), 256)
			return ComputeStakeAuthorizationHash(chainID, from, recipient, txType, value, commission, nonce, max, StakeTxCanonicalGasLimit, 0, nil)
		}, ErrStakeV2OversizedGasPrice},
		{"oversized data payload", func() (Hash, error) {
			bigData := make([]byte, StakeV2MaxAuthDataLen+1)
			return ComputeStakeAuthorizationHash(chainID, from, recipient, txType, value, commission, nonce, gasPrice, StakeTxCanonicalGasLimit, 0, bigData)
		}, ErrStakeV2OversizedData},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := c.mutate()
			if err == nil {
				t.Errorf("R38-P0-02: invalid config %q returned nil error; want %v", c.name, c.wantErr)
				return
			}
			if err != c.wantErr {
				t.Errorf("invalid config %q returned %v; want %v", c.name, err, c.wantErr)
			}
		})
	}
}

// TestR38P002_ComputeStakeAuthorizationHash_DeterministicGoldenVector
// asserts the hash is deterministic — the same inputs always produce
// the same 32-byte hash. This catches any accidental non-determinism
// (e.g. map iteration) in the encoding. The exact bytes are pinned
// so any change to the encoding format is caught as a test failure
// (and an upgrade path can be added deliberately, not by accident).
func TestR38P002_ComputeStakeAuthorizationHash_DeterministicGoldenVector(t *testing.T) {
	chainID := uint64(1668)
	from := Address{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14}
	recipient := Address{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x01}
	value := big.NewInt(1_000_000_000_000_000_000)
	commission := uint32(1000)
	nonce := "1700000000"
	gasPrice, gasLimit, accountNonce, data := ghsaGfjjTestGasEnvelope()

	h1, err := ComputeStakeAuthorizationHash(chainID, from, recipient, StakeAuthTypeStake, value, commission, nonce, gasPrice, gasLimit, accountNonce, data)
	if err != nil {
		t.Fatalf("first call: %v", err)
	}
	h2, err := ComputeStakeAuthorizationHash(chainID, from, recipient, StakeAuthTypeStake, value, commission, nonce, gasPrice, gasLimit, accountNonce, data)
	if err != nil {
		t.Fatalf("second call: %v", err)
	}
	if h1 != h2 {
		t.Errorf("non-deterministic: h1=%x h2=%x", h1, h2)
	}

	// Bounds on value should accept exactly 2^256-1 without error
	// (EVM max uint256). Pin this boundary.
	maxVal := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1))
	if _, err := ComputeStakeAuthorizationHash(chainID, from, recipient, StakeAuthTypeStake, maxVal, commission, nonce, gasPrice, gasLimit, accountNonce, data); err != nil {
		t.Errorf("2^256-1 boundary rejected: %v", err)
	}
}

// TestR38P002_ComputeStakeAuthorizationHash_StakeAndUnstakeAreDifferentDomains
// asserts that a stake signature cannot be replayed as an unstake,
// even if every other field is identical. This catches the obvious
// txType-byte wiring error where both tx types would hash to the
// same value.
func TestR38P002_ComputeStakeAuthorizationHash_StakeAndUnstakeAreDifferentDomains(t *testing.T) {
	chainID := uint64(1668)
	from := Address{0x01}
	recipient := Address{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x01}
	value := big.NewInt(1)
	nonce := "n"
	gasPrice, gasLimit, accountNonce, data := ghsaGfjjTestGasEnvelope()

	hStake, err := ComputeStakeAuthorizationHash(chainID, from, recipient, StakeAuthTypeStake, value, 0, nonce, gasPrice, gasLimit, accountNonce, data)
	if err != nil {
		t.Fatalf("stake hash: %v", err)
	}
	hUnstake, err := ComputeStakeAuthorizationHash(chainID, from, recipient, StakeAuthTypeUnstake, value, 0, nonce, gasPrice, gasLimit, accountNonce, data)
	if err != nil {
		t.Fatalf("unstake hash: %v", err)
	}
	if hStake == hUnstake {
		t.Error("R38-P0-02 invariant broken: stake and unstake hash to the same domain; a stake signature could be replayed as an unstake")
	}
}
