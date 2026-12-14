// Quantaureum Node source, version 1.0.0.
package encoding

import (
	"errors"
	"math/big"
	"testing"

	"github.com/quantaureum/qau/crypto"
	"github.com/quantaureum/qau/types"
)

// makeStakeAuthTx builds an encoding.Transaction for a canonical
// TxTypeStake operation with commission(4 BE) + nonceLen(2 BE) +
// nonce(nonceLen) in tx.Data, signed by priv over the canonical
// ComputeStakeAuthorizationHash. This is exactly the shape the V2
// builder will produce and exactly what VerifyTransactionAuthorization
// verifies.
func makeStakeAuthTx(t *testing.T, chainID uint64, from types.Address, recipient types.Address,
	value *big.Int, commission uint32, nonce string, priv *crypto.PrivateKey) *Transaction {
	t.Helper()
	txData := encodeStakeAuthData(commission, nonce)

	pub, err := priv.PublicKeySafe()
	if err != nil {
		t.Fatalf("derive pub key: %v", err)
	}
	if pub.Address() != from {
		t.Fatalf("test harness: provided from != priv-derived addr")
	}

	// GHSA-gfjj-g22q-2rq8: the v3 digest binds the gas envelope, the
	// account nonce and the exact Data payload; sign over exactly the
	// fields the returned tx carries so the verify path is exercised
	// end-to-end.
	gasPrice := big.NewInt(1)
	const (
		gasLimit     = uint64(100000)
		accountNonce = uint64(1)
	)
	hash, err := types.ComputeStakeAuthorizationHash(chainID, from, recipient, types.StakeAuthTypeStake, value, commission, nonce, gasPrice, gasLimit, accountNonce, txData)
	if err != nil {
		t.Fatalf("compute auth hash: %v", err)
	}
	signature, err := priv.Sign(hash[:])
	if err != nil {
		t.Fatalf("sign auth hash: %v", err)
	}

	return &Transaction{
		Type:      TxTypeStake,
		Nonce:     accountNonce,
		ChainID:   chainID,
		From:      from,
		To:        &recipient,
		Value:     new(big.Int).Set(value),
		Data:      txData,
		GasLimit:  gasLimit,
		GasPrice:  gasPrice,
		PublicKey: pub.Bytes(),
		Signature: signature,
	}
}

func encodeStakeAuthData(commission uint32, nonce string) []byte {
	out := make([]byte, 4+2+len(nonce))
	out[0] = byte(commission >> 24)
	out[1] = byte(commission >> 16)
	out[2] = byte(commission >> 8)
	out[3] = byte(commission)
	out[4] = byte(len(nonce) >> 8)
	out[5] = byte(len(nonce))
	copy(out[6:], []byte(nonce))
	return out
}

// TestR38P002_VerifyTransactionAuthorization_StakeHappyPath asserts the
// canonical stake transaction verifies end-to-end as valid. This is the
// GREEN anchor — if this fails, the entire V2 stake auth contract is
// broken at the encoding boundary.
func TestR38P002_VerifyTransactionAuthorization_StakeHappyPath(t *testing.T) {
	chainID := uint64(1668)
	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("generate keypair: %v", err)
	}
	priv := kp.Private
	pub, err := priv.PublicKeySafe()
	if err != nil {
		t.Fatalf("pub key: %v", err)
	}
	from := pub.Address()
	recipient := types.Address{18: 0x10, 19: 0x01}
	value := big.NewInt(1_000_000_000_000_000_000) // 1 QAU
	tx := makeStakeAuthTx(t, chainID, from, recipient, value, 1000, "1700000000", priv)

	if err := VerifyTransactionAuthorization(tx); err != nil {
		t.Errorf("R38-P0-02 happy path: VerifyTransactionAuthorization rejected a canonical stake tx: %v", err)
	}
}

// TestR38P002_VerifyTransactionAuthorization_StakeRejectsTamperedFields
// asserts that mutating ANY consensus-affecting field after signature
// makes VerifyTransactionAuthorization reject the tx. This is the R38-P0-02
// core invariant: post-signature tampering must be caught.
func TestR38P002_VerifyTransactionAuthorization_StakeRejectsTamperedFields(t *testing.T) {
	chainID := uint64(1668)
	kp, _ := crypto.GenerateKeyPair()
	priv := kp.Private
	pub, _ := priv.PublicKeySafe()
	from := pub.Address()
	recipient := types.Address{18: 0x10, 19: 0x01}
	value := big.NewInt(1_000_000_000_000_000_000)
	base := makeStakeAuthTx(t, chainID, from, recipient, value, 1000, "1700000000", priv)
	if err := VerifyTransactionAuthorization(base); err != nil {
		t.Fatalf("base verify: %v", err)
	}

	// Tamper tx.To → attacker-controlled address. Verify MUST reject.
	t.Run("tampered recipient", func(t *testing.T) {
		tx := *base
		evilTo := types.Address{19: 0x33}
		tx.To = &evilTo
		if err := VerifyTransactionAuthorization(&tx); err == nil {
			t.Error("R38-P0-02 invariant broken: tx.To tamper not rejected")
		} else if err != ErrAuthStakeBadRecipient {
			t.Errorf("want ErrAuthStakeBadRecipient, got %v", err)
		}
	})

	// Tamper tx.Value by +1. The signature no longer covers the new
	// value; the canonical hash recomputed inside Verify MUST differ.
	t.Run("tampered value", func(t *testing.T) {
		tx := *base
		tx.Value = new(big.Int).Add(base.Value, big.NewInt(1))
		if err := VerifyTransactionAuthorization(&tx); err == nil {
			t.Error("R38-P0-02 invariant broken: tx.Value tamper not rejected")
		} else if err != ErrAuthInvalidSignature {
			t.Errorf("want ErrAuthInvalidSignature, got %v", err)
		}
	})

	// Tamper commission in tx.Data. The new commission is included in
	// the canonical hash, so Verify MUST catch it.
	t.Run("tampered commission in Data", func(t *testing.T) {
		tx := *base
		tx.Data = encodeStakeAuthData(1001, "1700000000")
		if err := VerifyTransactionAuthorization(&tx); err == nil {
			t.Error("R38-P0-02 invariant broken: commission tamper not rejected")
		} else if err != ErrAuthInvalidSignature {
			t.Errorf("want ErrAuthInvalidSignature, got %v", err)
		}
	})

	// Tamper staking nonce in tx.Data.
	t.Run("tampered nonce in Data", func(t *testing.T) {
		tx := *base
		tx.Data = encodeStakeAuthData(1000, "1700000001")
		if err := VerifyTransactionAuthorization(&tx); err == nil {
			t.Error("R38-P0-02 invariant broken: nonce tamper not rejected")
		} else if err != ErrAuthInvalidSignature {
			t.Errorf("want ErrAuthInvalidSignature, got %v", err)
		}
	})

	// Tamper tx.ChainID. Cross-chain replay must be caught by the
	// canonical hash — chainID is a field of it.
	t.Run("tampered ChainID", func(t *testing.T) {
		tx := *base
		tx.ChainID = 1669
		if err := VerifyTransactionAuthorization(&tx); err == nil {
			t.Error("R38-P0-02 invariant broken: ChainID tamper not rejected")
		} else if err != ErrAuthInvalidSignature {
			t.Errorf("want ErrAuthInvalidSignature, got %v", err)
		}
	})

	// GHSA-gfjj-g22q-2rq8: the v3 rule binds the gas envelope, account
	// nonce and exact Data bytes. Each subtest mutates exactly one of the
	// newly bound fields post-signature; Verify MUST reject.
	t.Run("tampered gas price (GHSA-gfjj)", func(t *testing.T) {
		tx := *base
		tx.GasPrice = big.NewInt(500) // relay fee-theft vector
		if err := VerifyTransactionAuthorization(&tx); err == nil {
			t.Error("GHSA-gfjj invariant broken: GasPrice tamper not rejected")
		} else if err != ErrAuthInvalidSignature {
			t.Errorf("want ErrAuthInvalidSignature, got %v", err)
		}
	})
	t.Run("tampered gas limit (GHSA-gfjj)", func(t *testing.T) {
		tx := *base
		tx.GasLimit = base.GasLimit + 900000 // griefing vector
		if err := VerifyTransactionAuthorization(&tx); err == nil {
			t.Error("GHSA-gfjj invariant broken: GasLimit tamper not rejected")
		} else if err != ErrAuthInvalidSignature {
			t.Errorf("want ErrAuthInvalidSignature, got %v", err)
		}
	})
	t.Run("tampered account nonce (GHSA-gfjj)", func(t *testing.T) {
		tx := *base
		tx.Nonce = base.Nonce + 1 // nonce-gap griefing vector
		if err := VerifyTransactionAuthorization(&tx); err == nil {
			t.Error("GHSA-gfjj invariant broken: account nonce tamper not rejected")
		} else if err != ErrAuthInvalidSignature {
			t.Errorf("want ErrAuthInvalidSignature, got %v", err)
		}
	})
	t.Run("data trailing byte (GHSA-gfjj)", func(t *testing.T) {
		tx := *base
		tx.Data = append(append([]byte{}, base.Data...), 0x01)
		// The exact-length decoder rejects the trailing byte before the
		// digest is even computed.
		if err := VerifyTransactionAuthorization(&tx); err == nil {
			t.Error("GHSA-gfjj invariant broken: trailing Data byte not rejected")
		} else if err != ErrAuthStakeBadData {
			t.Errorf("want ErrAuthStakeBadData, got %v", err)
		}
	})
	t.Run("legacy v2 digest signature (GHSA-gfjj)", func(t *testing.T) {
		// Reconstruct the LEGACY v2 preimage (no version byte, no
		// gas/nonce/data fields) and sign the tx fields with it. The v3
		// verify path must reject — no silent mixed verification.
		var buf []byte
		domain := []byte(types.StakeV2Domain)
		buf = append(buf, byte(len(domain)>>8), byte(len(domain)))
		buf = append(buf, domain...)
		var chainBuf [8]byte
		cid := base.ChainID
		for i := 0; i < 8; i++ {
			chainBuf[i] = byte(cid >> (8 * (7 - i)))
		}
		buf = append(buf, chainBuf[:]...)
		buf = append(buf, base.From[:]...)
		buf = append(buf, (*base.To)[:]...)
		buf = append(buf, byte(types.StakeAuthTypeStake))
		var valBuf [32]byte
		base.Value.FillBytes(valBuf[:])
		buf = append(buf, valBuf[:]...)
		var commBuf [4]byte
		commission := uint32(1000)
		commBuf[0] = byte(commission >> 24)
		commBuf[1] = byte(commission >> 16)
		commBuf[2] = byte(commission >> 8)
		commBuf[3] = byte(commission)
		buf = append(buf, commBuf[:]...)
		nonceBytes := []byte("1700000000")
		buf = append(buf, byte(len(nonceBytes)>>8), byte(len(nonceBytes)))
		buf = append(buf, nonceBytes...)
		legacyHash := types.Keccak256Hash(buf)
		legacySig, sigErr := priv.Sign(legacyHash[:])
		if sigErr != nil {
			t.Fatalf("sign legacy digest: %v", sigErr)
		}
		tx := *base
		tx.Signature = legacySig
		if err := VerifyTransactionAuthorization(&tx); err == nil {
			t.Error("GHSA-gfjj invariant broken: legacy v2 digest signature accepted under the v3 rule")
		} else if err != ErrAuthInvalidSignature {
			t.Errorf("want ErrAuthInvalidSignature, got %v", err)
		}
	})

	// Tamper tx.From. PublicKey-derived address no longer matches.
	t.Run("tampered From", func(t *testing.T) {
		tx := *base
		tx.From = types.Address{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20}
		if err := VerifyTransactionAuthorization(&tx); err == nil {
			t.Error("R38-P0-02 invariant broken: From tamper not rejected")
		} else if err != ErrAuthPubKeyAddrMismatch {
			t.Errorf("want ErrAuthPubKeyAddrMismatch, got %v", err)
		}
	})

	// Tamper tx.PublicKey — replace with another valid keypair's pubkey.
	// Address check forces failure, and signature over original hash
	// with wrong pubkey also fails.
	t.Run("tampered PublicKey", func(t *testing.T) {
		otherKp, _ := crypto.GenerateKeyPair()
		tx := *base
		otherPubKey, otherErr := otherKp.Private.PublicKeySafe()
		if otherErr != nil {
			t.Fatalf("other pub: %v", otherErr)
		}
		tx.PublicKey = otherPubKey.Bytes()
		if err := VerifyTransactionAuthorization(&tx); err == nil {
			t.Error("R38-P0-02 invariant broken: PublicKey tamper not rejected")
		}
	})

	// Tamper tx.Signature — flip one bit of byte 0. crypto.Verify fails.
	t.Run("tampered Signature", func(t *testing.T) {
		tx := *base
		badSig := make([]byte, len(base.Signature))
		copy(badSig, base.Signature)
		badSig[0] ^= 0x01
		tx.Signature = badSig
		if err := VerifyTransactionAuthorization(&tx); err == nil {
			t.Error("R38-P0-02 invariant broken: Signature tamper not rejected")
		} else if err != ErrAuthInvalidSignature {
			t.Errorf("want ErrAuthInvalidSignature, got %v", err)
		}
	})
}

// TestR38P002_VerifyTransactionAuthorization_StakeRejectsStructuralErrors
// asserts structurally bad stake txs are rejected BEFORE crypto. These
// are the "no pubkey / wrong length / missing recipient / malformed
// Data" categories — quick rejections that don't even reach the
// canonical hash computation.
func TestR38P002_VerifyTransactionAuthorization_StakeRejectsStructuralErrors(t *testing.T) {
	chainID := uint64(1668)
	kp, _ := crypto.GenerateKeyPair()
	priv := kp.Private
	pub, _ := priv.PublicKeySafe()
	from := pub.Address()
	recipient := types.Address{18: 0x10, 19: 0x01}
	value := big.NewInt(1_000_000_000_000_000_000)
	base := makeStakeAuthTx(t, chainID, from, recipient, value, 1000, "1700000000", priv)

	t.Run("nil tx", func(t *testing.T) {
		if err := VerifyTransactionAuthorization(nil); err != ErrAuthNilTx {
			t.Errorf("want ErrAuthNilTx, got %v", err)
		}
	})
	t.Run("no public key", func(t *testing.T) {
		tx := *base
		tx.PublicKey = nil
		if err := VerifyTransactionAuthorization(&tx); err != ErrAuthNoPublicKey {
			t.Errorf("want ErrAuthNoPublicKey, got %v", err)
		}
	})
	t.Run("no signature", func(t *testing.T) {
		tx := *base
		tx.Signature = nil
		if err := VerifyTransactionAuthorization(&tx); err != ErrAuthNoSignature {
			t.Errorf("want ErrAuthNoSignature, got %v", err)
		}
	})
	t.Run("bad pubkey length", func(t *testing.T) {
		tx := *base
		tx.PublicKey = []byte{0x01}
		if err := VerifyTransactionAuthorization(&tx); !errors.Is(err, ErrAuthBadPubKeyLength) {
			t.Errorf("want ErrAuthBadPubKeyLength, got %v", err)
		}
	})
	t.Run("bad sig length", func(t *testing.T) {
		tx := *base
		tx.Signature = []byte{0x01}
		if err := VerifyTransactionAuthorization(&tx); !errors.Is(err, ErrAuthBadSigLength) {
			t.Errorf("want ErrAuthBadSigLength, got %v", err)
		}
	})
	t.Run("missing To", func(t *testing.T) {
		tx := *base
		tx.To = nil
		if err := VerifyTransactionAuthorization(&tx); err != ErrAuthStakeMissingTo {
			t.Errorf("want ErrAuthStakeMissingTo, got %v", err)
		}
	})
	t.Run("bad recipient (unstake contract instead of staking contract)", func(t *testing.T) {
		tx := *base
		addr := types.Address{18: 0x10, 19: 0x02} // unstaking contract, not staking
		tx.To = &addr
		if err := VerifyTransactionAuthorization(&tx); err != ErrAuthStakeBadRecipient {
			t.Errorf("want ErrAuthStakeBadRecipient, got %v", err)
		}
	})
	t.Run("bad Data (truncated)", func(t *testing.T) {
		tx := *base
		tx.Data = []byte{0x01, 0x02} // too short
		if err := VerifyTransactionAuthorization(&tx); err != ErrAuthStakeBadData {
			t.Errorf("want ErrAuthStakeBadData, got %v", err)
		}
	})
	t.Run("bad Data (nonceLen oversize)", func(t *testing.T) {
		tx := *base
		// commission(4) + nonceLen claims 200, but only 0 bytes follow.
		tx.Data = []byte{0, 0, 0, 200, 0, 200}
		if err := VerifyTransactionAuthorization(&tx); err != ErrAuthStakeBadData {
			t.Errorf("want ErrAuthStakeBadData, got %v", err)
		}
	})
}

// TestR38P002_VerifyTransactionAuthorization_OrdinaryTx asserts that
// ordinary transfer txs verify through the SigningHash() path
// (so we know adding V2 didn't regress the legacy verify route).
func TestR38P002_VerifyTransactionAuthorization_OrdinaryTx(t *testing.T) {
	chainID := uint64(1668)
	kp, _ := crypto.GenerateKeyPair()
	priv := kp.Private
	pub, _ := priv.PublicKeySafe()
	from := pub.Address()
	to := types.Address{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20}

	tx := &Transaction{
		Type:      TxTypeTransfer,
		Nonce:     1,
		ChainID:   chainID,
		From:      from,
		To:        &to,
		Value:     big.NewInt(1_000_000),
		GasLimit:  21000,
		GasPrice:  big.NewInt(1),
		PublicKey: pub.Bytes(),
	}
	hash, err := tx.SigningHash()
	if err != nil {
		t.Fatalf("signing hash: %v", err)
	}
	sig, err := priv.Sign(hash[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	tx.Signature = sig

	if err := VerifyTransactionAuthorization(tx); err != nil {
		t.Errorf("R38-P0-02 regression: ordinary tx rejected: %v", err)
	}

	// Tamper value; verify MUST reject.
	tx.Value = big.NewInt(2_000_000)
	if err := VerifyTransactionAuthorization(tx); err == nil {
		t.Error("R38-P0-02 regression: ordinary tx value tamper not rejected")
	}
}

// TestGHSAgfjj_VerifyStakeAuthorizationDigest pins the exported digest
// helper (the offline-signer verification API) to the v3 rule: it accepts
// a signature over the full v3 field set and rejects a tampered field and
// a legacy v2 digest (fail-closed, no mixed verification).
func TestGHSAgfjj_VerifyStakeAuthorizationDigest(t *testing.T) {
	chainID := uint64(1668)
	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("generate keypair: %v", err)
	}
	priv := kp.Private
	pub, err := priv.PublicKeySafe()
	if err != nil {
		t.Fatalf("pub key: %v", err)
	}
	from := pub.Address()
	recipient := types.Address{18: 0x10, 19: 0x01}
	value := big.NewInt(1_000_000)
	commission := uint32(1000)
	nonce := "1700000000"
	gasPrice := big.NewInt(int64(types.StakeTxCanonicalGasPriceWei))
	data := types.EncodeStakeAuthData(commission, nonce)

	digest, err := types.ComputeStakeAuthorizationHash(chainID, from, recipient,
		types.StakeAuthTypeStake, value, commission, nonce,
		gasPrice, types.StakeTxCanonicalGasLimit, 7, data)
	if err != nil {
		t.Fatalf("compute digest: %v", err)
	}
	sig, err := priv.Sign(digest[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	// Happy path.
	ok, err := VerifyStakeAuthorizationDigest(chainID, from, recipient,
		types.StakeAuthTypeStake, value, commission, nonce,
		gasPrice, types.StakeTxCanonicalGasLimit, 7, data,
		pub.Bytes(), sig)
	if err != nil || !ok {
		t.Fatalf("GHSA-gfjj: valid v3 digest rejected: ok=%v err=%v", ok, err)
	}

	// Tampered gas price must fail.
	ok, _ = VerifyStakeAuthorizationDigest(chainID, from, recipient,
		types.StakeAuthTypeStake, value, commission, nonce,
		big.NewInt(500), types.StakeTxCanonicalGasLimit, 7, data,
		pub.Bytes(), sig)
	if ok {
		t.Fatal("GHSA-gfjj: tampered gas price accepted by digest helper")
	}

	// Tampered account nonce must fail.
	ok, _ = VerifyStakeAuthorizationDigest(chainID, from, recipient,
		types.StakeAuthTypeStake, value, commission, nonce,
		gasPrice, types.StakeTxCanonicalGasLimit, 8, data,
		pub.Bytes(), sig)
	if ok {
		t.Fatal("GHSA-gfjj: tampered account nonce accepted by digest helper")
	}

	// Tampered data payload must fail.
	ok, _ = VerifyStakeAuthorizationDigest(chainID, from, recipient,
		types.StakeAuthTypeStake, value, commission, nonce,
		gasPrice, types.StakeTxCanonicalGasLimit, 7,
		append(append([]byte{}, data...), 0x01),
		pub.Bytes(), sig)
	if ok {
		t.Fatal("GHSA-gfjj: tampered data accepted by digest helper")
	}
}
