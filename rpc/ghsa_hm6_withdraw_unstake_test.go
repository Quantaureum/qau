// Quantaureum Node source, version 1.0.0.
package rpc

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"testing"
	"time"

	"github.com/quantaureum/qau/crypto"
	"github.com/quantaureum/qau/economics"
	"github.com/quantaureum/qau/encoding"
	"github.com/quantaureum/qau/types"
)

// GHSA-75m6-p68m-v953: qau_withdrawUnstake must build the canonical
// TxTypeWithdrawUnstake transaction (staking contract recipient, zero value,
// SigningHash-bound Dilithium3 signature, current account nonce) and reject
// unauthorized or malformed requests before touching the txpool.

const ghsaHm6ChainID = uint64(1668) // newMockChainInfo

func ghsaHm6Nonce() string {
	return fmt.Sprintf("%d:%s", time.Now().Add(5*time.Minute).Unix(),
		"2b7e151628aed2a6abf7158809cf4f3c762e7160f38b4da56a784d9045190cfef")
}

func ghsaHm6CanonicalTx(kp *crypto.KeyPair, chainID, accountNonce uint64, authNonce string) *encoding.Transaction {
	to := economics.StakingContractAddress
	return &encoding.Transaction{
		Type:      encoding.TxTypeWithdrawUnstake,
		Nonce:     accountNonce,
		ChainID:   chainID,
		From:      kp.Public.Address(),
		To:        &to,
		Value:     big.NewInt(0),
		Data:      types.EncodeStakeAuthData(0, authNonce),
		GasLimit:  types.StakeTxCanonicalGasLimit,
		GasPrice:  big.NewInt(int64(types.StakeTxCanonicalGasPriceWei)),
		PublicKey: kp.Public.Bytes(),
	}
}

func ghsaHm6SignTx(t *testing.T, kp *crypto.KeyPair, tx *encoding.Transaction) []byte {
	t.Helper()
	hash, err := tx.SigningHash()
	if err != nil {
		t.Fatalf("SigningHash: %v", err)
	}
	sig, err := kp.Private.Sign(hash[:])
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	return sig
}

func ghsaHm6Params(kp *crypto.KeyPair, authNonce string, sig []byte) json.RawMessage {
	params, _ := json.Marshal([]any{
		kp.Public.Address().ToHexAddress(),
		authNonce,
		"0x" + hex.EncodeToString(sig),
		"0x" + hex.EncodeToString(kp.Public.Bytes()),
	})
	return params
}

func ghsaHm6API(state *mockStateReader, pool *captureTxPool) *API {
	api := NewAPI(state, newMockBlockReader(), pool, newMockChainInfo(), &mockAccountManager{})
	api.SetEnforceAdminAuth(false)
	api.SetStakingManager(newMockStakingManager())
	return api
}

func TestGHSAHm6_WithdrawUnstakeBuildsCanonicalTx(t *testing.T) {
	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	state := newMockStateReader()
	state.nonces[kp.Public.Address()] = 7
	pool := &captureTxPool{}
	api := ghsaHm6API(state, pool)

	authNonce := ghsaHm6Nonce()
	signedTx := ghsaHm6CanonicalTx(kp, ghsaHm6ChainID, 7, authNonce)
	sig := ghsaHm6SignTx(t, kp, signedTx)

	res, rpcErr := api.WithdrawUnstake(ctx(), ghsaHm6Params(kp, authNonce, sig))
	if rpcErr != nil {
		t.Fatalf("WithdrawUnstake returned error: %+v", rpcErr)
	}
	if len(pool.captured) != 1 {
		t.Fatalf("captured %d txs, want 1", len(pool.captured))
	}
	tx := pool.captured[0]
	if tx.Type != encoding.TxTypeWithdrawUnstake {
		t.Fatalf("tx.Type = %v, want TxTypeWithdrawUnstake", tx.Type)
	}
	if tx.To == nil || *tx.To != economics.StakingContractAddress {
		t.Fatalf("tx.To = %v, want staking contract", tx.To)
	}
	if tx.Value == nil || tx.Value.Sign() != 0 {
		t.Fatalf("tx.Value = %v, want 0", tx.Value)
	}
	if tx.Nonce != 7 {
		t.Fatalf("tx.Nonce = %d, want 7", tx.Nonce)
	}
	if tx.ChainID != ghsaHm6ChainID {
		t.Fatalf("tx.ChainID = %d, want %d", tx.ChainID, ghsaHm6ChainID)
	}
	if tx.From != kp.Public.Address() {
		t.Fatalf("tx.From = %s, want %s", tx.From.ToHexAddress(), kp.Public.Address().ToHexAddress())
	}
	if tx.GasLimit != types.StakeTxCanonicalGasLimit {
		t.Fatalf("tx.GasLimit = %d, want %d", tx.GasLimit, types.StakeTxCanonicalGasLimit)
	}
	if tx.GasPrice == nil || tx.GasPrice.Int64() != int64(types.StakeTxCanonicalGasPriceWei) {
		t.Fatalf("tx.GasPrice = %v, want %d", tx.GasPrice, types.StakeTxCanonicalGasPriceWei)
	}
	if string(tx.Data) != string(types.EncodeStakeAuthData(0, authNonce)) {
		t.Fatalf("tx.Data mismatch")
	}
	if err := encoding.VerifyTransactionAuthorization(tx); err != nil {
		t.Fatalf("VerifyTransactionAuthorization: %v", err)
	}
	result, ok := res.(map[string]any)
	if !ok || result["success"] != true {
		t.Fatalf("unexpected result: %#v", res)
	}
	if txHash, _ := result["txHash"].(string); txHash == "" {
		t.Fatalf("result txHash missing: %#v", result)
	}
}

func TestGHSAHm6_WithdrawUnstakeRejectsBadSignature(t *testing.T) {
	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	attacker, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	state := newMockStateReader()
	state.nonces[kp.Public.Address()] = 3
	pool := &captureTxPool{}
	api := ghsaHm6API(state, pool)

	authNonce := ghsaHm6Nonce()
	signedTx := ghsaHm6CanonicalTx(kp, ghsaHm6ChainID, 3, authNonce)
	sig := ghsaHm6SignTx(t, attacker, signedTx)

	_, rpcErr := api.WithdrawUnstake(ctx(), ghsaHm6Params(kp, authNonce, sig))
	if rpcErr == nil || rpcErr.Code != ErrCodeUnauthorized {
		t.Fatalf("rpcErr = %+v, want unauthorized", rpcErr)
	}
	if len(pool.captured) != 0 {
		t.Fatalf("captured %d txs, want 0", len(pool.captured))
	}
}

func TestGHSAHm6_WithdrawUnstakeRejectsWrongChainSignature(t *testing.T) {
	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	state := newMockStateReader()
	state.nonces[kp.Public.Address()] = 3
	pool := &captureTxPool{}
	api := ghsaHm6API(state, pool)

	authNonce := ghsaHm6Nonce()
	signedTx := ghsaHm6CanonicalTx(kp, ghsaHm6ChainID+1, 3, authNonce)
	sig := ghsaHm6SignTx(t, kp, signedTx)

	_, rpcErr := api.WithdrawUnstake(ctx(), ghsaHm6Params(kp, authNonce, sig))
	if rpcErr == nil || rpcErr.Code != ErrCodeUnauthorized {
		t.Fatalf("rpcErr = %+v, want unauthorized", rpcErr)
	}
	if len(pool.captured) != 0 {
		t.Fatalf("captured %d txs, want 0", len(pool.captured))
	}
}

func TestGHSAHm6_WithdrawUnstakeEnforcesAllowlist(t *testing.T) {
	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	allowed, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	state := newMockStateReader()
	state.nonces[kp.Public.Address()] = 3
	pool := &captureTxPool{}
	api := ghsaHm6API(state, pool)
	api.SetAdminAddresses([]types.Address{allowed.Public.Address()})

	authNonce := ghsaHm6Nonce()
	signedTx := ghsaHm6CanonicalTx(kp, ghsaHm6ChainID, 3, authNonce)
	sig := ghsaHm6SignTx(t, kp, signedTx)

	_, rpcErr := api.WithdrawUnstake(ctx(), ghsaHm6Params(kp, authNonce, sig))
	if rpcErr == nil || rpcErr.Code != ErrCodeUnauthorized {
		t.Fatalf("rpcErr = %+v, want unauthorized", rpcErr)
	}
	if len(pool.captured) != 0 {
		t.Fatalf("captured %d txs, want 0", len(pool.captured))
	}
}

func TestGHSAHm6_WithdrawUnstakeRejectsMalformedParams(t *testing.T) {
	pool := &captureTxPool{}
	api := ghsaHm6API(newMockStateReader(), pool)

	cases := []struct {
		name   string
		params json.RawMessage
	}{
		{name: "empty", params: json.RawMessage(`[]`)},
		{name: "missing auth", params: json.RawMessage(`["0x1111111111111111111111111111111111111111"]`)},
		{name: "bad address", params: json.RawMessage(`["not-an-address","1:abc","0x01","0x02"]`)},
		{name: "bad pubkey hex", params: json.RawMessage(`["0x1111111111111111111111111111111111111111","1:abc","0x01","zz"]`)},
		{name: "bad signature hex", params: json.RawMessage(`["0x1111111111111111111111111111111111111111","1:abc","zz","0x01"]`)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, rpcErr := api.WithdrawUnstake(ctx(), tc.params)
			if rpcErr == nil {
				t.Fatalf("expected error, got nil")
			}
			if len(pool.captured) != 0 {
				t.Fatalf("captured %d txs, want 0", len(pool.captured))
			}
		})
	}
}
