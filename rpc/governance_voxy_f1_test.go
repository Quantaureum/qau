// Quantaureum Node source, version 1.0.0.
// Package rpc — VOXY-F1 regression test.
//
// Verifies that the qau_createProposal RPC handler stores a SERVER-computed
// quorum denominator: a client that signs and submits totalVotePower=1 must
// not get a proposal whose snapshot denominator is 1 when the node has a
// total-stake querier wired (production nodes always do).
package rpc

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"testing"
	"time"

	"github.com/quantaureum/qau/crypto"
	"github.com/quantaureum/qau/economics"
	"github.com/quantaureum/qau/types"
)

// voxyF1MockTotalStakeQuerier mirrors the economics-side mock: it satisfies
// StakeQuerier, StakeSnapshotQuerier and TotalStakeQuerier.
type voxyF1MockTotalStakeQuerier struct {
	proposerStake *big.Int
	totalStake    *big.Int
}

func (m *voxyF1MockTotalStakeQuerier) GetStakeAmount(addr types.Address) (*big.Int, error) {
	return new(big.Int).Set(m.proposerStake), nil
}

func (m *voxyF1MockTotalStakeQuerier) GetStakeAmountAtHeight(addr types.Address, height uint64) (*big.Int, error) {
	return new(big.Int).Set(m.proposerStake), nil
}

func (m *voxyF1MockTotalStakeQuerier) GetTotalStaked() (*big.Int, error) {
	return new(big.Int).Set(m.totalStake), nil
}

// TestCreateProposalRPCIgnoresClientTotalVotePower is the RPC-layer
// regression test for VOXY-F1: the signed request may claim any
// totalVotePower, but the stored proposal must carry the server-computed
// on-chain aggregate as its snapshot denominator.
func TestCreateProposalRPCIgnoresClientTotalVotePower(t *testing.T) {
	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	proposerHex := kp.Public.Address().ToHexAddress()

	const (
		chainID        = uint64(1668)
		title          = "VOXY-F1 RPC forged denominator"
		description    = "client submits totalVotePower=1"
		totalVotePower = "1"
		nonce          = "1"
	)
	deadline := fmt.Sprintf("%d", time.Now().Add(5*time.Minute).Unix())
	deposit := new(big.Int).Mul(big.NewInt(100), big.NewInt(1e18))
	changes := []economics.ParameterChange{{Parameter: "param", NewValue: "value"}}

	changesJSON, err := json.Marshal(changes)
	if err != nil {
		t.Fatalf("marshal changes: %v", err)
	}
	authParams := economics.CanonicalAuthParams(
		proposerHex, fmt.Sprintf("%d", uint8(economics.ProposalTypeParameter)), title, description,
		deposit.String(), totalVotePower, string(changesJSON))
	message := []byte(fmt.Sprintf("QAU-%s|%d|%s|%s|%s|%s",
		economics.GovernanceProposalSignatureMethod, chainID, proposerHex, nonce, deadline, authParams))
	signature, err := kp.Private.Sign(message)
	if err != nil {
		t.Fatalf("sign proposal message: %v", err)
	}

	gm := economics.NewGovernanceManager(nil)
	defer gm.Close()
	serverTotal := new(big.Int).Mul(big.NewInt(1_000_000), big.NewInt(1e18))
	sq := &voxyF1MockTotalStakeQuerier{
		proposerStake: new(big.Int).Mul(big.NewInt(200), big.NewInt(1e18)),
		totalStake:    serverTotal,
	}
	gm.SetStakeQuerier(sq)
	gm.SetTotalStakeQuerier(sq)

	api := NewGovernanceAPI(gm, nil)
	api.SetChainID(chainID)

	request := map[string]any{
		"proposer":       proposerHex,
		"type":           uint8(economics.ProposalTypeParameter),
		"title":          title,
		"description":    description,
		"changes":        changes,
		"deposit":        deposit.String(),
		"totalVotePower": totalVotePower,
		"nonce":          nonce,
		"deadline":       deadline,
		"signature":      hex.EncodeToString(signature),
		"publicKey":      hex.EncodeToString(kp.Public.Bytes()),
	}
	raw, err := json.Marshal(request)
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}

	result, rerr := api.CreateProposal(context.Background(), raw)
	if rerr != nil {
		t.Fatalf("CreateProposal RPC failed: %v", rerr)
	}

	created, ok := result.(map[string]any)
	if !ok {
		t.Fatalf("unexpected result type %T", result)
	}
	id, ok := created["id"].(uint64)
	if !ok {
		t.Fatalf("proposal id missing from response: %v", created)
	}

	stored, err := gm.GetProposal(id)
	if err != nil {
		t.Fatalf("GetProposal: %v", err)
	}
	if stored.SnapshotTotalVotePower == nil {
		t.Fatal("VOXY-F1 REGRESSION: proposal stored with nil snapshot denominator")
	}
	if stored.SnapshotTotalVotePower.Cmp(serverTotal) != 0 {
		t.Fatalf("VOXY-F1 REGRESSION: snapshot denominator = %s, want server aggregate %s (client totalVotePower must be ignored)",
			stored.SnapshotTotalVotePower.String(), serverTotal.String())
	}
}
