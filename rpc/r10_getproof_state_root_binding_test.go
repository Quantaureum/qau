// Quantaureum Node source, version 1.0.0.
package rpc

import (
	"math/big"
	"testing"

	"github.com/quantaureum/qau/qaudb/trie"
	"github.com/quantaureum/qau/types"
)

// r10GetProofStateReader is a StateReader that always answers ProveAccount
// with a non-nil proof against the live state root — mirroring the
// production stateReaderAdapter, which reads the head StateDB regardless of
// the block height requested by eth_getProof.
type r10GetProofStateReader struct {
	liveRoot types.Hash
	proof    *trie.VerkleProof
}

func (s *r10GetProofStateReader) GetBalance(addr types.Address) *big.Int { return big.NewInt(0) }
func (s *r10GetProofStateReader) GetNonce(addr types.Address) uint64     { return 0 }
func (s *r10GetProofStateReader) GetCode(addr types.Address) []byte      { return nil }
func (s *r10GetProofStateReader) GetState(addr types.Address, key types.Hash) types.Hash {
	return types.Hash{}
}
func (s *r10GetProofStateReader) IterateAccounts(fn func(addr types.Address, code []byte, balance *big.Int) bool) {
}
func (s *r10GetProofStateReader) StateRoot() types.Hash { return s.liveRoot }
func (s *r10GetProofStateReader) ProveAccount(addr types.Address) (*trie.VerkleProof, error) {
	if s.proof == nil {
		s.proof = &trie.VerkleProof{
			Key:   addr[:],
			Value: []byte{0x01},
			Path:  []types.Hash{s.liveRoot},
		}
	}
	return s.proof, nil
}
func (s *r10GetProofStateReader) ProveStorage(addr types.Address, key types.Hash) (*trie.VerkleProof, error) {
	return s.ProveAccount(addr)
}

// r10GetProofBlockReader serves the live root at height 5, a different
// historical root at height 10, and not-found for unresolved heights.
type r10GetProofBlockReader struct {
	liveRoot types.Hash
}

func (br *r10GetProofBlockReader) GetBlockByHash(hash types.Hash) (any, error) {
	return nil, errBlockNotFound()
}
func (br *r10GetProofBlockReader) GetBlockByHeight(height uint64) (any, error) {
	switch height {
	case 5:
		return &BlockResponse{StateRoot: "0x" + br.liveRoot.String()}, nil
	case 10:
		return &BlockResponse{StateRoot: "0x" + types.Hash{0xBB, 0x66, 0x11, 0x11}.String()}, nil
	default:
		return nil, errBlockNotFound()
	}
}
func (br *r10GetProofBlockReader) GetLatestHeight() uint64 { return 5 }
func (br *r10GetProofBlockReader) GetTransaction(hash types.Hash) (any, error) {
	return nil, errBlockNotFound()
}
func (br *r10GetProofBlockReader) GetTransactionReceipt(hash types.Hash) (any, error) {
	return nil, errBlockNotFound()
}
func (br *r10GetProofBlockReader) GetBlockByHeightRange(from, to uint64) ([]any, error) {
	return nil, errBlockNotFound()
}
func (br *r10GetProofBlockReader) GetGasLimit() uint64 { return 30_000_000 }

// TestR10_GetProof_UnverifiedUnlessRootMatchesLiveState verifies that
// Unverified=false is only reported when the returned proof is actually
// bound to the returned StateRoot. ProveAccount always proves against the
// live StateDB, so a historical block height (or an unresolvable height)
// must report Unverified=true even though a non-nil proof was produced.
func TestR10_GetProof_UnverifiedUnlessRootMatchesLiveState(t *testing.T) {
	liveRoot := types.Hash{0xAA, 0x55, 0x00, 0x00}
	sr := &r10GetProofStateReader{liveRoot: liveRoot}
	br := &r10GetProofBlockReader{liveRoot: liveRoot}
	api := NewProofAPI(br, sr)
	addr := "0x1234567890abcdef1234567890abcdef12345678"

	cases := []struct {
		name       string
		blockNum   string
		wantUnver  bool
		wantRootSt string
	}{
		{
			name:       "latest_matches_live_root",
			blockNum:   "latest",
			wantUnver:  false,
			wantRootSt: "0x" + liveRoot.String(),
		},
		{
			name:       "current_height_matches_live_root",
			blockNum:   "5",
			wantUnver:  false,
			wantRootSt: "0x" + liveRoot.String(),
		},
		{
			name:       "historical_height_root_differs",
			blockNum:   "10",
			wantUnver:  true,
			wantRootSt: "0x" + types.Hash{0xBB, 0x66, 0x11, 0x11}.String(),
		},
		{
			name:       "unresolvable_height_empty_root",
			blockNum:   "999",
			wantUnver:  true,
			wantRootSt: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := api.GetProof(addr, nil, tc.blockNum)
			if err != nil {
				t.Fatalf("GetProof: %v", err)
			}
			if res == nil {
				t.Fatal("GetProof returned nil result")
			}
			if res.StateRoot != tc.wantRootSt {
				t.Fatalf("StateRoot = %q, want %q", res.StateRoot, tc.wantRootSt)
			}
			if res.Unverified != tc.wantUnver {
				t.Fatalf("Unverified = %v, want %v for block %q (StateRoot=%q)",
					res.Unverified, tc.wantUnver, tc.blockNum, res.StateRoot)
			}
		})
	}
}
