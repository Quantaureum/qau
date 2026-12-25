package core

import (
	"strings"
	"testing"

	"github.com/quantaureum/qau/crypto"
	"github.com/quantaureum/qau/types"
)

type ghsaXwvpThresholdRoster struct {
	rosters    map[types.Address][][]byte
	thresholds map[types.Address]int
}

func (s *ghsaXwvpThresholdRoster) GetSignerRoster(addr types.Address) ([][]byte, error) {
	return s.rosters[addr], nil
}

func (s *ghsaXwvpThresholdRoster) GetSignerThreshold(addr types.Address) (int, error) {
	return s.thresholds[addr], nil
}

func TestGHSAXwvpMultiSigDowngradedThresholdRejected(t *testing.T) {
	chainID := uint64(1668)
	v := NewBlockValidator(chainID, 30_000_000)
	v.SetSigningVerifier(crypto.NewSigningVerifier())

	const M = 5
	signers := make([]*crypto.PrivateKey, M)
	roster := make([][]byte, M)
	walletAddr := types.Address{0x77, 0x01}
	for i := 0; i < M; i++ {
		kp, err := crypto.GenerateKeyPair()
		if err != nil {
			t.Fatalf("GenerateKeyPair: %v", err)
		}
		signers[i] = kp.Private
		pub, err := signers[i].PublicKeySafe()
		if err != nil {
			t.Fatalf("PublicKeySafe: %v", err)
		}
		roster[i] = pub.Bytes()
	}
	v.SetMultiSigRosterProvider(&ghsaXwvpThresholdRoster{
		rosters:    map[types.Address][][]byte{walletAddr: roster},
		thresholds: map[types.Address]int{walletAddr: 3},
	})

	// Valid 1-of-5 signatures over a tx claiming threshold=1: the wallet's
	// authoritative threshold is 3, so block validation must reject it.
	tx := r1P0_02_makeMultiSigTx(t, chainID, walletAddr, signers, 1)
	// r1P0_02 helper sets MultiSigRequiredSigs to 1 and signs validly.
	if tx.MultiSigRequiredSigs != 1 {
		t.Fatalf("fixture threshold=%d, want 1", tx.MultiSigRequiredSigs)
	}
	err := v.validateTransactions(r1P0_02_newBlock(chainID, tx))
	if err == nil || !strings.Contains(err.Error(), "authoritative wallet threshold") {
		t.Fatalf("downgraded MultiSig threshold err = %v, want authoritative wallet threshold error", err)
	}
}
