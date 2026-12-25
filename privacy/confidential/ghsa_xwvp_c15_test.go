package confidential

import (
	"encoding/json"
	"math/big"
	"strings"
	"testing"

	"github.com/quantaureum/qau/types"
)

func TestGHSAXwvpConfidentialRequiresBoundNullifier(t *testing.T) {
	cm := newTestConfidentialManager()
	receiverKemPub, _ := generateKemKeyPair(t)
	senderKemPub, _ := generateKemKeyPair(t)
	tx, err := cm.CreateConfidentialTx(
		[]*big.Int{big.NewInt(10000)}, []*big.Int{big.NewInt(9900)},
		[][]byte{receiverKemPub}, senderKemPub, big.NewInt(100),
	)
	if err != nil {
		t.Fatalf("CreateConfidentialTx: %v", err)
	}
	if tx.NullifierProof == nil {
		t.Fatal("fixture missing nullifier proof")
	}

	noProof := *tx
	noProof.NullifierProof = nil
	if err := cm.VerifyConfidentialTx(&noProof); err == nil {
		t.Fatal("transaction with outputs and no nullifier proof accepted")
	}

	tamperedHash := *tx
	tamperedHash.TxHash[0] ^= 0xff
	if err := cm.VerifyConfidentialTx(&tamperedHash); err == nil {
		t.Fatal("transaction with mismatched TxHash accepted")
	}

	badDomain := *tx.NullifierProof
	badDomain.DomainSeparator = []byte("attacker-domain")
	if err := cm.VerifyNullifierProof(&badDomain); err == nil {
		t.Fatal("nullifier proof with attacker domain accepted")
	}

	// Blinding factors must not leak through JSON serialization.
	raw, err := json.Marshal(tx)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if strings.Contains(string(raw), `"Blinding"`) || strings.Contains(string(raw), `"FeeBlinding"`) {
		t.Fatalf("secret blinding field leaked in JSON: %s", raw)
	}
}

func TestGHSAXwvpMembershipProofRequiresAuthoritativeRoot(t *testing.T) {
	n := types.Hash{0xaa}
	root := types.Hash{0xbb}
	proof := GenerateNullifierMembershipProof(n, root, []types.Hash{{0xcc}}, 0)
	wrongRoot := types.Hash{0xdd}
	if VerifyNullifierMembershipProof(proof) {
		t.Fatal("membership proof accepted without caller-supplied root")
	}
	if VerifyNullifierMembershipProof(proof, wrongRoot) {
		t.Fatal("membership proof accepted against wrong root")
	}
}
