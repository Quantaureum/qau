package quantum

import (
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	qaucrypto "github.com/quantaureum/qau/crypto"
)

func TestGHSAXwvpAggregationRejectsZeroThresholdAndDuplicateKeys(t *testing.T) {
	qsa := NewQuantumSignatureAggregator(1, 10)
	if qsa.VerifyAggregation(&AggregatedSignature{Threshold: 0, Count: 0}) {
		t.Fatal("0/0 aggregate accepted")
	}
	msg := []byte("quorum")
	kp := getTestPartyKey(2)
	sig, _ := qaucrypto.Sign(kp.priv, msg)
	agg, err := qsa.Aggregate(msg, [][]byte{sig}, [][]byte{kp.pub.Bytes()})
	if err != nil {
		t.Fatalf("Aggregate: %v", err)
	}
	agg.Threshold = 0
	if qsa.VerifyAggregation(agg) {
		t.Fatal("aggregate with threshold 0 accepted")
	}

	tss := NewThresholdSignatureScheme(3, 2)
	kp2 := getTestPartyKey(3)
	pub := kp2.pub.Bytes()
	if err := tss.AddShare(0, make([]byte, qaucrypto.Dilithium3SignatureSize), pub); err != nil {
		t.Fatalf("first AddShare: %v", err)
	}
	if err := tss.AddShare(1, make([]byte, qaucrypto.Dilithium3SignatureSize), pub); err == nil {
		t.Fatal("duplicate verification key accepted for second share")
	}
	zeroTSS := NewThresholdSignatureScheme(3, 0)
	if _, err := zeroTSS.CombineShares(msg); err == nil {
		t.Fatal("zero-threshold CombineShares succeeded")
	}
}

func TestGHSAXwvpRangeProofRejectsNilAndOutOfField(t *testing.T) {
	rps := NewRangeProofSystem(64)
	rps.SetAllowInsecureSetup(true)
	if _, err := rps.GenerateRangeProof(nil, big.NewInt(0), big.NewInt(10)); err == nil {
		t.Fatal("nil value accepted")
	}
	mod := new(big.Int).Set(ecc.BLS12_381.ScalarField())
	if _, err := rps.GenerateRangeProof(big.NewInt(1), big.NewInt(0), mod); err == nil {
		t.Fatal("upper bound == scalar field modulus accepted")
	}
	if rps.VerifyRangeProof(&RangeProof{Commitment: []byte{1}}) {
		t.Fatal("proof with nil bounds accepted")
	}
	bigField := new(big.Int).Add(mod, big.NewInt(1)).Bytes()
	if rps.VerifyRangeProof(&RangeProof{Commitment: bigField, LowerBound: big.NewInt(0), UpperBound: big.NewInt(1)}) {
		t.Fatal("proof with out-of-field commitment accepted")
	}
}
