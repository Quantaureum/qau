package encoding

import "testing"

// R28: a commitment must not be able to shrink FinalValues below 4 (which
// skips the terminal low-degree test) or mismatch the declared layer count.
func TestR28_FRIVerifyRejectsMismatchedFinalLayerSize(t *testing.T) {
	cfg := FRIConfig{DomainSize: 32, CodeRate: 4, NumQueries: 1, FinalLayerSize: 4}
	roots := make([][32]byte, 4)
	commitment := &FRICommitment{
		LayerRoots:  roots,
		FinalValues: []GF64Element{1},
		NumLayers:   3,
		DomainSize:  32,
	}
	proof := &FRIProof{Queries: []FRIQueryProof{{Layers: make([]friLayerProof, 3)}}}
	if FRIVerify(commitment, proof, []int{0}, cfg) {
		t.Fatal("final layer smaller than 4 must be rejected")
	}

	commitment.FinalValues = []GF64Element{1, 2, 3, 4, 5}
	if FRIVerify(commitment, proof, []int{0}, cfg) {
		t.Fatal("final layer length not matching DomainSize>>NumLayers must be rejected")
	}
}
