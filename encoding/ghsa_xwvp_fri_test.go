package encoding

import "testing"

// TestGHSAXwvpFRIRejectsOverfoldingAndFinalLayerMismatch pins C-14:
// a commitment cannot pin NumLayers/len(FinalValues) outside the verifier's
// configured FinalLayerSize, and the final values must match the final root.
func TestGHSAXwvpFRIRejectsOverfoldingAndFinalLayerMismatch(t *testing.T) {
	cfg := FRIConfig{DomainSize: 32, CodeRate: 4, NumQueries: 4, FinalLayerSize: 4}
	polyDegree := cfg.DomainSize / cfg.CodeRate
	coeffs := make([]GF64Element, polyDegree)
	for i := range coeffs {
		coeffs[i] = GF64Element(i + 1)
	}
	codeword := GF64ReedSolomonExtend(coeffs, cfg.DomainSize)
	commitment, layers := FRICommit(codeword, cfg)
	if commitment == nil {
		t.Fatal("FRICommit returned nil")
	}
	queries := FRIGenerateQueryIndices(commitment, cfg.NumQueries)
	proof := FRIProve(layers, queries, cfg)
	if !FRIVerify(commitment, proof, queries, cfg) {
		t.Fatal("baseline valid proof rejected")
	}

	overfolded := *commitment
	overfolded.NumLayers = 5 // 32 >> 5 = 1, mismatch with FinalLayerSize=4
	overfolded.LayerRoots = make([][32]byte, 6)
	overfolded.FinalValues = []GF64Element{1}
	if FRIVerify(&overfolded, proof, queries, cfg) {
		t.Fatal("over-folded commitment accepted")
	}

	finalMismatch := *commitment
	finalMismatch.FinalValues = append([]GF64Element(nil), commitment.FinalValues...)
	finalMismatch.FinalValues[0] ^= 1
	if FRIVerify(&finalMismatch, proof, queries, cfg) {
		t.Fatal("commitment with tampered FinalValues accepted despite final root mismatch")
	}

	// A commitment whose NumLayers no longer matches cfg.FinalLayerSize is rejected.
	wrongShape := *commitment
	wrongShape.NumLayers = 2
	wrongShape.LayerRoots = commitment.LayerRoots[:3]
	wrongShape.FinalValues = commitment.FinalValues[:4]
	if FRIVerify(&wrongShape, proof, queries, cfg) {
		t.Fatal("commitment with mismatched final layer shape accepted")
	}
}

func TestGHSAXwvpFRIDAVerifyCellRejectsSingleQueryAndMalformedShape(t *testing.T) {
	c := &FRIDACommitment{
		LayerRoots:     make([][32]byte, 3),
		FinalValues:    []GF64Element{1, 2, 3, 4},
		NumLayers:      2,
		DomainSize:     16,
		CodeRate:       4,
		NumQueries:     1,
		FinalLayerSize: 4,
	}
	proof := &FRIDACellProof{Opening: &FRIOpeningProof{
		CellIndex: 0,
		CellValue: 0,
		FRIProof:  &FRIProof{Queries: []FRIQueryProof{{Layers: make([]friLayerProof, 2)}}},
	}}
	if FRIDAVerifyCell(Cell{}, c, proof, 0) {
		t.Fatal("FRIDAVerifyCell accepted NumQueries=1 (zero random queries)")
	}
	c.NumQueries = 10
	c.FinalValues = []GF64Element{1, 2} // len != DomainSize >> NumLayers
	if FRIDAVerifyCell(Cell{}, c, proof, 0) {
		t.Fatal("FRIDAVerifyCell accepted malformed FinalValues length")
	}
}
