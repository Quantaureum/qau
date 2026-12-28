package encoding

import "testing"

// R31: FRIDAVerifyCell must not accept a commitment-declared NumQueries below
// the production floor.
func TestR31_FRIDAVerifyCellRejectsLowNumQueries(t *testing.T) {
	cfg := FRIConfig{DomainSize: 16, CodeRate: 4, NumQueries: 40, FinalLayerSize: 4}
	blob := newFRIDATestBlob(8)
	blobData, err := FRIDACommitBlob(blob, cfg)
	if err != nil {
		t.Fatalf("FRIDACommitBlob failed: %v", err)
	}
	proofs, err := FRIDAGenerateAllCellProofs(blobData)
	if err != nil {
		t.Fatalf("FRIDAGenerateAllCellProofs failed: %v", err)
	}
	bad := *blobData.Commitment
	bad.NumQueries = 1
	cell, err := FRIDAGetCellValue(blobData, 0)
	if err != nil {
		t.Fatalf("FRIDAGetCellValue failed: %v", err)
	}
	if FRIDAVerifyCell(cell, &bad, proofs[0], 0) {
		t.Fatal("commitment with NumQueries=1 must be rejected")
	}
}
