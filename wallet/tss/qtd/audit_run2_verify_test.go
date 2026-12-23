// Quantaureum Node source, version 1.0.0.
package qtd

import (
	"encoding/binary"
	"testing"
)

func TestAuditRun2VerificationVectorCoversWholeShare(t *testing.T) {
	threshold := 2 // old code emitted only 2 entries (8 bytes of coverage)
	s1 := make([]byte, 128)
	for i := 0; i < len(s1); i += 4 {
		binary.LittleEndian.PutUint32(s1[i:], uint32(100+i))
	}
	s2 := append([]byte(nil), s1...)
	t0 := append([]byte(nil), s1...)
	v1, err := generateVerificationVector(s1, threshold)
	if err != nil {
		t.Fatal(err)
	}
	v2, err := generateVerificationVector(s2, threshold)
	if err != nil {
		t.Fatal(err)
	}
	v0, err := generateVerificationVector(t0, threshold)
	if err != nil {
		t.Fatal(err)
	}
	if len(v1) != pedersenVectorLen(len(s1)) {
		t.Fatalf("vector length %d, want %d", len(v1), pedersenVectorLen(len(s1)))
	}
	share := &QTDShare{
		ParticipantID: 1, Rho: make([]byte, 32),
		S1ShareBytes: s1, S2ShareBytes: s2, T0ShareBytes: t0,
		VVector: v1, VVectorS2: v2, VVectorT0: v0,
	}
	if err := VerifyShare(share, [][][]byte{v1}, 1); err != nil {
		t.Fatalf("baseline valid share rejected: %v", err)
	}
	// Tamper a word far beyond the first threshold*4 bytes.
	tampered := *share
	tampered.S1ShareBytes = append([]byte(nil), s1...)
	binary.LittleEndian.PutUint32(tampered.S1ShareBytes[64:], 0x12345678)
	if err := VerifyShare(&tampered, [][][]byte{v1}, 1); err == nil {
		t.Fatal("tampered tail beyond old threshold coverage was accepted")
	}
}
