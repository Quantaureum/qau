// Quantaureum Node source, version 1.0.0.
package dilithium3v1

import "testing"

func TestAuditRun2Threshold5MissingResponseUsesFullMask(t *testing.T) {
	signer := &signingExecutorSigner{
		identities:      []uint32{11, 12, 13, 14, 15},
		fullMask:        0x1F,
		commitsSeen:     0x1F,
		revealsSeen:     0x1F,
		acceptancesSeen: 0x1F,
		partsSeen:       0x0F, // first four of five response parts arrived
	}
	kind, sender, missing := signer.missingLocked()
	if !missing {
		t.Fatal("threshold-5 signer with 4/5 responses reported no missing input")
	}
	if kind != SigningExecutorKindResponse || sender != 15 {
		t.Fatalf("got kind=%v sender=%v, want response from participant 15", kind, sender)
	}
}
