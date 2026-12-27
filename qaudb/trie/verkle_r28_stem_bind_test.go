package trie

import "testing"

// R28: an inclusion proof for a suffix-indexed leaf must bind the query key's
// 31-byte stem, not only the final suffix byte.
func TestR28_VerkleInclusionSuffixProofBindsStem(t *testing.T) {
	tree := NewVerkleTree(MaxTreeDepth)
	keyA := make([]byte, VerkleKeySize)
	keyA[0] = 0xAA
	keyA[31] = 0x01
	if err := tree.Put(keyA, []byte("valueA")); err != nil {
		t.Fatalf("Put keyA: %v", err)
	}
	keyB := make([]byte, VerkleKeySize)
	keyB[0] = 0xAA
	keyB[31] = 0x02
	if err := tree.Put(keyB, []byte("valueB")); err != nil {
		t.Fatalf("Put keyB: %v", err)
	}

	proof, err := tree.Prove(keyA)
	if err != nil {
		t.Fatalf("Prove: %v", err)
	}
	if !proof.Verify(tree.Root()) {
		t.Fatal("legitimate inclusion proof must verify")
	}

	forged := *proof
	forged.Key = make([]byte, VerkleKeySize)
	forged.Key[0] = 0xCC
	forged.Key[31] = 0x01
	if forged.Verify(tree.Root()) {
		t.Fatal("forged inclusion proof with a different stem but matching suffix must be rejected")
	}
}
