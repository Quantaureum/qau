package encoding

import "testing"

func TestGHSAXwvpMerkleProofRequiresExactDepth(t *testing.T) {
	leaves := make([][32]byte, 8)
	for i := range leaves {
		leaves[i][0] = byte(i)
	}
	tree := buildMerkleTree(leaves)
	root := tree[0]
	proof := generateMerkleProof(tree, 3, 8)
	if !verifyMerkleProof(root, leaves[3], 3, 8, proof) {
		t.Fatal("valid proof rejected")
	}
	if verifyMerkleProof(root, leaves[3], 3, 8, proof[:len(proof)-1]) {
		t.Fatal("truncated proof accepted")
	}
	extra := append(append([][]byte{}, proof...), make([]byte, 32))
	if verifyMerkleProof(root, leaves[3], 3, 8, extra) {
		t.Fatal("proof with extra sibling accepted")
	}
}
