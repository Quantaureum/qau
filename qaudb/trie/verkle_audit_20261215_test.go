// Quantaureum Node source, version 1.0.0.
package trie

import (
	"testing"

	"github.com/quantaureum/qau/types"
)

// Regression test for the 2026-12-15 audit finding: a Verkle proof could carry
// a sibling whose Idx equals the path child's slot. recomputeParent writes the
// path child first and then overwrites children[sib.Idx] with the sibling, so
// the proof kept the real parent hashes while substituting a forged leaf
// value in Path. The verifier now rejects any sibling at the path index.
func TestAudit_VerkleProofRejectsSiblingAtPathIndex(t *testing.T) {
	tree := NewVerkleTree(MaxTreeDepth)
	keyA := makeKey32(0x01)
	keyB := makeKey32(0x02)
	if err := tree.Put(keyA, []byte("value-a")); err != nil {
		t.Fatalf("Put keyA: %v", err)
	}
	if err := tree.Put(keyB, []byte("value-b")); err != nil {
		t.Fatalf("Put keyB: %v", err)
	}
	root := tree.Root()
	proof, err := tree.Prove(keyA)
	if err != nil {
		t.Fatalf("Prove: %v", err)
	}
	if !proof.Verify(root) {
		t.Fatal("legitimate proof rejected")
	}
	n := len(proof.Siblings)
	if n == 0 || len(proof.Path) != n+1 {
		t.Fatalf("unexpected proof shape: path=%d siblings=%d", len(proof.Path), n)
	}
	// Find the deepest internal level whose child is the leaf.
	j := -1
	depthAt := make([]int, n)
	depth := 0
	for i := 0; i < n; i++ {
		depthAt[i] = depth
		if len(proof.ExtensionStems) > i && proof.ExtensionStems[i].StemLen > 0 {
			depth += proof.ExtensionStems[i].StemLen
		} else {
			depth++
		}
	}
	for i := n - 1; i >= 0; i-- {
		if len(proof.ExtensionStems) == 0 || proof.ExtensionStems[i].StemLen == 0 {
			if i == n-1 {
				j = i
			}
			break
		}
	}
	if j < 0 {
		t.Fatalf("no leaf-parent internal level found (siblings=%d ext=%d)", n, len(proof.ExtensionStems))
	}
	pathIndex := int(keyToStem(keyA)[depthAt[j]])

	forgedValue := []byte("forged-value")
	realLeafHash := proof.Path[len(proof.Path)-1]
	forged := *proof
	forged.Value = forgedValue
	forged.InclusionLeaf = nil
	forged.Path = append([]types.Hash(nil), proof.Path...)
	forged.Path[len(forged.Path)-1] = defaultHasher.HashLeaf(keyA, forgedValue)
	forged.Siblings = make([][]SiblingWithIdx, len(proof.Siblings))
	for i := range proof.Siblings {
		forged.Siblings[i] = append([]SiblingWithIdx(nil), proof.Siblings[i]...)
	}
	forged.Siblings[j] = append(forged.Siblings[j], SiblingWithIdx{Idx: pathIndex, Hash: realLeafHash})

	if forged.Verify(root) {
		t.Fatal("forged Verkle proof with a sibling at the path index was accepted")
	}
	// Positive control: a sibling-free copy still verifies.
	legit := *proof
	legit.Siblings = make([][]SiblingWithIdx, len(proof.Siblings))
	for i := range proof.Siblings {
		legit.Siblings[i] = append([]SiblingWithIdx(nil), proof.Siblings[i]...)
	}
	if !legit.Verify(root) {
		t.Fatal("legitimate proof rejected by control copy")
	}
}
