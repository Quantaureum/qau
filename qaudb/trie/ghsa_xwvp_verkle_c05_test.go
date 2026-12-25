package trie

import (
	"bytes"
	"testing"

	"github.com/quantaureum/qau/types"
)

// Note: leaf/extension hash-format changes are intentionally NOT enabled in
// this deployment build because they alter the canonical Verkle state root
// and require a coordinated state migration. Structural stem-boundary checks
// remain enforced below.

func TestGHSAXwvpExclusionRejectsOverlongExtensionAndForeignStemSuffix(t *testing.T) {
	key := make([]byte, VerkleKeySize)
	key[0] = 0x01
	ev := &ExclusionEvidence{
		Type:             ExclusionTypeExtensionMismatch,
		ExtensionStemLen: StemSize + 1,
		ExtensionChild:   types.Hash{0x02},
	}
	hash := defaultHasher.HashExtension(ev.ExtensionStem, ev.ExtensionChild)
	p := &VerkleProof{Key: key, Path: []types.Hash{hash}, ExclusionEvidence: ev}
	if p.verifyExclusionEvidence(0) {
		t.Fatal("overlong extension stem accepted as exclusion evidence")
	}

	// Leaf holding a suffix value under stem A must not make a different
	// stem B (same suffix byte) appear present.
	stemA := make([]byte, VerkleKeySize)
	stemA[0] = 0xaa
	leaf := NewLeafNode(append(append([]byte{}, stemA[:StemSize]...), 0x00), []byte("primary"))
	leaf.SuffixValues = map[byte][]byte{0x07: []byte("v")}
	leaf.recomputeHash()
	stemB := make([]byte, VerkleKeySize)
	stemB[0] = 0xbb
	stemB[StemSize] = 0x07
	evLeaf := &ExclusionEvidence{
		Type:        ExclusionTypeLeafMismatch,
		EncodedLeaf: leaf.Encode(),
	}
	proof := &VerkleProof{
		Key:               stemB,
		Path:              []types.Hash{leaf.Hash()},
		ExclusionEvidence: evLeaf,
	}
	if !proof.verifyExclusionEvidence(0) {
		t.Fatal("exclusion for a different stem was rejected solely due to matching suffix byte")
	}
	if !bytes.Equal(leaf.SuffixValues[0x07], []byte("v")) {
		t.Fatal("test fixture mutated")
	}
}
