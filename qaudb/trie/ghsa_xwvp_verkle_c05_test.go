package trie

import (
	"bytes"
	"testing"

	"github.com/quantaureum/qau/types"
)

func TestGHSAXwvpLeafHashLengthFraming(t *testing.T) {
	a := NewLeafNode([]byte("a"), []byte("bc"))
	b := NewLeafNode([]byte("ab"), []byte("c"))
	if a.Hash() == b.Hash() {
		t.Fatal("leaf hash collides under Key/Value re-partitioning")
	}
	// Primary vs suffix value re-partitioning must also collide only under
	// the old unprefixed concatenation.
	c := NewLeafNode([]byte("k"), []byte("value"))
	c.SuffixValues = map[byte][]byte{0x01: []byte("x")}
	c.recomputeHash()
	d := NewLeafNode([]byte("k"), []byte("value\x01x"))
	if c.Hash() == d.Hash() {
		t.Fatal("leaf hash collides between SuffixValues and Value contents")
	}
}

func TestGHSAXwvpExtensionHashBindsStemLen(t *testing.T) {
	var stem [StemSize]byte
	stem[0] = 0x42
	child := types.Hash{0x01}
	h := &sha3Hasher{}
	if h.HashExtension(stem, 5, child) == h.HashExtension(stem, 6, child) {
		t.Fatal("extension hash ignores StemLen")
	}
}

func TestGHSAXwvpExclusionRejectsOverlongExtensionAndForeignStemSuffix(t *testing.T) {
	key := make([]byte, VerkleKeySize)
	key[0] = 0x01
	ev := &ExclusionEvidence{
		Type:             ExclusionTypeExtensionMismatch,
		ExtensionStemLen: StemSize + 1,
		ExtensionChild:   types.Hash{0x02},
	}
	hash := defaultHasher.HashExtension(ev.ExtensionStem, ev.ExtensionStemLen, ev.ExtensionChild)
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
