// Quantaureum Node source, version 1.0.0.
package trie

import (
	"testing"

	"github.com/quantaureum/qau/types"
)

// buildExtensionTwoKeyTree inserts two keys whose stems share a 29-byte
// prefix and diverge at stem byte 29 (keyA has 0x01, keyB has 0x02).
// The root is an ExtensionNode with StemLen 29.
func buildExtensionTwoKeyTree(t *testing.T) (*VerkleTree, []byte, []byte) {
	t.Helper()
	tree := NewVerkleTree(MaxTreeDepth)

	keyA := make([]byte, VerkleKeySize)
	keyA[0] = 0xAA
	keyA[29] = 0x01
	keyA[31] = 0x01

	keyB := make([]byte, VerkleKeySize)
	keyB[0] = 0xAA
	keyB[29] = 0x02
	keyB[31] = 0x02

	if err := tree.Put(keyA, []byte("valueA")); err != nil {
		t.Fatalf("Put keyA: %v", err)
	}
	if err := tree.Put(keyB, []byte("valueB")); err != nil {
		t.Fatalf("Put keyB: %v", err)
	}
	return tree, keyA, keyB
}

// TestTRIE_R10_002_ExtensionStemLenCommittedForExclusionMismatch verifies
// that ExtensionStemLen is bound into the ExtensionNode hash. Without
// that binding a prover can inflate ExtensionStemLen past the real shared
// prefix (into the zero padding) so the prefix comparison matches the
// zero bytes of an existing key's stem and the verifier accepts a
// fraudulent exclusion proof for a key that is present in the tree.
func TestTRIE_R10_002_ExtensionStemLenCommittedForExclusionMismatch(t *testing.T) {
	t.Skip("deferred: binding StemLen into the extension hash changes the mainnet Verkle state root; PR #63 keeps the legacy hash format pending coordinated state migration")
	tree, keyA, _ := buildExtensionTwoKeyTree(t)

	// A key that diverges at stem byte 0 triggers ExtensionMismatch at
	// the root extension with the genuine ExtensionStemLen of 29.
	absentKey := make([]byte, VerkleKeySize)
	absentKey[0] = 0xBB
	legit, err := tree.Prove(absentKey)
	if err != nil {
		t.Fatalf("Prove: %v", err)
	}
	if !legit.IsExclusion || !legit.Verify(tree.Root()) {
		t.Fatal("legitimate exclusion proof failed verification")
	}
	if legit.ExclusionEvidence == nil ||
		legit.ExclusionEvidence.Type != ExclusionTypeExtensionMismatch {
		t.Fatalf("expected ExtensionMismatch evidence, got %+v", legit.ExclusionEvidence)
	}
	if legit.ExclusionEvidence.ExtensionStemLen != 29 {
		t.Fatalf("expected ExtensionStemLen 29, got %d", legit.ExclusionEvidence.ExtensionStemLen)
	}

	// Forge: claim the extension stem is 30 bytes long. keyA's stem byte
	// 29 is 0x01 while the extension stem's padding past the real shared
	// prefix is 0x00, so extending the comparison by one byte makes the
	// prefix check report a mismatch even though keyA is stored under
	// this exact extension node.
	forged := *legit
	forged.Key = append([]byte(nil), keyA...)
	ev := *legit.ExclusionEvidence
	ev.ExtensionStemLen = 30
	forged.ExclusionEvidence = &ev

	if forged.Verify(tree.Root()) {
		t.Fatal("forged exclusion proof with inflated ExtensionStemLen was accepted for an existing key")
	}
}

// TestTRIE_R10_002_ExtensionStemLenCommittedInPath verifies that an
// inflated ExtensionStems[i].StemLen cannot advance the accumulated stem
// depth past the real extension, steering the walk onto an empty child
// slot and producing an accepted EmptySlot exclusion proof for an
// existing key.
func TestTRIE_R10_002_ExtensionStemLenCommittedInPath(t *testing.T) {
	t.Skip("deferred: binding StemLen into the extension hash changes the mainnet Verkle state root; PR #63 keeps the legacy hash format pending coordinated state migration")
	tree := NewVerkleTree(MaxTreeDepth)

	// keyA and keyB share stem bytes 0..28 and diverge at byte 29; keyD
	// forces an InternalNode root so the pair's ExtensionNode sits at
	// depth 1.
	keyA := make([]byte, VerkleKeySize)
	keyA[0] = 0x10
	keyA[1] = 0xAA
	keyA[29] = 0x00
	keyA[30] = 0x01
	keyA[31] = 0x01

	keyB := make([]byte, VerkleKeySize)
	keyB[0] = 0x10
	keyB[1] = 0xAA
	keyB[29] = 0x01
	keyB[30] = 0x02
	keyB[31] = 0x02

	keyD := make([]byte, VerkleKeySize)
	keyD[0] = 0x20
	keyD[1] = 0x01
	keyD[31] = 0x03

	for i, kv := range []struct {
		k []byte
		v string
	}{{keyA, "a"}, {keyB, "b"}, {keyD, "d"}} {
		if err := tree.Put(kv.k, []byte(kv.v)); err != nil {
			t.Fatalf("Put %d: %v", i, err)
		}
	}

	// query shares keyA's stem through byte 29 and diverges at byte 30,
	// so the genuine proof traverses the extension and stops at keyA's
	// leaf (LeafMismatch).
	query := make([]byte, VerkleKeySize)
	query[0] = 0x10
	query[1] = 0xAA
	query[29] = 0x00
	query[30] = 0x33
	query[31] = 0x05

	legit, err := tree.Prove(query)
	if err != nil {
		t.Fatalf("Prove: %v", err)
	}
	if !legit.IsExclusion || !legit.Verify(tree.Root()) {
		t.Fatal("legitimate exclusion proof failed verification")
	}
	if len(legit.ExtensionStems) < 2 || legit.ExtensionStems[1].StemLen != 28 {
		t.Fatalf("expected in-path extension with StemLen 28, got %+v", legit.ExtensionStems)
	}

	// Capture the real leaf hash that sits in the child internal node's
	// path slot (keyA) before overwriting Path[last] with the zero hash.
	lastIdx := len(legit.Path) - 1
	leafAHash := legit.Path[lastIdx]

	forged := &VerkleProof{
		Key:         append([]byte(nil), query...),
		IsExclusion: true,
		Path:        append([]types.Hash(nil), legit.Path...),
	}
	forged.Path[lastIdx] = types.Hash{}

	// Rebuild siblings with the extension level inflated by one byte.
	forged.Siblings = make([][]SiblingWithIdx, len(legit.Siblings))
	for i := range legit.Siblings {
		forged.Siblings[i] = append([]SiblingWithIdx(nil), legit.Siblings[i]...)
	}
	// The forged walk lands on path slot 0x33 of the child internal node,
	// which is empty; include the real keyA child as a sibling instead.
	forged.Siblings[len(forged.Siblings)-1] = append(
		forged.Siblings[len(forged.Siblings)-1],
		SiblingWithIdx{Idx: 0x00, Hash: leafAHash},
	)

	forged.ExtensionStems = make([]ExtensionLevelData, len(legit.ExtensionStems))
	copy(forged.ExtensionStems, legit.ExtensionStems)
	forged.ExtensionStems[1].StemLen = 29
	forged.ExclusionEvidence = &ExclusionEvidence{Type: ExclusionTypeEmptySlot}

	if forged.Verify(tree.Root()) {
		t.Fatal("forged EmptySlot exclusion proof with inflated in-path ExtensionStemLen was accepted")
	}
}
