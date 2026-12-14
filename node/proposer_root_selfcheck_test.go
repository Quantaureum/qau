// R136-PROPOSER-ROOT-SELF-CHECK regression tests.
//
// Defect class (epoch-7110 proposer divergence, validator 607c2d...): a
// producer whose local state has diverged from the chain lineage stamps its
// own root into every block it proposes. For an EMPTY NON-BOUNDARY block the
// state transition is identity, so a stamped root that differs from the
// parent header's root is local, self-evident proof of divergence — the
// legacy code stamped and signed it anyway, pushing ~48k unreproducible
// headers into the immutable chain (225095 81c3fbed... → 225122 ee3b32a5...,
// wedging every strict replayer).
//
// The fixtures simulate the diverged producer exactly the way the divergence
// reports describe it: a build-copy state whose committed root carries a
// balance delta (a missing/extra epoch-boundary reward credit) relative to
// the parent header's root, proposed as an empty non-boundary block.
package node

import (
	"math/big"
	"testing"

	"github.com/quantaureum/qau/encoding"
	"github.com/quantaureum/qau/qaudb/db"
	"github.com/quantaureum/qau/qaudb/state"
	"github.com/quantaureum/qau/types"
)

// r98DivergentFixture builds the parent-header/build-state pair with a
// DIVERGENT build copy: the parent lineage carries the epoch-boundary reward
// credit, the build state is missing it (only dust remains — the R120
// replay-gap measurement shape), so its committed root differs from the
// parent header's root. Both roots are real (non-zero-empty-trie) and
// distinct.
func r98DivergentFixture(t *testing.T) (buildSDB *state.StateDB, parentBlock *encoding.Block, parentRoot, buildRoot types.Hash) {
	t.Helper()
	// Canonical lineage: the epoch-7110-style boundary reward credited
	// (27.125e18 wei = the per-validator epoch reward scale in the fleet's
	// own incident records).
	parentSDB := state.NewStateDB(db.NewMemDB())
	parentSDB.SetBalance(types.Address{0x11}, new(big.Int).Mul(big.NewInt(27125), big.NewInt(1_000_000_000_000_000)))
	parentRoot, err := parentSDB.CommitWithBlock(10)
	if err != nil {
		t.Fatalf("parent baseline commit failed: %v", err)
	}

	buildSDB = state.NewStateDB(db.NewMemDB())
	// The 607c2d signature: the local state missed the boundary reward —
	// 1 wei of dust where the lineage carries the credited reward.
	buildSDB.SetBalance(types.Address{0x11}, big.NewInt(1))
	buildRoot, err = buildSDB.CommitWithBlock(10)
	if err != nil {
		t.Fatalf("build baseline commit failed: %v", err)
	}
	if buildRoot == parentRoot || buildRoot == (types.Hash{}) || parentRoot == (types.Hash{}) {
		t.Fatalf("fixture broken: roots must be real and distinct (parent %x, build %x)",
			parentRoot[:8], buildRoot[:8])
	}

	parentBlock = &encoding.Block{Header: &encoding.BlockHeader{
		Height:    10,
		Slot:      36,
		StateRoot: parentRoot,
		BaseFee:   big.NewInt(1_000_000_000),
	}}
	return buildSDB, parentBlock, parentRoot, buildRoot
}

func r98TestProducer(stateTrust *stateTrust) *BlockProducer {
	return &BlockProducer{
		node: &Node{
			config:     &Config{Name: "r98-selfcheck-test", MaxGasLimit: 30_000_000},
			chainID:    1337,
			stateTrust: stateTrust,
			// GHSA-4377-rcmf-fqfj fix note: required now that the
			// tx-carrying fixture below actually executes its transfer — the
			// executed-tx receipt cache write in buildBlock assumes the map
			// every production Node initializes (node.go NewNode).
			receiptCache: make(map[types.Hash]uint64),
		},
		validatorAddr: types.Address{0x77},
	}
}

// TestR136_ProducerRefusesDivergentEmptyBlockWhenArmed pins the fix: with the
// gate armed, an empty non-boundary build whose root differs from the parent
// header's root must be DISCARDED (nil block, slot abandoned) and the
// derivation-divergence flag raised (production disabled until a rebuild
// verifies the state). Pre-fix behavior: the divergent root was stamped into
// the header and the block returned, signable and publishable — the exact
// epoch-7110 signature.
func TestR136_ProducerRefusesDivergentEmptyBlockWhenArmed(t *testing.T) {
	SetProposerRootSelfCheckActivation(1)
	defer SetProposerRootSelfCheckActivation(0)

	buildSDB, parentBlock, parentRoot, _ := r98DivergentFixture(t)
	bp := r98TestProducer(newStateTrust())
	// slot 37: epoch 1 (>= activation 1), slotInEpoch 5 (non-boundary), empty.
	buildState := &blockBuildState{stateDB: buildSDB, parentBlock: parentBlock}

	blk := bp.buildBlock(37, 10, types.Hash{}, nil, buildState)
	if blk != nil {
		t.Fatalf("R136 NOT FIXED: buildBlock stamped the divergent root %x (parent %x) into an empty "+
			"non-boundary header and returned a signable block — the epoch-7110 proposer divergence signature",
			blk.Header.StateRoot[:8], parentRoot[:8])
	}
	if bp.node.stateTrust.derivationDiverged == "" {
		t.Fatal("R136: build was discarded but the derivation-divergence flag was not raised — " +
			"the operator would never learn the producer is poisoned")
	}
}

// TestR136_GateDefaultOffKeepsLegacyStamping pins the gate's default: 0 keeps
// the legacy stamp-and-sign behavior byte-for-byte — a diverged producer (and
// every test/build harness relying on the old semantics) still gets its block.
func TestR136_GateDefaultOffKeepsLegacyStamping(t *testing.T) {
	SetProposerRootSelfCheckActivation(0)
	defer SetProposerRootSelfCheckActivation(0)

	buildSDB, parentBlock, _, buildRoot := r98DivergentFixture(t)
	bp := r98TestProducer(newStateTrust())
	buildState := &blockBuildState{stateDB: buildSDB, parentBlock: parentBlock}

	blk := bp.buildBlock(37, 10, types.Hash{}, nil, buildState)
	if blk == nil {
		t.Fatal("R136 gate-off regression: legacy semantics must keep producing the block")
	}
	if blk.Header.StateRoot != buildRoot {
		t.Fatalf("R136 gate-off regression: legacy header root %x must be the build copy's own root %x",
			blk.Header.StateRoot[:8], buildRoot[:8])
	}
}

// TestR136_HealthyStateNoFalsePositive pins liveness: an armed gate must not
// stop a healthy producer — an empty non-boundary block built on top of a
// state whose root matches the parent header produces normally.
func TestR136_HealthyStateNoFalsePositive(t *testing.T) {
	SetProposerRootSelfCheckActivation(1)
	defer SetProposerRootSelfCheckActivation(0)

	healthySDB := state.NewStateDB(db.NewMemDB())
	healthySDB.SetBalance(types.Address{0x11}, new(big.Int).Mul(big.NewInt(27125), big.NewInt(1_000_000_000_000_000)))
	healthyRoot, err := healthySDB.CommitWithBlock(10)
	if err != nil {
		t.Fatalf("healthy baseline commit failed: %v", err)
	}
	if healthyRoot == (types.Hash{}) {
		t.Fatal("fixture broken: healthy root must be a real trie root")
	}
	parentBlock := &encoding.Block{Header: &encoding.BlockHeader{
		Height:    10,
		Slot:      36,
		StateRoot: healthyRoot,
		BaseFee:   big.NewInt(1_000_000_000),
	}}
	bp := r98TestProducer(newStateTrust())
	buildState := &blockBuildState{stateDB: healthySDB, parentBlock: parentBlock}

	blk := bp.buildBlock(37, 10, types.Hash{}, nil, buildState)
	if blk == nil {
		t.Fatal("R136 false positive: a healthy empty non-boundary build must produce normally")
	}
	if blk.Header.StateRoot != healthyRoot {
		t.Fatalf("R136: healthy header root %x must equal the parent-lineage root %x",
			blk.Header.StateRoot[:8], healthyRoot[:8])
	}
	if bp.node.stateTrust.derivationDiverged != "" {
		t.Fatal("R136 false positive: the derivation-divergence flag must stay clear for a healthy build")
	}
}

// TestR136_BoundaryAndTxBlocksExempt pins the documented residual: the check
// covers ONLY empty non-boundary blocks. An empty boundary block (the proposer
// computed the epoch rewards itself and cannot independently verify its census
// translation) and a tx-carrying block (the root legitimately moves) are both
// still produced under the armed gate — the divergent producer is caught on
// the first empty non-boundary block it builds instead.
func TestR136_BoundaryAndTxBlocksExempt(t *testing.T) {
	SetProposerRootSelfCheckActivation(1)
	defer SetProposerRootSelfCheckActivation(0)

	buildSDB, parentBlock, _, _ := r98DivergentFixture(t)
	bp := r98TestProducer(newStateTrust())
	buildState := &blockBuildState{stateDB: buildSDB, parentBlock: parentBlock}

	// slot 32: epoch 1, slotInEpoch 0 — boundary, exempt even though the root
	// diverges from the parent root.
	if blk := bp.buildBlock(32, 10, types.Hash{}, nil, buildState); blk == nil {
		t.Fatal("R136 over-reach: an empty BOUNDARY block must stay exempt from the self-check " +
			"(the proposer cannot independently verify its census translation)")
	}

	// tx-carrying block: the root legitimately differs from the parent root.
	// GHSA-4377-rcmf-fqfj fix note: the sender must be funded so the transfer
	// actually executes — an unfunded tx fails pre-execution with zero gas and
	// is now trimmed from the body, making the block semantically EMPTY and
	// subject to the self-check (see the ghsa4377 regression tests).
	to := types.Address{0xbb}
	tx := &encoding.Transaction{
		Type:     encoding.TxTypeTransfer,
		From:     types.Address{0x77},
		To:       &to,
		Value:    big.NewInt(1),
		Nonce:    0,
		GasLimit: 21000,
		GasPrice: big.NewInt(1),
		ChainID:  1337,
	}
	buildSDB.SetBalance(types.Address{0x77}, big.NewInt(100_000))
	if blk := bp.buildBlock(37, 10, types.Hash{}, []*encoding.Transaction{tx}, buildState); blk == nil {
		t.Fatal("R136 over-reach: a tx-carrying block must stay exempt from the self-check " +
			"(its root legitimately moves)")
	}
}
