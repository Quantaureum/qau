package rollup

import (
	"crypto/sha256"
	"encoding/binary"
	"math/big"
	"testing"

	"github.com/quantaureum/qau/qaudb/state"
	"github.com/quantaureum/qau/qvm"
	"github.com/quantaureum/qau/qvm/qvmasync"
	"github.com/quantaureum/qau/types"
)

func l1bH15PathBits(withdrawer types.Address, txIndex uint32) ([160]byte, [20]byte) {
	var pre [24]byte
	copy(pre[0:20], withdrawer[:])
	binary.BigEndian.PutUint32(pre[20:24], txIndex)
	digest := sha256.Sum256(pre[:])
	var key [20]byte
	copy(key[:], digest[:20])
	var bits [160]byte
	for i := 0; i < 160; i++ {
		bitIndex := 159 - i
		byteIdx := bitIndex / 8
		bitInByte := 7 - (bitIndex % 8)
		bits[i] = (key[byteIdx] >> uint(bitInByte)) & 1
	}
	return bits, key
}

func l1bH15Leaf(withdrawer types.Address, amount *big.Int, txIndex uint32) [32]byte {
	var amountWord [32]byte
	amount.FillBytes(amountWord[:])
	var txWord [4]byte
	binary.BigEndian.PutUint32(txWord[:], txIndex)
	var pre [56]byte
	copy(pre[0:20], withdrawer[:])
	copy(pre[20:52], amountWord[:])
	copy(pre[52:56], txWord[:])
	return sha256.Sum256(pre[:])
}

func l1bH15Combine(left, right [32]byte) [32]byte {
	var buf [64]byte
	copy(buf[:32], left[:])
	copy(buf[32:], right[:])
	return sha256.Sum256(buf[:])
}

// l1bH15PairProofs constructs two valid Merkle proofs under one root for the
// same withdrawer with distinct transaction indexes. The contract hashes
// siblings[0..159] from the leaf upward, so the outermost level (i=159) can
// merge the two leaf-specific subtrees whenever their final path bits differ.
func l1bH15PairProofs(withdrawer types.Address, amountA, amountB *big.Int) (uint32, uint32, types.Hash, []types.Hash, []types.Hash) {
	bitsA, _ := l1bH15PathBits(withdrawer, 0)
	var txB uint32
	var bitsB [160]byte
	for txB = 1; txB < 1024; txB++ {
		bitsB, _ = l1bH15PathBits(withdrawer, txB)
		if bitsB[159] != bitsA[159] {
			break
		}
	}
	if txB == 1024 {
		panic("no divergent txIndex")
	}
	subtree := func(leaf [32]byte, bits [160]byte) [32]byte {
		cur := leaf
		var zero [32]byte
		for i := 0; i < 159; i++ {
			if bits[i] == 1 {
				cur = l1bH15Combine(zero, cur)
			} else {
				cur = l1bH15Combine(cur, zero)
			}
		}
		return cur
	}
	subA := subtree(l1bH15Leaf(withdrawer, amountA, 0), bitsA)
	subB := subtree(l1bH15Leaf(withdrawer, amountB, txB), bitsB)
	var rootBytes [32]byte
	if bitsA[159] == 0 {
		rootBytes = l1bH15Combine(subA, subB)
	} else {
		rootBytes = l1bH15Combine(subB, subA)
	}
	var root types.Hash
	copy(root[:], rootBytes[:])

	sibsA := make([]types.Hash, 160)
	sibsB := make([]types.Hash, 160)
	copy(sibsA[159][:], subB[:])
	copy(sibsB[159][:], subA[:])
	return 0, txB, root, sibsA, sibsB
}
func l1bH15Deploy(t *testing.T) (*state.StateDB, *qvm.Executor, *qvm.BlockContext, types.Address, qvm.Address) {
	t.Helper()
	code, err := L1BridgeBytecode()
	if err != nil {
		t.Fatalf("L1BridgeBytecode: %v", err)
	}
	sdb := state.NewStateDB()
	adapter := &qvmasync.StateDBAdapter{StateDB: sdb}
	var owner types.Address
	owner[19] = 0x01
	sdb.SetNonce(owner, 1)
	sdb.SetBalance(owner, big.NewInt(2_000_000))
	exec := qvm.NewExecutor()
	ctx := &qvm.BlockContext{
		BlockNumber: 1, Timestamp: 1_700_000_000, GasLimit: 30_000_000,
		GasPrice: big.NewInt(1), ChainID: 1668, BlockHashes: make(map[uint64]qvm.Hash),
	}
	var qOwner qvm.Address
	copy(qOwner[:], owner[:])
	res, deployed := exec.Create(adapter, qOwner, code, 5_000_000, big.NewInt(0), ctx, 0)
	if res.Err != nil {
		t.Fatalf("deploy L1Bridge: %v", res.Err)
	}
	return sdb, exec, ctx, owner, deployed
}

func TestGHSAXwvpH15L1BridgePerTxIndexAndCanonicalBounds(t *testing.T) {
	sdb, exec, ctx, owner, deployed := l1bH15Deploy(t)
	adapter := &qvmasync.StateDBAdapter{StateDB: sdb}
	call := func(from types.Address, data []byte) *qvm.ExecutionResult {
		var qf qvm.Address
		copy(qf[:], from[:])
		return exec.CallWithRollback(adapter, qf, deployed, data, 5_000_000, big.NewInt(0), ctx, true, 0)
	}
	var qOwner qvm.Address
	copy(qOwner[:], owner[:])
	if res := exec.CallWithRollback(adapter, qOwner, deployed, EncodeDeposit(), 1_000_000, big.NewInt(1_000_000), ctx, true, 0); res.Err != nil {
		t.Fatalf("deposit: %v", res.Err)
	}

	var withdrawer types.Address
	withdrawer[19] = 0x77
	amountA, amountB := big.NewInt(100), big.NewInt(200)
	txA, txB, root, sibsA, sibsB := l1bH15PairProofs(withdrawer, amountA, amountB)
	if res := call(owner, EncodeRecordWithdrawalRoot(1, root)); res.Err != nil {
		t.Fatalf("recordWithdrawalRoot: %v", res.Err)
	}

	dataA, err := EncodeProcessWithdrawal(withdrawer, amountA, 1, int(txA), types.Hash{}, root, types.Hash{}, sibsA)
	if err != nil {
		t.Fatalf("encode withdrawal A: %v", err)
	}
	if res := call(owner, dataA); res.Err != nil {
		t.Fatalf("withdrawal txIndex %d: %v", txA, res.Err)
	}
	dataB, err := EncodeProcessWithdrawal(withdrawer, amountB, 1, int(txB), types.Hash{}, root, types.Hash{}, sibsB)
	if err != nil {
		t.Fatalf("encode withdrawal B: %v", err)
	}
	if res := call(owner, dataB); res.Err != nil {
		t.Fatalf("withdrawal txIndex %d in same batch: %v", txB, res.Err)
	}
	var liqSlot types.Hash
	liqSlot[31] = 1
	if got := sdb.GetState(types.Address(deployed), liqSlot); new(big.Int).SetBytes(got[:]).Cmp(big.NewInt(1_000_000-300)) != 0 {
		t.Fatalf("liquidity after two withdrawals = %s, want 999700", new(big.Int).SetBytes(got[:]).String())
	}

	// Non-canonical txIndex (upper bits set) must be rejected even though the
	// low 32 bits match a valid proof.
	badTx := append([]byte(nil), dataA...)
	badTx[100] = 0x01
	if res := call(owner, badTx); res.Err == nil {
		t.Fatal("withdrawal with non-canonical txIndex succeeded")
	}

	// batchIndex above uint64 must be rejected by recordFinalizedBatch.
	badBatch := encodeSelector(SelectorRecordFinalizedBatch)
	var huge [32]byte
	huge[0] = 1
	badBatch = append(badBatch, huge[:]...)
	var rootWord types.Hash
	rootWord[0] = 0xaa
	badBatch = append(badBatch, rootWord[:]...)
	if res := call(owner, badBatch); res.Err == nil {
		t.Fatal("recordFinalizedBatch accepted batchIndex above uint64")
	}
}
