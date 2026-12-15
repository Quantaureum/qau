// Quantaureum Node source, version 1.0.0.
package rollup

// Regression tests for the L1Bridge QASM contract fixes:
//
//  1. Dispatcher operand order: QVM LT pops a=top, b=second and computes a<b.
//     The original CALLDATASIZE / PUSH1 0x04 order computed 4 < calldatasize
//     and sent every non-trivial calldata (recordFinalizedBatch,
//     processWithdrawal) straight to STOP. The fixed order (PUSH1 0x04 then
//     CALLDATASIZE) computes calldatasize < 4 like the other QASM contracts.
//  2. Trailing POPs after JUMPI: JUMPI consumes both the destination and the
//     ISZERO flag, so the POPs that used to follow the leaf-hash and
//     Merkle-hash STATICCALL checks popped dsKey itself and drove the next
//     Merkle iteration into stack underflow.
//  3. Canonical withdrawer word: the leaf hash and the CALL recipient use only
//     the low 20 bytes of the calldata word, while the double-spend key
//     (dsKey) OR-ed in the full 32-byte word. A non-canonical high prefix
//     produced a fresh dsKey for an already-processed proof and replayed it.
//     The contract now rejects any withdrawer word with non-zero high bytes.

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

func l1bAuditSlot(sdb *state.StateDB, addr types.Address, key types.Hash) *big.Int {
	h := sdb.GetState(addr, key)
	return new(big.Int).SetBytes(h[:])
}

func l1bAuditWordAddr(a types.Address) types.Hash {
	var h types.Hash
	copy(h[12:], a[:])
	return h
}

func l1bAuditSha(left, right [32]byte) [32]byte {
	var buf [64]byte
	copy(buf[:32], left[:])
	copy(buf[32:], right[:])
	return sha256.Sum256(buf[:])
}

// l1bAuditBuildProof mirrors the QASM Merkle loop bit ordering to produce a
// valid 160-level sibling set and matching root for a withdrawal leaf.
func l1bAuditBuildProof(withdrawer types.Address, amount *big.Int, txIndex int) (types.Hash, []types.Hash) {
	// Tree path key = SHA256(withdrawer[20] || txIndex[4 BE])[:20]
	var keyPre [24]byte
	copy(keyPre[0:20], withdrawer[:])
	binary.BigEndian.PutUint32(keyPre[20:24], uint32(txIndex))
	keyDigest := sha256.Sum256(keyPre[:])
	treeKey := keyDigest[:20]
	var amountWord types.Hash
	amount.FillBytes(amountWord[:])
	var txWord types.Hash
	binary.BigEndian.PutUint32(txWord[28:], uint32(txIndex))

	var leafPre [56]byte
	copy(leafPre[0:20], withdrawer[:])
	copy(leafPre[20:52], amountWord[:])
	copy(leafPre[52:56], txWord[28:])
	cur := sha256.Sum256(leafPre[:])

	var keyWord [32]byte
	copy(keyWord[:20], treeKey)

	var siblings [160][32]byte
	for i := 0; i < 160; i++ {
		for j := 0; j < 32; j++ {
			siblings[i][j] = byte((i*31 + j*7 + 3) & 0xff)
		}
		bitIndex := 159 - i
		byteIdx := bitIndex / 8
		bitInByte := 7 - (bitIndex % 8)
		isRight := (keyWord[byteIdx] >> uint(bitInByte)) & 1
		if isRight == 1 {
			cur = l1bAuditSha(siblings[i], cur)
		} else {
			cur = l1bAuditSha(cur, siblings[i])
		}
	}

	var root types.Hash
	copy(root[:], cur[:])
	sibs := make([]types.Hash, 160)
	for i := 0; i < 160; i++ {
		copy(sibs[i][:], siblings[i][:])
	}
	return root, sibs
}

// TestL1BridgeQASMWithdrawalReplayAndDispatch exercises the deployed bytecode
// end-to-end: recordFinalizedBatch (calldata > 4 bytes) must persist the
// root, a legitimate processWithdrawal must release funds, and a replay that
// changes only the high 12 bytes of the withdrawer word must be rejected.
func TestL1BridgeQASMWithdrawalReplayAndDispatch(t *testing.T) {
	code, err := L1BridgeBytecode()
	if err != nil {
		t.Fatalf("L1BridgeBytecode: %v", err)
	}
	sdb := state.NewStateDB()
	adapter := &qvmasync.StateDBAdapter{StateDB: sdb}

	var owner, attacker, withdrawer types.Address
	owner[19] = 0x01
	attacker[19] = 0x02
	withdrawer[19] = 0x77

	sdb.SetNonce(owner, 1)
	sdb.SetBalance(owner, big.NewInt(2_000_000))

	exec := qvm.NewExecutor()
	ctx := &qvm.BlockContext{
		BlockNumber: 1, Timestamp: 1_700_000_000, GasLimit: 30_000_000,
		GasPrice: big.NewInt(1), ChainID: 1668, BlockHashes: make(map[uint64]qvm.Hash),
	}
	var qOwner qvm.Address
	copy(qOwner[:], owner[:])
	createRes, deployed := exec.Create(adapter, qOwner, code, 5_000_000, big.NewInt(0), ctx, 0)
	if createRes.Err != nil {
		t.Fatalf("deploy L1Bridge: %v", createRes.Err)
	}

	call := func(from types.Address, data []byte) *qvm.ExecutionResult {
		var qf, qt qvm.Address
		copy(qf[:], from[:])
		copy(qt[:], deployed[:])
		return exec.CallWithRollback(adapter, qf, qt, data, 5_000_000, big.NewInt(0), ctx, true, 0)
	}

	// Fund the bridge with 1,000,000 units of liquidity via deposit().
	depCap := big.NewInt(2_000_000)
	depRes := exec.CallWithRollback(adapter, qOwner, deployed, EncodeDeposit(), 1_000_000, depCap, ctx, true, 0)
	if depRes.Err != nil {
		t.Fatalf("deposit: %v", depRes.Err)
	}
	liqSlot := types.Hash{31: 1}
	if got := l1bAuditSlot(sdb, types.Address(deployed), liqSlot); got.Cmp(depCap) != 0 {
		t.Fatalf("liquidity after deposit = %s, want %s", got, depCap)
	}

	amount := big.NewInt(100)
	root, sibs := l1bAuditBuildProof(withdrawer, amount, 0)

	// recordFinalizedBatch stores the state root in batchIndex+0x1000;
	// recordWithdrawalRoot stores the withdrawal tree root in batchIndex+0x2000.
	stateRoot := types.Hash{0x77}
	recRes := call(owner, EncodeRecordFinalizedBatch(1, stateRoot))
	if recRes.Err != nil {
		t.Fatalf("recordFinalizedBatch: %v", recRes.Err)
	}
	var stateSlot types.Hash
	L1BridgeFinalizedRootSlot(1).FillBytes(stateSlot[:])
	if got := sdb.GetState(types.Address(deployed), stateSlot); got != stateRoot {
		t.Fatalf("recorded state root = %x, want %x", got, stateRoot)
	}
	recRes = call(owner, EncodeRecordWithdrawalRoot(1, root))
	if recRes.Err != nil {
		t.Fatalf("recordWithdrawalRoot: %v", recRes.Err)
	}
	var rootSlot types.Hash
	L1BridgeWithdrawalRootSlot(1).FillBytes(rootSlot[:])
	if got := sdb.GetState(types.Address(deployed), rootSlot); got != root {
		t.Fatalf("recorded withdrawal root = %x, want %x", got, root)
	}

	data, err := EncodeProcessWithdrawal(withdrawer, amount, 1, 0, types.Hash{}, root, types.Hash{}, sibs)
	if err != nil {
		t.Fatalf("encode processWithdrawal: %v", err)
	}
	first := call(attacker, data)
	if first.Err != nil {
		t.Fatalf("first processWithdrawal failed: %v", first.Err)
	}
	wantAfterFirst := big.NewInt(0).Sub(depCap, amount)
	if got := l1bAuditSlot(sdb, types.Address(deployed), liqSlot); got.Cmp(wantAfterFirst) != 0 {
		t.Fatalf("liquidity after first withdrawal = %s, want %s", got, wantAfterFirst)
	}

	// Replay the same proof with a different high-12-byte prefix in the
	// withdrawer calldata word. The leaf hash and recipient are unchanged;
	// without the canonical-field check this would mint a fresh dsKey and
	// release the same amount again.
	replay := append([]byte(nil), data...)
	replay[4+11] = 0x01
	replayRes := call(attacker, replay)
	if replayRes.Err == nil {
		t.Fatalf("non-canonical withdrawer word replay succeeded; liquidity=%s",
			l1bAuditSlot(sdb, types.Address(deployed), liqSlot))
	}
	if got := l1bAuditSlot(sdb, types.Address(deployed), liqSlot); got.Cmp(wantAfterFirst) != 0 {
		t.Fatalf("liquidity changed on rejected replay: got %s, want %s", got, wantAfterFirst)
	}
}
