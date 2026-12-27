package state

import (
	"math/big"
	"testing"

	"github.com/quantaureum/qau/qaudb/db"
	"github.com/quantaureum/qau/types"
)

func TestR27_PruneDoesNotDesyncVerkle(t *testing.T) {
	bdb, err := db.NewBoltDB(t.TempDir())
	if err != nil {
		t.Fatalf("NewBoltDB: %v", err)
	}
	defer bdb.Close()
	s := NewStateDB(bdb)
	addr := types.Address{0x42}
	s.SetBalance(addr, big.NewInt(0))
	if _, err := s.Commit(1); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	rootBefore := s.stateTrie.Root()
	acctKey := append(append([]byte{}, accountPrefix...), addr[:]...)
	if ok, _ := bdb.Has(acctKey); !ok {
		t.Fatalf("setup: account row absent before prune")
	}
	s.pruningEnabled = true
	s.pruneKeepBlocks = 1
	s.pruneBatchSize = 100
	s.modificationLog[1] = []types.Address{addr}
	s.addressLastModified[addr] = 1
	s.addressRefs[addr] = 1
	s.lastPrunedBlock = 0
	if err := s.PruneState(200); err != nil {
		t.Fatalf("PruneState: %v", err)
	}
	if ok, _ := bdb.Has(acctKey); !ok {
		t.Fatal("R27: prune deleted the durable account row while its Verkle leaf remains")
	}
	rootAfter := s.stateTrie.Root()
	if rootAfter != rootBefore {
		t.Fatalf("R27: Verkle root changed across prune (%x -> %x)", rootBefore[:8], rootAfter[:8])
	}
}
