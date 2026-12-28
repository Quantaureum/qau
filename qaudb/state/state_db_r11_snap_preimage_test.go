// Quantaureum Node source, version 1.0.0.
package state

import (
	"bytes"
	"testing"

	"github.com/quantaureum/qau/qaudb/db"
	"github.com/quantaureum/qau/types"
)

// Run-11 audit: ClearSnapImport is documented as leaving pre-existing good
// state untouched, but a snap import that overwrites a key which already
// existed recorded only the key and the rollback then deleted it outright.
// The rollback must restore the pre-session value instead.
func TestR11_SnapClearRestoresOverwrittenPreExistingKeys(t *testing.T) {
	memDB := db.NewMemDB()
	sdb := NewStateDB(memDB)

	addr := testAddr(0xCC)
	acctKey := append(accountPrefix, addr[:]...)
	priorAcct := []byte("canonical-account-record")
	if err := memDB.Put(acctKey, priorAcct); err != nil {
		t.Fatalf("seed account: %v", err)
	}

	stKey := types.Hash{0x01}
	storageKey := append(storagePrefix, addr[:]...)
	storageKey = append(storageKey, 0xFF)
	storageKey = append(storageKey, stKey[:]...)
	priorSlot := types.Hash{0xAA, 0xBB}
	if err := memDB.Put(storageKey, priorSlot[:]); err != nil {
		t.Fatalf("seed storage: %v", err)
	}

	codeHash := types.Hash{0x04}
	codeKey := append(codePrefix, codeHash[:]...)
	priorCode := []byte("canonical-bytecode")
	if err := memDB.Put(codeKey, priorCode); err != nil {
		t.Fatalf("seed code: %v", err)
	}

	// Fresh address with no prior state: its imported keys must still be
	// deleted by the rollback.
	freshAddr := testAddr(0xDD)
	freshKey := append(accountPrefix, freshAddr[:]...)

	sdb.BeginSnapImport()
	if err := sdb.ImportAccount(addr, []byte("peer-account")); err != nil {
		t.Fatalf("ImportAccount: %v", err)
	}
	if err := sdb.ImportStorage(addr, stKey, types.Hash{0x02}); err != nil {
		t.Fatalf("ImportStorage: %v", err)
	}
	if err := sdb.ImportCode(codeHash, []byte("peer-code")); err != nil {
		t.Fatalf("ImportCode: %v", err)
	}
	if err := sdb.ImportAccount(freshAddr, []byte("fresh-account")); err != nil {
		t.Fatalf("ImportAccount fresh: %v", err)
	}

	// Sanity: the peer-supplied values replaced the canonical records.
	if v, err := memDB.Get(acctKey); err != nil || string(v) != "peer-account" {
		t.Fatalf("peer account not written: v=%q err=%v", v, err)
	}

	if err := sdb.ClearSnapImport(); err != nil {
		t.Fatalf("ClearSnapImport: %v", err)
	}

	if v, err := memDB.Get(acctKey); err != nil || !bytes.Equal(v, priorAcct) {
		t.Fatalf("pre-existing account not restored: v=%q err=%v", v, err)
	}
	if v, err := memDB.Get(storageKey); err != nil || !bytes.Equal(v, priorSlot[:]) {
		t.Fatalf("pre-existing storage not restored: v=%x err=%v", v, err)
	}
	if v, err := memDB.Get(codeKey); err != nil || !bytes.Equal(v, priorCode) {
		t.Fatalf("pre-existing code not restored: v=%q err=%v", v, err)
	}
	if _, err := memDB.Get(freshKey); err == nil {
		t.Fatal("fresh snap-only account key still present after ClearSnapImport")
	}
}
