// Quantaureum Node source, version 1.0.0.
// Package state — regression tests for the snap import-ledger lifecycle fix
// (F2). BeginSnapImport used to reset the ledger unconditionally, orphaning
// every key a previous session had durably imported but never promoted: no
// later ClearSnapImport could remove them (it only deletes ledger-tracked
// keys), so pivot-era accounts survived in the state DB forever. The ledger
// is now kept across unclean sessions and forgotten only where the imported
// state becomes canonical (PromoteSnapImport, after the pivot marker is
// written) or wiped (WipeAllState).
package state

import (
	"testing"

	"github.com/quantaureum/qau/qaudb/db"
	"github.com/quantaureum/qau/types"
)

// F2: a non-empty ledger must survive BeginSnapImport so a later
// ClearSnapImport can still delete every unpromoted key — including the ones
// written by the PREVIOUS unclean session (the orphan shape this fix closes).
func TestBeginSnapImport_KeepsUnpromotedLedgerDeletable(t *testing.T) {
	memDB := db.NewMemDB()
	sdb := NewStateDB(memDB)

	// Session A: import an account, then end WITHOUT promoting (abort) or
	// discarding (fail-closed) it — the exact orphan shape.
	addrA := testAddr(0xA1)
	if err := sdb.ImportAccount(addrA, []byte("session-a")); err != nil {
		t.Fatalf("ImportAccount (session A): %v", err)
	}

	// Session B begins while A's imports are still unpromoted.
	sdb.BeginSnapImport()

	// Session B imports its own account.
	addrB := testAddr(0xB2)
	if err := sdb.ImportAccount(addrB, []byte("session-b")); err != nil {
		t.Fatalf("ImportAccount (session B): %v", err)
	}

	// The cross-session discard must remove BOTH unpromoted sets.
	if err := sdb.ClearSnapImport(); err != nil {
		t.Fatalf("ClearSnapImport: %v", err)
	}
	if _, err := memDB.Get(append(accountPrefix, addrA[:]...)); err == nil {
		t.Fatal("session A's unpromoted key still present — BeginSnapImport must not reset the ledger")
	}
	if _, err := memDB.Get(append(accountPrefix, addrB[:]...)); err == nil {
		t.Fatal("session B's key still present after ClearSnapImport")
	}
}

// F2: the success path promotes the ledger — forgetting it WITHOUT deleting
// the (now canonical) keys. A later session's discard must then remove only
// the keys imported after the promotion, never the verified state.
func TestPromoteSnapImport_ForgetsWithoutDeleting(t *testing.T) {
	memDB := db.NewMemDB()
	sdb := NewStateDB(memDB)

	// The account phase's imports, root-verified and durably provenanced by
	// the pivot marker: promoted, i.e. canonical state from here on.
	addrVerified := testAddr(0xC1)
	if err := sdb.ImportAccount(addrVerified, []byte("verified-account")); err != nil {
		t.Fatalf("ImportAccount (verified): %v", err)
	}
	sdb.PromoteSnapImport()

	// The storage/bytecode phase appends to a fresh ledger.
	if err := sdb.ImportStorage(addrVerified, types.Hash{0x07}, types.Hash{0x09}); err != nil {
		t.Fatalf("ImportStorage: %v", err)
	}

	// Discarding the storage phase must remove only its own key; the
	// promoted account key stays (deleting it would corrupt canonical state).
	if err := sdb.ClearSnapImport(); err != nil {
		t.Fatalf("ClearSnapImport: %v", err)
	}
	if _, err := memDB.Get(append(accountPrefix, addrVerified[:]...)); err != nil {
		t.Fatal("PromoteSnapImport must forget the ledger WITHOUT deleting the verified keys")
	}
	storageKey := append(storagePrefix, addrVerified[:]...)
	storageKey = append(storageKey, 0xFF)
	var stKey types.Hash
	stKey[0] = 0x07
	storageKey = append(storageKey, stKey[:]...)
	if _, err := memDB.Get(storageKey); err == nil {
		t.Fatal("the post-promotion storage key must still be discardable")
	}
}
