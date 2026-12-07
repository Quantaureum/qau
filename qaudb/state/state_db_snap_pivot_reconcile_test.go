// Quantaureum Node source, version 1.0.0.
// Package state — tests for the snap-pivot reconciliation primitives:
// RebuildTrieFromAccounts (the raw-import → computable-root bridge),
// WipeAllState (the fail-closed reset), and the empty-ledger loudening of
// ClearSnapImport.
package state

import (
	"math/big"
	"strings"
	"testing"

	"github.com/quantaureum/qau/qaudb/db"
	"github.com/quantaureum/qau/types"
)

func snapPivot_testAccount(t *testing.T) (types.Address, []byte, *Account) {
	t.Helper()
	acc := &Account{Nonce: 51, Balance: new(big.Int).SetUint64(12345)}
	addr := types.Address{0x51, 0x22}
	return addr, acc.Encode(), acc
}

// TestRebuildTrieFromAccounts_MatchesCommitPathRoot pins the bridge property
// the pivot-marker reconciliation relies on: a state rebuilt from raw
// snap-imported account keys produces EXACTLY the root the normal
// Set*/Commit path produces for the same account set. Without this match the
// marker root comparison would be meaningless.
func TestRebuildTrieFromAccounts_MatchesCommitPathRoot(t *testing.T) {
	addr, data, acc := snapPivot_testAccount(t)

	imported := NewStateDB(db.NewMemDB())
	if err := imported.ImportAccount(addr, data); err != nil {
		t.Fatalf("ImportAccount: %v", err)
	}
	if root := imported.Root(); root != (types.Hash{}) {
		t.Fatalf("precondition: raw import must leave the trie untouched (root = %x, want zero)", root)
	}

	rebuiltRoot, err := imported.RebuildTrieFromAccounts()
	if err != nil {
		t.Fatalf("RebuildTrieFromAccounts: %v", err)
	}

	committed := NewStateDB(db.NewMemDB())
	committed.SetBalance(addr, acc.Balance)
	committed.SetNonce(addr, acc.Nonce)
	commitRoot, err := committed.Commit(1)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}

	if rebuiltRoot != commitRoot {
		t.Fatalf("rebuild root %x != commit-path root %x — the marker verification bridge is broken", rebuiltRoot, commitRoot)
	}
	// The rebuilt tree must also serve reads.
	if gotNonce := imported.GetNonce(addr); gotNonce != 51 {
		t.Fatalf("nonce after rebuild = %d, want 51", gotNonce)
	}
}

// TestWipeAllState_RemovesAllDurableKeysAndResetsMemory pins the fail-closed
// reset: every state-owned key family is gone, the in-memory layers are
// fresh, and the DB is usable for a from-genesis re-initialization.
func TestWipeAllState_RemovesAllDurableKeysAndResetsMemory(t *testing.T) {
	raw := db.NewMemDB()
	s := NewStateDB(raw)

	addr, data, _ := snapPivot_testAccount(t)
	if err := s.ImportAccount(addr, data); err != nil {
		t.Fatalf("ImportAccount: %v", err)
	}
	stKey := types.Hash{0x01}
	if err := s.ImportStorage(addr, stKey, types.Hash{0xBB}); err != nil {
		t.Fatalf("ImportStorage: %v", err)
	}
	codeHash := types.Hash{0xCC}
	if err := s.ImportCode(codeHash, []byte("wipe-me")); err != nil {
		t.Fatalf("ImportCode: %v", err)
	}
	// A committed account to prove trie nodes and the committed anchors are
	// wiped too.
	other := types.Address{0x77}
	s.SetBalance(other, big.NewInt(42))
	s.SetNonce(other, 3)
	if _, err := s.CommitWithBlock(9); err != nil {
		t.Fatalf("CommitWithBlock: %v", err)
	}
	if s.LastCommittedHeight() != 9 {
		t.Fatalf("precondition: lch = %d, want 9", s.LastCommittedHeight())
	}

	if err := s.WipeAllState(); err != nil {
		t.Fatalf("WipeAllState: %v", err)
	}

	assertGone := func(name string, key []byte) {
		t.Helper()
		if _, err := raw.Get(key); err != db.ErrKeyNotFound {
			t.Fatalf("%s key survived the wipe (err=%v)", name, err)
		}
	}
	assertGone("account", append(accountPrefix, addr[:]...))
	storageKey := append(append(append([]byte{}, storagePrefix...), addr[:]...), 0xFF)
	storageKey = append(storageKey, stKey[:]...)
	assertGone("storage", storageKey)
	assertGone("code", append(codePrefix, codeHash[:]...))
	if _, err := raw.Get(commitPendingKey); err != db.ErrKeyNotFound {
		t.Fatalf("commit-pending anchor survived the wipe (err=%v)", err)
	}
	if _, err := raw.Get(lastCommittedHeightKey); err != db.ErrKeyNotFound {
		t.Fatalf("last-committed-height anchor survived the wipe (err=%v)", err)
	}

	// In-memory layers fresh: root back to the zero (empty) root, committed
	// height zero, no account found, ledger empty.
	if root := s.Root(); root != (types.Hash{}) {
		t.Fatalf("root after wipe = %x, want the zero (empty) root", root)
	}
	if s.LastCommittedHeight() != 0 {
		t.Fatalf("lch after wipe = %d, want 0", s.LastCommittedHeight())
	}
	if _, err := s.GetAccount(addr); err != ErrAccountNotFound {
		t.Fatalf("account lookup after wipe returned %v, want ErrAccountNotFound", err)
	}
	if err := s.ClearSnapImport(); err == nil {
		t.Fatal("ClearSnapImport after the wipe must fail loudly (ledger empty), not report a successful discard")
	} else if !strings.Contains(err.Error(), "ledger is empty") {
		t.Fatalf("unexpected empty-ledger error text: %v", err)
	}

	// The DB must be usable for a fresh genesis: set + commit works.
	s.SetBalance(other, big.NewInt(1))
	if _, err := s.Commit(1); err != nil {
		t.Fatalf("commit after wipe: %v", err)
	}
}

// TestClearSnapImport_EmptyLedgerFailsLoudly pins the anti-silent-delete
// contract: an empty ledger must not be reported as a successful discard.
func TestClearSnapImport_EmptyLedgerFailsLoudly(t *testing.T) {
	s := NewStateDB(db.NewMemDB())
	s.BeginSnapImport()
	err := s.ClearSnapImport()
	if err == nil {
		t.Fatal("ClearSnapImport with an empty ledger must return an error, not a silent success")
	}
	if !strings.Contains(err.Error(), "ledger is empty") {
		t.Fatalf("unexpected error text: %v", err)
	}

	// A non-empty ledger still deletes successfully.
	addr, data, _ := snapPivot_testAccount(t)
	if err := s.ImportAccount(addr, data); err != nil {
		t.Fatalf("ImportAccount: %v", err)
	}
	if err := s.ClearSnapImport(); err != nil {
		t.Fatalf("ClearSnapImport with a non-empty ledger: %v", err)
	}
	if _, err := s.db.Get(append(accountPrefix, addr[:]...)); err != db.ErrKeyNotFound {
		t.Fatal("imported key survived a real ClearSnapImport")
	}
}
