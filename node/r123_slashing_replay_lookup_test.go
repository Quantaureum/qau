// Quantaureum Node source, version 1.0.0.
package node

import (
	"encoding/binary"
	"testing"

	"github.com/quantaureum/qau/consensus"
	"github.com/quantaureum/qau/qaudb/db"
	"github.com/quantaureum/qau/types"
)

// R123-GHSA-m3h2: replay reconstructs the permanently-slashed set from the
// persisted slashing_record keys (prefix + addr + timestamp + height + reason).
func TestR123_LoadPersistedPermanentSlashedAddresses(t *testing.T) {
	database := db.NewMemDB()
	defer database.Close()

	addrDouble := types.Address{0xD1}
	addrDowntime := types.Address{0xD2}
	addrSurround := types.Address{0xD3}

	put := func(addr types.Address, ts, height uint64, reason consensus.SlashingReason) {
		t.Helper()
		key := []byte("slashing_record:")
		key = append(key, addr[:]...)
		var buf [17]byte
		binary.BigEndian.PutUint64(buf[0:8], ts)
		binary.BigEndian.PutUint64(buf[8:16], height)
		buf[16] = byte(reason)
		key = append(key, buf[:]...)
		if err := database.Put(key, []byte{1}); err != nil {
			t.Fatalf("put record: %v", err)
		}
	}
	put(addrDouble, 100, 10, consensus.SlashingReasonDoubleSigning)
	put(addrDowntime, 101, 11, consensus.SlashingReasonDowntime)
	put(addrSurround, 102, 12, consensus.SlashingReasonSurroundVote)
	put(types.Address{0xD4}, 103, 13, consensus.SlashingReasonDoubleVote)

	got := loadPersistedPermanentSlashedAddresses(database)
	if !got[addrDouble] || !got[addrSurround] || !got[types.Address{0xD4}] {
		t.Fatalf("permanent slash records missing from lookup: %v", got)
	}
	if got[addrDowntime] {
		t.Fatalf("temporary downtime record must not be marked permanent: %v", got)
	}
	if len(got) != 3 {
		t.Fatalf("lookup size = %d, want 3", len(got))
	}
	if len(loadPersistedPermanentSlashedAddresses(nil)) != 0 {
		t.Fatal("nil db must return an empty set")
	}
}
