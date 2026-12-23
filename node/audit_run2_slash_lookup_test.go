// Quantaureum Node source, version 1.0.0.
package node

import (
	"encoding/binary"
	"testing"

	"github.com/quantaureum/qau/consensus"
	"github.com/quantaureum/qau/qaudb/db"
	"github.com/quantaureum/qau/types"
)

func TestAuditRun2PersistedPermanentSlashHeights(t *testing.T) {
	database := db.NewMemDB()
	defer database.Close()
	addr := types.Address{0xA5}
	put := func(height uint64, reason consensus.SlashingReason) {
		key := append([]byte("slashing_record:"), addr[:]...)
		var buf [17]byte
		binary.BigEndian.PutUint64(buf[0:8], 1000)
		binary.BigEndian.PutUint64(buf[8:16], height)
		buf[16] = byte(reason)
		if err := database.Put(append(key, buf[:]...), []byte{1}); err != nil {
			t.Fatal(err)
		}
	}
	// A later temporary record must not affect the earliest permanent height.
	put(200, consensus.SlashingReasonDoubleSigning)
	put(120, consensus.SlashingReasonSurroundVote)
	put(150, consensus.SlashingReasonDowntime)
	heights := loadPersistedPermanentSlashHeights(database)
	if got, ok := heights[addr]; !ok || got != 120 {
		t.Fatalf("earliest permanent slash height = %d (ok=%v), want 120", got, ok)
	}
}
