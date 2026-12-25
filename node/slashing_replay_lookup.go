// Quantaureum Node source, version 1.0.0.
package node

import (
	"encoding/binary"

	"github.com/quantaureum/qau/consensus"
	"github.com/quantaureum/qau/qaudb/db"
	"github.com/quantaureum/qau/types"
)

// R123-GHSA-m3h2: boot replay executes historical transactions before the
// live SlashingManager/QPOS is constructed. To keep the permanently-slashed
// withdraw gate consistent between live execution and restart replay, replay
// reconstructs the permanent-slashed address set from the persisted slashing
// records in the block store DB.
//
// Key layout written by consensus.SlashingManager.SaveSlashingRecord:
//
//	"slashing_record:" || validatorAddr(20) || timestamp(8) || height(8) || reason(1)
//
// Only permanent offenses (double-signing, surround vote, double vote) are
// included; downtime / invalid-VRF jails are temporary and do not block a
// withdraw.
func loadPersistedPermanentSlashedAddresses(database db.Database) map[types.Address]bool {
	heights := loadPersistedPermanentSlashHeights(database)
	result := make(map[types.Address]bool, len(heights))
	for addr := range heights {
		result[addr] = true
	}
	return result
}

// loadPersistedPermanentSlashHeights returns the earliest persisted permanent
// slashing height for each address. Replay must compare the block height so a
// withdrawal that happened before the slash is not rejected by a later
// record (audit run-2).
func loadPersistedPermanentSlashHeights(database db.Database) map[types.Address]uint64 {
	result := make(map[types.Address]uint64)
	if database == nil {
		return result
	}
	prefix := []byte("slashing_record:")
	it := database.NewIterator(prefix, nil)
	defer it.Release()
	const fixedTail = 8 + 8 + 1 // timestamp + height + reason
	for it.Next() {
		key := it.Key()
		if len(key) < len(prefix)+types.AddressLength+fixedTail {
			continue
		}
		addrStart := len(prefix)
		var addr types.Address
		copy(addr[:], key[addrStart:addrStart+types.AddressLength])
		height := binary.BigEndian.Uint64(key[addrStart+types.AddressLength+8 : addrStart+types.AddressLength+16])
		reason := consensus.SlashingReason(key[addrStart+types.AddressLength+16])
		switch reason {
		case consensus.SlashingReasonDoubleSigning, consensus.SlashingReasonSurroundVote, consensus.SlashingReasonDoubleVote:
			if prev, ok := result[addr]; !ok || height < prev {
				result[addr] = height
			}
		}
	}
	return result
}

// makePermanentSlashLookup builds a height-aware executor lookup from the
// earliest persisted permanent slashing height per address. A withdrawal at
// height H is gated only when H >= slashHeight, so live execution and
// historical replay make the same decision.
func makePermanentSlashLookup(database db.Database) func(types.Address, uint64) bool {
	heights := loadPersistedPermanentSlashHeights(database)
	return func(addr types.Address, height uint64) bool {
		slashHeight, ok := heights[addr]
		return ok && height >= slashHeight
	}
}
