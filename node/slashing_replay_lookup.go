// Quantaureum Node source, version 1.0.0.
package node

import (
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
	result := make(map[types.Address]bool)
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
		var addr types.Address
		copy(addr[:], key[len(prefix):len(prefix)+types.AddressLength])
		reason := consensus.SlashingReason(key[len(prefix)+types.AddressLength+16])
		switch reason {
		case consensus.SlashingReasonDoubleSigning, consensus.SlashingReasonSurroundVote, consensus.SlashingReasonDoubleVote:
			result[addr] = true
		}
	}
	return result
}
