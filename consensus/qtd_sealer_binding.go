// Quantaureum Node source, version 1.0.0.
package consensus

import (
	"encoding/binary"
	"sort"
	"sync/atomic"

	"github.com/quantaureum/qau/types"
)

// R123-GHSA-x52v: bind the QTD seal's sealer list into the signed message.
//
// LEGACY DEFECT: ReceiveSealAnnouncement / SubmitCompletedSeal verified the
// threshold signature over QTDDomainSep || chainID || epoch || slot ||
// blockHash only, while the 2/3-stake quorum was computed over a wire-supplied
// sealers list. A valid threshold signature could be paired with a forged list
// naming high-stake validators who never signed, passing the quorum check.
//
// FIX: from qtdSealerBindingActivationEpoch onward the signed message appends
// a canonical commitment to the sealer set:
//
//	QTDDomainSep || chainID || epoch || slot || blockHash
//	|| sealerCount(uint32 BE) || sorted-unique sealer indices (int64 BE each)
//
// Sign and verify paths use the same normalization (sorted, de-duplicated), so
// the list is order-insensitive but any change to the set changes the message
// and invalidates the signature. Verification uses ONLY the bound message at
// or after the activation epoch (no legacy fallback, which would let an
// attacker replay an unbound signature); before activation the legacy message
// is unchanged. 0 (default) binds from epoch 0 so verification is fail-closed;
// a non-zero value schedules the binding. The value must be identical on every
// node and is configured via node.Config.QTDSealerBindingActivationEpoch.
var qtdSealerBindingActivationEpoch atomic.Uint64

// SetQTDSealerBindingActivation installs the first epoch at which QTD seal
// signatures bind the sealer list into the signed message. 0 (default) binds
// from epoch 0.
func SetQTDSealerBindingActivation(epoch uint64) {
	qtdSealerBindingActivationEpoch.Store(epoch)
}

// QTDSealerBindingActivation returns the configured activation epoch (0 =
// bound from epoch 0).
func QTDSealerBindingActivation() uint64 {
	return qtdSealerBindingActivationEpoch.Load()
}

// qtdSealerBindingActive reports whether sealer-list binding applies to epoch.
// An unset activation (0) is active from epoch 0 so the binding is
// fail-closed by default.
func qtdSealerBindingActive(epoch uint64) bool {
	a := qtdSealerBindingActivationEpoch.Load()
	return a == 0 || epoch >= a
}

// normalizeQTDSealers returns a sorted, de-duplicated copy of sealers.
func normalizeQTDSealers(sealers []int) []int {
	if len(sealers) == 0 {
		return nil
	}
	out := make([]int, len(sealers))
	copy(out, sealers)
	sort.Ints(out)
	n := 0
	for _, v := range out {
		if n == 0 || out[n-1] != v {
			out[n] = v
			n++
		}
	}
	return out[:n]
}

// qtdSealersCommitment encodes the canonical sealer-set commitment:
// count(uint32 BE) followed by the sorted unique indices as int64 BE each.
func qtdSealersCommitment(sealers []int) []byte {
	norm := normalizeQTDSealers(sealers)
	out := make([]byte, 4+8*len(norm))
	binary.BigEndian.PutUint32(out[0:4], uint32(len(norm))) // #nosec G115 -- bounded by validator set size
	for i, s := range norm {
		binary.BigEndian.PutUint64(out[4+8*i:], uint64(s)) // #nosec G115 -- int64 two's-complement round-trip
	}
	return out
}

// qtdSignedMessageWithSealers builds the sealer-bound signed message.
func qtdSignedMessageWithSealers(chainID, epoch, slot uint64, blockHash types.Hash, sealers []int) []byte {
	base := qtdSignedMessage(chainID, epoch, slot, blockHash)
	commit := qtdSealersCommitment(sealers)
	out := make([]byte, 0, len(base)+len(commit))
	out = append(out, base...)
	out = append(out, commit...)
	return out
}

// qtdSignedMessageFor builds the signed message appropriate for the epoch:
// legacy/domain-separated (or raw blockHash when chainID == 0) before the
// binding activation epoch, sealer-bound at/after it.
func qtdSignedMessageFor(chainID, epoch, slot uint64, blockHash types.Hash, sealers []int) []byte {
	if chainID == 0 {
		out := make([]byte, len(blockHash))
		copy(out, blockHash[:])
		return out
	}
	if qtdSealerBindingActive(epoch) {
		return qtdSignedMessageWithSealers(chainID, epoch, slot, blockHash, sealers)
	}
	return qtdSignedMessage(chainID, epoch, slot, blockHash)
}

// QTDSignedMessageFor is the exported sign-side helper for the QTD seal
// message including the sealer-list binding when active for the epoch.
func QTDSignedMessageFor(chainID, epoch, slot uint64, blockHash types.Hash, sealers []int) []byte {
	return qtdSignedMessageFor(chainID, epoch, slot, blockHash, sealers)
}
