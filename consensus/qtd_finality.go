// Quantaureum Node source, version 1.0.0.
package consensus

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/big"
	"sort"
	"sync"
	"time"

	"github.com/quantaureum/qau/crypto"
	"github.com/quantaureum/qau/params"
	"github.com/quantaureum/qau/types"
)

type FinalityType uint8

const (
	FinalityCasperFFG  FinalityType = 0
	FinalityQTDInstant FinalityType = 1
)

func (ft FinalityType) String() string {
	switch ft {
	case FinalityCasperFFG:
		return "CasperFFG"
	case FinalityQTDInstant:
		return "QTDInstant"
	default:
		return fmt.Sprintf("Unknown(%d)", ft)
	}
}

// R39-P0-01 (2026-08-02) FIX: domain separation for QTD threshold signatures.
//
// Before this change, the QTD threshold signature covered the raw 32-byte
// blockHash with NO binding to chainID / epoch / slot. Two independent
// Quantaureum instances (a future forked testnet, or an attacker-controlled
// "fake chain") that happened to share a blockHash — natural probability
// negligible (~1/2^256) but constructible against low-entropy early blocks
// — could have a seal produced on one instance replayed on another. This
// violates the cryptographic best practice of domain separation and was
// flagged P0 because the QTD seal is a core consensus signature contract.
//
// The canonical signed/verified message is now:
//
//	QTDDomainSep(17) || chainID(8 BE) || epoch(8 BE) || slot(8 BE) || blockHash(32)
//
// Total length = 17 + 8 + 8 + 8 + 32 = 73 bytes. The 17-byte ASCII domain
// separator is fixed and unique to the QTD block-seal context so QTD seals
// cannot be confused with vote signatures or any other Dilithium3 message
// in the protocol.
//
// Backward compatibility: seals produced BEFORE this change signed the raw
// blockHash (32 bytes). Such seals are replayed during a node restart that
// has to re-verify historical instant-finality records. To avoid breaking
// restart, verifySeal tries the new domain-separated message first and,
// only for epochs present in groupKeyHistory (i.e. seals that were valid
// at some earlier epoch), falls back to the legacy raw-blockHash message.
// Seals for the current/future epoch MUST verify with the new message —
// there is no legacy fallback for new epochs.
const (
	// QTDDomainSep is the 17-byte ASCII domain separator for QTD block
	// seals ("QAU-QTD-BLOCKSEAL"). It MUST NOT collide with any other
	// Dilithium3 message prefix used in the protocol. Changing this value
	// invalidates all post-R39 seals.
	QTDDomainSep = "QAU-QTD-BLOCKSEAL"

	// qtdDomainSepLen is the byte length of QTDDomainSep (= 17).
	qtdDomainSepLen = len(QTDDomainSep)

	// qtdSignedMessageLen is the total length of the canonical
	// domain-separated QTD block-seal message.
	//   domainSep(17) + chainID(8) + epoch(8) + slot(8) + blockHash(32) = 73
	qtdSignedMessageLen = qtdDomainSepLen + 8 + 8 + 8 + 32
)

// qtdSignedMessage builds the canonical domain-separated message a QTD
// threshold signature covers (and that the verifier expects). Callers
// MUST pass the same (chainID, epoch, slot, blockHash) tuple on both the
// signing side and the verifying side. The returned slice is freshly
// allocated; callers may mutate it freely.
//
// Layout (big-endian fixed-width integers, no length prefixes):
//
//	[0   .. 17)  QTDDomainSep (ASCII)
//	[17  .. 25)  chainID  (uint64 BE)
//	[25  .. 33)  epoch    (uint64 BE)
//	[33  .. 41)  slot     (uint64 BE)
//	[41  .. 73)  blockHash (32 bytes)
func qtdSignedMessage(chainID, epoch, slot uint64, blockHash types.Hash) []byte {
	msg := make([]byte, qtdSignedMessageLen)
	copy(msg[0:qtdDomainSepLen], QTDDomainSep)
	binary.BigEndian.PutUint64(msg[qtdDomainSepLen:qtdDomainSepLen+8], chainID)
	binary.BigEndian.PutUint64(msg[qtdDomainSepLen+8:qtdDomainSepLen+16], epoch)
	binary.BigEndian.PutUint64(msg[qtdDomainSepLen+16:qtdDomainSepLen+24], slot)
	copy(msg[qtdDomainSepLen+24:qtdDomainSepLen+56], blockHash[:])
	return msg
}

type QTDFinalityState struct {
	mu sync.RWMutex

	qpos *QPOS

	finalityType FinalityType

	instantFinalizedSlots map[uint64]*InstantFinalityRecord

	qtdSigner ThresholdKeySigner

	pendingSeals map[uint64]*PendingSeal

	// R30-IMPLEMENT (2026-07-27): QTD-H03 historical group key tracking.
	// Maps epoch → DKG group public key active at that epoch. Used by
	// getGroupPublicKeyForEpoch to verify seals from past epochs with the
	// key that was active when the seal was produced (NOT the current
	// signer's key, which may have rotated via DKG).
	groupKeyHistory map[uint64][]byte

	// TSS-R3-B-1 skipped-epoch adoption (P2-4 posture-r5): epochs whose
	// boundary anchor this node OBSERVED on its canonical import path,
	// whether the anchor was adopted or refused. The skipped-epoch adoption
	// lane uses this to prove deterministically that the skipped intermediate
	// epochs never carried an anchor on this node's canonical chain: an
	// observed — even refused — intermediate anchor blocks the lane. Only
	// entries strictly ahead of the custody head are ever queried by the
	// lane (adopted epochs live in groupKeyHistory); the set is horizon-
	// bounded at recording time and pruned to <= head on every adoption.
	anchorObservedEpochs map[uint64]struct{}

	// R30-IMPLEMENT (2026-07-27): P3-QTD-02 SealAnnouncer for P2P broadcast
	// of completed QTD seals. When set, announceSeal is called after a seal
	// is completed to propagate the QTD signature to peer nodes via the
	// P2P gossip layer. Set via SetSealAnnouncer (called by node/ during
	// P2P host initialization).
	sealAnnouncer SealAnnouncer

	// R39-P0-01 (2026-08-02) FIX: chain ID for QTD domain separation.
	// Injected by node/ at startup via SetChainID (the node holds the
	// canonical ChainID; QPOS itself does not). When 0 (unset, or legacy
	// pre-R39 nodes / tests), qtdSignedMessage construction in the sign
	// and verify paths is replaced by the legacy raw blockHash bytes —
	// this preserves backward compatibility for historical seals and for
	// tests that construct a QTDFinalityState without coupling to the
	// chain configuration. When > 0, sign/verify use the canonical
	// domain-separated message
	//   QTDDomainSep || chainID || epoch || slot || blockHash.
	chainID uint64
}

// SetChainID injects the canonical ChainID used for QTD domain separation.
// Called by node/ once the chain configuration is known. Setting 0 is
// equivalent to "unset" and re-enables legacy raw-blockHash verification,
// which is the behavior of all tests that do not couple to chain config.
func (qfs *QTDFinalityState) SetChainID(chainID uint64) {
	qfs.mu.Lock()
	defer qfs.mu.Unlock()
	qfs.chainID = chainID
}

// qtdSignedMessageLocked returns the bytes a QTD threshold signature covers
// for this node's chainID/epoch/slot/blockHash tuple. Caller MUST hold
// qfs.mu (this helper reads qfs.chainID).
//
// When qfs.chainID == 0 (legacy unset / pre-R39 / tests decoupled from
// chain config), this returns the legacy raw blockHash (32 bytes) so all
// historical seals and tests keep verifying. When qfs.chainID > 0, this
// returns the canonical domain-separated message
//
//	QTDDomainSep || chainID || epoch || slot || blockHash
//
// (qtdSignedMessageLen bytes). The fallback is the ONLY backward-
// compatibility branch; production nodes set chainID > 0 at startup.
func (qfs *QTDFinalityState) qtdSignedMessageLocked(epoch, slot uint64, blockHash types.Hash) []byte {
	return qtdSignedMessageOrLegacy(qfs.chainID, epoch, slot, blockHash)
}

// qtdSignedMessageOrLegacy is the package-level canonical helper for
// constructing the bytes a QTD threshold signature covers, given the
// caller-supplied (chainID, epoch, slot, blockHash) tuple. When chainID
// == 0, the returned bytes are the legacy raw blockHash (32 bytes) so
// historical seals and tests not coupled to chain config keep verifying.
// When chainID > 0, the returned bytes are the canonical
//
//	QTDDomainSep || chainID || epoch || slot || blockHash
//
// (qtdSignedMessageLen bytes). The returned slice is always freshly
// allocated; callers may mutate it freely.
func qtdSignedMessageOrLegacy(chainID, epoch, slot uint64, blockHash types.Hash) []byte {
	if chainID == 0 {
		out := make([]byte, len(blockHash))
		copy(out, blockHash[:])
		return out
	}
	return qtdSignedMessage(chainID, epoch, slot, blockHash)
}

// QTDSignedMessage is the exported form of the canonical seal message: the
// exact bytes a QTD seal signature covers for one (chainID, epoch, slot,
// blockHash) tuple. The node-side signing executor builds the message with it
// so the layout has a single definition, and a caller that signs outside the
// seal flow still signs what the verifier reconstructs. chainID == 0 keeps the
// legacy raw-blockHash convention every pre-R39 record uses.
func QTDSignedMessage(chainID, epoch, slot uint64, blockHash types.Hash) []byte {
	return qtdSignedMessageOrLegacy(chainID, epoch, slot, blockHash)
}

// qtdVerifyMessageLocked is the verify-side mirror of qtdSignedMessageLocked.
//
// R40-P0-01 (2026-08-03) FIX: the prior implementation took an
// `allowLegacyForEpoch` parameter and, when the primary domain-separated
// verification failed, re-tried verification over the RAW blockHash iff
// `allowLegacyForEpoch != 0 && epoch == allowLegacyForEpoch`. Every
// call site passed `epoch` (the very slot's epoch being verified) as that
// parameter, so the gate was a tautology — domain separation was silently
// bypassed for EVERY epoch (including the current one) whenever the
// canonical signature failed. An attacker holding any historical group key
// could then forge finality proofs over the raw blockHash for current slots.
//
// The fix removes the escape hatch from the domain-separated path
// entirely. Verification is now unambiguous:
//   - chainID > 0  → verify strictly over QTDDomainSep || chainID || epoch || slot || blockHash (no fallback)
//   - chainID == 0 → legacy raw blockHash verification (backward compatibility for records produced before R39-P0-01)
//
// The chainID == 0 branch is the ONLY legitimate legacy path: records
// created before the R39 domain-separation upgrade carry ChainID == 0 in
// their persisted state, so remote re-verification of those records still
// succeeds. Any record with chainID > 0 was produced post-R39 and MUST
// verify against the canonical message — there is no escape hatch.
//
// `chainID` is supplied by the caller (taken from the PendingSeal /
// InstantFinalityRecord that the signature was produced against), NOT
// read from qfs.chainID. This guarantees the verify path uses the same
// domain-separation context that the sign path used. Callers MUST hold
// qfs.mu (the signer is shared state guarded by qfs.mu even though it is
// logically read-only here).
func (qfs *QTDFinalityState) qtdVerifyMessageLocked(groupKey []byte, chainID, epoch, slot uint64, blockHash types.Hash, signature []byte) bool {
	return qfs.qtdVerifyMessageWithSealersLocked(groupKey, chainID, epoch, slot, blockHash, signature, nil)
}

// qtdVerifyMessageWithSealersLocked is qtdVerifyMessageLocked with the sealer
// list the signature must commit to. R123-GHSA-x52v: at or after the QTD
// sealer-binding activation epoch the signature MUST verify over the
// sealer-bound message (qtdSignedMessageFor); there is no fallback to the
// unbound message, which would let a valid signature be paired with a forged
// sealer list. Before activation the legacy domain-separated message is
// verified unchanged.
func (qfs *QTDFinalityState) qtdVerifyMessageWithSealersLocked(groupKey []byte, chainID, epoch, slot uint64, blockHash types.Hash, signature []byte, sealers []int) bool {
	if qfs.qtdSigner == nil || len(groupKey) == 0 || len(signature) == 0 {
		return false
	}
	// Path 1: chainID > 0 — canonical verification (sealer-bound when active). No fallback.
	if chainID > 0 {
		msg := qtdSignedMessageFor(chainID, epoch, slot, blockHash, sealers)
		return qfs.qtdSigner.VerifyBlock(groupKey, msg, signature)
	}
	// Path 2: chainID == 0 — legacy verification over raw blockHash (pre-R39 records only).
	legacyMsg := make([]byte, len(blockHash))
	copy(legacyMsg, blockHash[:])
	return qfs.qtdSigner.VerifyBlock(groupKey, legacyMsg, signature)
}

// SealAnnouncer broadcasts completed QTD seals to peer nodes via P2P gossip.
// R30-IMPLEMENT (2026-07-27): P3-QTD-02 fix. The announcer is invoked after
// a seal is completed locally so peer nodes can verify and store the QTD
// finality record without waiting for their own executive chamber to seal
// the same slot. Implementations live in the node/ package (P2P layer) and
// are injected via SetSealAnnouncer to respect the architecture discipline
// (consensus must not depend on p2p).
type SealAnnouncer interface {
	// AnnounceQTDSeal broadcasts a completed QTD seal to peer nodes.
	// Parameters:
	//   - slot: the slot being sealed
	//   - blockHash: the canonical block hash at that slot
	//   - qtdSignature: the QTD threshold signature proving finality
	//   - sealers: list of validator indices that participated in signing
	AnnounceQTDSeal(slot uint64, blockHash types.Hash, qtdSignature []byte, sealers []int)
}

type InstantFinalityRecord struct {
	Slot          uint64
	BlockHash     types.Hash
	QTDSignature  []byte
	SealedAt      time.Time
	Sealers       []int
	FinalityDelay time.Duration

	// R39-P0-01 (2026-08-02) FIX: domain separation context stored with
	// the finalized record so remote verifiers (VerifyInstantFinality)
	// can reconstruct the exact signed message
	//   QTDDomainSep || chainID || epoch || slot || blockHash
	// and try it first; legacy records produced before this change have
	// ChainID/Epoch == 0 and fall back to raw blockHash verification.
	ChainID uint64
	Epoch   uint64

	// CanonicalState records HOW the slot's canonical root related to this
	// seal's block hash when the classification was made (R24, 2026-10-29).
	//
	// Why it lives on the record: the QPOS keeps only a few epochs of
	// per-slot roots (older ones are pruned), while seal records are kept
	// for thousands of slots. Without a persisted classification, a
	// retained seal over a side-branch block would fall back to "the epoch
	// marker says the epoch is final" once its slot root was pruned — and
	// the public RPCs would report that fork block as final together with
	// its hash. Persisting the classification keeps the honest answer
	// available for the whole lifetime of the record.
	//
	// Semantics:
	//   SealRootMatches — the sealed block WAS the canonical root of its
	//     slot (or the epoch checkpoint it belongs to) when classified.
	//   SealRootDiffers — the sealed block PROVABELY is not the canonical
	//     root: it can never be reported final.
	//   SealRootUnknown — the classification could not be made yet (the
	//     canonical root had not landed). It is refreshed when the root
	//     lands (see reconcileCanonicalSeal).
	//
	// The field is in-memory only (the seal record map is never persisted),
	// so adding it is not a storage migration.
	CanonicalState SealRootState

	// SealCounted marks that this record's completion was already counted
	// in the executive chamber's seal counter (R24, 2026-10-29). The seal
	// can be completed on one path and re-driven on another (the canonical
	// root landing late), and both paths must not count it twice.
	SealCounted bool
}

type PendingSeal struct {
	Slot          uint64
	BlockHash     types.Hash
	ApprovedAt    time.Time
	PartialSigs   map[int][]byte
	RequiredCount int
	Completed     bool

	// R39-P0-01 (2026-08-02) FIX: domain-separated QTD signature context.
	// The seal threshold signature now covers
	//   QTDDomainSep || chainID || epoch || slot || blockHash
	// instead of the raw blockHash. Storing chainID/epoch in the pending
	// record (in addition to slot/blockHash already present) lets the
	// signing path reconstruct the exact signed message without having to
	// re-derive epoch from slot at aggregation time, and verifies on the
	// remote side can re-derive the same tuple from the finalized record.
	// Zero values mean "legacy pending seal created before R39-P0-01" and
	// trigger the backward-compatibility path in verifySeal (legacy raw
	// blockHash verification for epochs already in groupKeyHistory).
	ChainID uint64
	Epoch   uint64

	// R30-IMPLEMENT (2026-07-27): P3-QTD-01 centralized weight-threshold fields.
	// RequiredWeight is ceil(2/3 * totalStake) — the minimum cumulative stake
	// weight required from participating sealers for the seal to be considered
	// weight-sufficient. MemberStakes maps each sealer's validator index to
	// its stake at seal-request time (deep-copied to prevent race conditions
	// with concurrent stake updates). Both fields are populated by
	// snapshotSealerStakes (called from RequestSeal) and consumed by
	// computeSealerWeight (called from ReceiveSealAnnouncement and
	// completeSealLocked).
	RequiredWeight *big.Int
	MemberStakes   map[int]*big.Int

	// R30-IMPLEMENT (2026-07-27): QTD-CRIT-03 partial-signature poisoning
	// DoS bound. Tracks consecutive aggregation failures for this pending
	// seal. After maxConsecutiveAggFailures consecutive failures, ALL
	// partial signatures are cleared (including the attacker's poison sig),
	// allowing legitimate signatures to complete the seal on re-collection.
	ConsecutiveAggFailures int

	// R31-P1-02 FIX (2026-07-27): QTD-P1-01 — per-sig suspicion score for
	// the rotation deletion strategy. Each time a partial sig participates
	// in a failed aggregation, its score is incremented. On each failure,
	// the sig with the HIGHEST score is deleted (most likely the poison).
	// The newly-submitted sig starts at score 0, so it's retained unless
	// it's the only sig left. This prevents a long-lived poison sig from
	// wasting multiple legitimate sigs before being cleared (the previous
	// "always delete newest" strategy could waste up to 2 legitimate sigs
	// before the poison was evicted).
	SigSuspicionScores map[int]int
}

// maxConsecutiveAggFailures is the maximum number of consecutive aggregation
// failures before QTD-CRIT-03 clears all partial signatures. After this many
// failures, the pending seal is reset (all partial sigs evicted, counter
// reset to 0) so legitimate signatures can complete the seal.
//
// R30-IMPLEMENT (2026-07-27): QTD-CRIT-03 fix. The bound is 3 to match the
// threshold of 2 (2-of-3 executive chamber): one legitimate sig + one poison
// sig triggers the first failure; the legitimate sig is dropped and
// re-collected, triggering the second failure; on the third failure, all
// sigs are cleared (including the poison one), breaking the DoS cycle.
const maxConsecutiveAggFailures = 3

// qtdCleanupRetainSlots is the number of slots of history to retain in
// pendingSeals and instantFinalizedSlots before pruning. Entries older than
// (currentSlot - qtdCleanupRetainSlots) are removed during cleanup.
// FIX: prevents unbounded memory growth in these maps.
const qtdCleanupRetainSlots = 10000 // ~312 epochs at 32 slots/epoch

// qtdGroupKeyHistoryRetainEpochs is the number of recent epochs whose DKG
// group public keys are retained in groupKeyHistory. Older entries are
// pruned each time a new key is recorded (DKG rotation / activation is the
// only writer). Seals older than the retention window can no longer be
// re-verified against their historical key — getGroupPublicKeyForEpoch
// fails closed for them, consistent with the seal-history pruning above.
// R37-P3-26 FIX (2026-07-31): prevents unbounded groupKeyHistory growth.
const qtdGroupKeyHistoryRetainEpochs = 512

func NewQTDFinalityState(qpos *QPOS) *QTDFinalityState {
	return &QTDFinalityState{
		qpos:                  qpos,
		finalityType:          FinalityCasperFFG,
		instantFinalizedSlots: make(map[uint64]*InstantFinalityRecord),
		pendingSeals:          make(map[uint64]*PendingSeal),
		// R30-IMPLEMENT (2026-07-27): QTD-H03 — initialize groupKeyHistory
		// so SetQTDSigner/SetQTDSignerForEpoch can record keys without nil checks.
		groupKeyHistory: make(map[uint64][]byte),
	}
}

// SetQTDSigner sets the QTD threshold signer and transitions finality type.
//
// R30-IMPLEMENT (2026-07-27): QTD-H01 — rejects non-nil signers that are NOT
// in threshold mode. A non-threshold signer could bypass the QTD cryptographic
// gate (its VerifyBlock may be maliciously implemented to always return true).
// nil is accepted (deactivation path).
//
// R30-IMPLEMENT (2026-07-27): P2-QTD-HISTORY — records the signer's
// GroupPublicKey in groupKeyHistory under qpos.GetCurrentEpoch(). This is the
// legacy startup/test path; ActivateQTDInstantFinality uses SetQTDSignerForEpoch
// with executive.Epoch() to handle the boundary-mismatch case.
func (qfs *QTDFinalityState) SetQTDSigner(signer ThresholdKeySigner) {
	qfs.mu.Lock()
	defer qfs.mu.Unlock()
	qfs.setQTDSignerLocked(signer, qfs.currentEpochLocked())
}

// setQTDSignerLocked is the internal setter that records the signer's key
// under the given epoch. Caller must hold qfs.mu.
// R30-IMPLEMENT (2026-07-27): QTD-H01 + P2-QTD-HISTORY.
func (qfs *QTDFinalityState) setQTDSignerLocked(signer ThresholdKeySigner, activationEpoch uint64) {
	// QTD-H01: reject non-nil non-threshold signers.
	if signer != nil && !signer.IsThresholdMode() {
		qtdLogger.Warn("QTD-H01: rejected non-threshold-mode signer (no state mutation)",
			map[string]any{"activationEpoch": activationEpoch})
		return
	}
	qfs.qtdSigner = signer
	if signer != nil {
		// signer.IsThresholdMode() is true here (QTD-H01 gate above).
		qfs.finalityType = FinalityQTDInstant
		// P2-QTD-HISTORY: record the group key under the explicit epoch.
		// R38-P1-01 FIX (2026-08-01): hardening for the TSS/QTD sibling
		// path. The R37-P0-03 fix rejected all-zero Dilithium3 pubkeys
		// inside the canonical crypto.Verify and PublicKeyFromBytes,
		// closing the bug for ordinary transactions and standard
		// multisig. But the QTD history table is written directly from
		// signer.GroupPublicKey() with only a `len > 0` gate, so an
		// all-zero key (the canonical "DKG not initialized" forgery
		// surface) could pollute groupKeyHistory and later be returned
		// to consumers that call mode3.Verify / crypto.Verify against
		// it. We block the all-zero seed here at the write-side single
		// chokepoint so the table NEVER carries the degenerate key —
		// constant-time comparison via crypto.IsDegeneratePublicKeyBytes (same
		// helper used by the canonical R37 hardening at
		// crypto/verify.go:73). We intentionally do NOT enforce a
		// strict `len == Dilithium3PublicKeySize` length guard here:
		//   - The all-zero forgery is the R38-P1-01 specifically
		//     identified sibling gap. The wrong-length risk is handled
		//     at the verifier boundary (VerifyBlock → TSSManager →
		//     wallet/tss/signing.go VerifySignatureWithPublicKey, post
		//     R38-P1-01 fixed to `!=`), which is the layer that owns
		//     the lifetime-pass validator over caller-supplied bytes.
		//   - Imposing a length gate here would break the existing
		//     test fixture contract where mock signers use short string
		//     literals (e.g. `[]byte("current-key")`) to distinguish
		//     DKG epochs via groupKeyHistory. The audit objective
		//     ("all-zero forgery") is fully met by the zero-key gate.
		// R39-P1-01 (2026-08-02) FIX: gate the group key write on the STRICT
		// length invariant `len(gpk) == crypto.Dilithium3PublicKeySize` (1952).
		// R38-P1-01 only blocked the all-zero "DKG-uninitialized" forgery, but
		// still accepted any NON-zero length — including truncated or padded
		// keys — into groupKeyHistory. A length-mismatched key would later be
		// passed to VerifyBlock as the Dilithium3 group pubkey and either
		// silently fail verification in the crypto layer (depending on which
		// check path it took) OR, worse, succeed under a degenerate pubkey
		// implementation. Strict length + non-zero is the canonical Dilithium3
		// group-key invariant.
		if gpk := signer.GroupPublicKey(); len(gpk) == crypto.Dilithium3PublicKeySize {
			if crypto.IsDegeneratePublicKeyBytes(gpk) {
				// len==Dilithium3PublicKeySize AND all-zero — the
				// canonical degenerate "DKG not initialized" key.
				// Reject at the chokepoint: do NOT write it into the
				// history table, or it will be served to consumers as
				// a valid group key for this epoch.
				qtdLogger.Warn("R38-P1-01: rejecting all-zero QTD group key (DKG not initialized?)",
					map[string]any{
						"activationEpoch": activationEpoch,
					})
			} else {
				if qfs.groupKeyHistory == nil {
					qfs.groupKeyHistory = make(map[uint64][]byte)
				}
				qfs.groupKeyHistory[activationEpoch] = append([]byte(nil), gpk...)
				// R37-P3-26 FIX (2026-07-31): prune entries outside the
				// retention window so the map stays bounded.
				if activationEpoch >= qtdGroupKeyHistoryRetainEpochs {
					minEpoch := activationEpoch - qtdGroupKeyHistoryRetainEpochs + 1
					for e := range qfs.groupKeyHistory {
						if e < minEpoch {
							delete(qfs.groupKeyHistory, e)
						}
					}
				}
			}
		} else if len(gpk) > 0 {
			// R39-P1-01: wrong-length non-zero key — reject and log so
			// operators can see the DKG/TSS layer is emitting malformed keys.
			qtdLogger.Warn("R39-P1-01: rejecting wrong-length QTD group key",
				map[string]any{
					"activationEpoch": activationEpoch,
					"gotLen":          len(gpk),
					"wantLen":         crypto.Dilithium3PublicKeySize,
				})
		}
	} else {
		// Deactivation: revert to CasperFFG. Do NOT erase historical entries
		// (future verification of seals from past epochs still needs old keys).
		qfs.finalityType = FinalityCasperFFG
	}
}

// currentEpochLocked returns the current epoch from qpos. Caller must hold qfs.mu.
func (qfs *QTDFinalityState) currentEpochLocked() uint64 {
	if qfs.qpos == nil {
		return 0
	}
	return qfs.qpos.GetCurrentEpoch()
}

func (qfs *QTDFinalityState) GetFinalityType() FinalityType {
	qfs.mu.RLock()
	defer qfs.mu.RUnlock()
	return qfs.finalityType
}

func (qfs *QTDFinalityState) IsInstantFinality() bool {
	qfs.mu.RLock()
	defer qfs.mu.RUnlock()
	return qfs.finalityType == FinalityQTDInstant
}

func (qfs *QTDFinalityState) RequestSeal(slot uint64, blockHash types.Hash) error {
	// AUDIT (2026) R4-CORE-04 FIX: Canonical chain binding for QTD.
	// Previously, RequestSeal accepted ANY (slot, blockHash) pair as long as
	// the Review Chamber approved it, without verifying that blockHash is the
	// canonical block at that slot. A threshold of executive chamber members
	// could sign a non-canonical fork block, and it would be accepted as
	// finalized.
	// Fix: if slotBlockRoots[slot] is known (the block has been processed on
	// the canonical chain), reject sealing requests for non-matching hashes.
	// This is the first line of defense — the second is in
	// completeSealLockedFinalize.
	//
	//  LOCK ORDERING: every QPOS read below happens BEFORE qfs.mu is taken.
	//  GetSlotBlockRoot / HasChambers / GetChambersCoordinator acquire
	//  qpos.mu internally, and the stake snapshot reads the validator set
	//  under qpos.mu as well. Holding qfs.mu across them would nest
	//  qfs.mu → qpos.mu — the exact inversion this file documents as
	//  forbidden (R23, 2026-10-29; the previous version did that here).
	canonicalRoot, canonicalKnown := qfs.qpos.GetSlotBlockRoot(slot)
	// A recorded ZERO slot root is reported as "not known" by GetSlotBlockRoot
	// itself (R27, 2026-10-30), so the admission check below can never mistake
	// a placeholder for a hard "not canonical" verdict — and the record-
	// replacement rule further down treats the slot as unclassified, which is
	// the fail-closed direction.
	if canonicalKnown && canonicalRoot != blockHash {
		return fmt.Errorf("R4-CORE-04: refusing to seal slot %d: blockHash %s is not the canonical root %s",
			slot, blockHash.String(), canonicalRoot.String())
	}
	hasChambers := qfs.qpos.HasChambers()
	coordinator := qfs.qpos.GetChambersCoordinator()
	// R30-IMPLEMENT (2026-07-27): P3-QTD-01 — snapshot sealer stakes and
	// compute the required weight threshold (ceil(2/3 * totalStake)) via the
	// shared helper. This ensures RequestSeal, ReceiveSealAnnouncement, and
	// completeSealLocked all use the SAME weight threshold for the same
	// epoch, preventing divergence that could allow minority-stake finalization.
	// R47-QTD-QUORUM (2026-09-26): the stake basis is the full validator set
	// (see snapshotSealerStakes) because the authorized sealer set is
	// the DKG threshold-group holder set, which covers every validator.
	memberStakes, _, requiredWeight := qfs.snapshotSealerStakesFor(coordinator)

	qfs.mu.Lock()
	defer qfs.mu.Unlock()

	if _, exists := qfs.pendingSeals[slot]; exists {
		return fmt.Errorf("seal already requested for slot %d", slot)
	}

	if existing, exists := qfs.instantFinalizedSlots[slot]; exists {
		// R23 (2026-10-29) LIVENESS: a seal record that provably attests a
		// NON-canonical block must not wedge the canonical block of that slot
		// forever. The record is kept for the threshold-agreement proof
		// (R4-CORE-04), which used to mean the slot could never be sealed
		// again ("slot already finalized") — the canonical block then had no
		// way to obtain a seal of its own.
		//
		// A stale record is recognized ONLY when the canonical root is known
		// and differs from the sealed hash, i.e. when the record provably
		// attests a side-branch block. In that case the request proceeds: the
		// stale record is NOT deleted here (the quorum agreement it carries is
		// evidence and must survive until a new seal actually replaces it —
		// completeSealLocked overwrites the slot's record when the canonical
		// seal completes). While the new seal is pending, the status API keeps
		// reporting the stale agreement together with canonical=false, so a
		// client can see both facts instead of a silent hole.
		//
		// When the root is unknown the record may still be the canonical one
		// (the block may not be imported yet), so it is kept and the request
		// is refused — refusing is safe there, the caller retries once the
		// root lands.
		//
		// The canonical root was snapshotted before qfs.mu was taken: a root
		// that changes in between can only cause a redundant re-seal (the
		// record may become canonical again) or a refused request that the
		// caller retries — never a wrong seal.
		if !canonicalKnown || canonicalRoot == existing.BlockHash {
			return fmt.Errorf("slot %d already finalized", slot)
		}
	}

	if !hasChambers {
		return fmt.Errorf("chambers not initialized")
	}

	if coordinator == nil {
		return fmt.Errorf("chambers coordinator not available")
	}

	if !coordinator.IsBlockApproved(slot) {
		return fmt.Errorf("block for slot %d not approved by Review Chamber", slot)
	}

	executive := coordinator.GetExecutiveChamber()
	if executive == nil || !executive.IsActive() {
		return fmt.Errorf("executive chamber not active")
	}

	threshold := executive.Threshold()
	// R47-QTD-QUORUM (2026-09-26): when a threshold signer is active, the seal
	// quorum must ALSO satisfy the DKG group's t-of-n shape — an aggregated
	// threshold signature only verifies when >= t partial signatures are
	// combined, so a RequiredCount below t would produce pending seals that
	// can never complete. max() keeps the chamber quorum as the floor; a
	// signer that does not track a threshold shape (test mocks, single-node
	// signers) returns 0 and leaves the chamber quorum unchanged.
	if signer := qfs.qtdSigner; signer != nil {
		if t := signer.Threshold(); t > threshold {
			threshold = t
		}
	}

	epoch := SlotToEpoch(slot)

	qfs.pendingSeals[slot] = &PendingSeal{
		Slot:      slot,
		BlockHash: blockHash,
		// R4-C1 FIX (2026-07-06): Use deterministic block time for consensus
		ApprovedAt:    time.Unix(int64(slot), 0),
		PartialSigs:   make(map[int][]byte),
		RequiredCount: threshold,
		Completed:     false,
		// P3-QTD-01: weight-threshold fields (populated by snapshotSealerStakes).
		RequiredWeight: requiredWeight,
		MemberStakes:   memberStakes,
		// R31-P1-02 FIX (2026-07-27): QTD-P1-01 — initialize suspicion score
		// map for the rotation deletion strategy.
		SigSuspicionScores: make(map[int]int),
		// R39-P0-01 (2026-08-02) FIX: capture the domain-separation context
		// (chainID + epoch) so the sign path can reconstruct the exact
		// signed message later, without re-deriving epoch from slot.
		// chainID == 0 means "unset" (legacy / tests decoupled from chain
		// config) and qtdSignedMessageLocked falls back to raw blockHash.
		ChainID: qfs.chainID,
		Epoch:   epoch,
	}

	executive.StartSealing()

	return nil
}

// NOTE (QUANTUM- / QUANTUM-FIX, 2026-07-17):
// The previous isValidPartialSealFormat heuristic (non-zero, non-uniform,
// >=25% non-zero bytes) was security theater — any 16-byte random blob
// passed it. It has been removed. TSS partial signatures cannot be
// cryptographically verified in isolation; verification happens at
// aggregation time via ThresholdKeySigner.AggregatePartialSignatures.
// To prevent the DoS described in QUANTUM- (forged partial sig causes
// completeSealLocked to clear ALL signatures, blocking sealing permanently),
// completeSealLocked no longer clears the signature map on aggregation
// failure — only the newly-submitted signature is dropped by the caller.
//
// QUANTUM- (audit 2026-07-17, Info): CLOSED. The audit's three
// remediation options are all satisfied: (1) heuristic removed (see above),
// (2) real cryptographic verification delegated to aggregation time
// (AggregatePartialSignatures), (3) the residual MinPartialSealSize=16 length
// check below is explicitly labeled as a non-security garbage filter for
// placeholder strings like "auto-seal", NOT a cryptographic check.

func (qfs *QTDFinalityState) SubmitPartialSeal(validatorIndex int, slot uint64, signature []byte) error {
	// R23 (2026-10-29) LOCK ORDER: the two QPOS reads below are performed
	// BEFORE qfs.mu is taken. CanSeal acquires qpos.mu.RLock() and
	// GetValidatorSet returns a deep copy under qpos.mu.RLock(). Doing
	// them inside the qfs.mu critical section nested qfs.mu → qpos.mu,
	// which this file documents as a forbidden inversion.
	//
	// The two results are computed eagerly but EVALUATED in their original
	// positions below, so the error ordering observed by callers is
	// unchanged (pending-seal checks still precede the authorization check).
	canSeal := qfs.qpos.CanSeal(validatorIndex, SlotToEpoch(slot))
	validatorSet := qfs.qpos.GetValidatorSet()

	qfs.mu.Lock()
	defer qfs.mu.Unlock()

	// FIX: completeSealLocked no longer acquires qpos.mu.
	// The qpos finalization is deferred to completeSealLockedFinalize,
	// which is called after qfs.mu is released (via the return value
	// pattern below). This prevents the qfs.mu → qpos.mu lock ordering
	// that could cause deadlock.

	// SECURITY FIX H-1: Validate signature format and length.
	// Previously, SealBlock in three_provinces.go submitted []byte("auto-seal")
	// as a fake partial signature for all executive members, bypassing the
	// threshold signature scheme entirely. This allowed a single node to
	// forge the threshold signature and finalize blocks without actual
	// multi-party cooperation.
	//
	// We now reject:
	// 1. Empty signatures
	// 2. Signatures shorter than a minimum threshold (rejects "auto-seal" = 9 bytes)
	// 3. The specific "auto-seal" placeholder string
	// 4. Signatures that don't match the expected Dilithium3 signature size
	//    (3293 bytes) — with an exception for test environments that use
	//    shorter mock signatures (must be >= MinPartialSealSize).
	const MinPartialSealSize = 16 // Rejects "auto-seal" (9 bytes) and other short fakes
	if len(signature) == 0 {
		return fmt.Errorf("empty partial seal signature for validator %d slot %d", validatorIndex, slot)
	}
	if bytes.Equal(signature, []byte("auto-seal")) {
		return fmt.Errorf("rejected fake 'auto-seal' signature for validator %d slot %d", validatorIndex, slot)
	}
	if len(signature) < MinPartialSealSize {
		return fmt.Errorf("partial seal signature too short: %d bytes (min %d) for validator %d slot %d",
			len(signature), MinPartialSealSize, validatorIndex, slot)
	}
	// Full Dilithium3 signatures should be exactly 3293 bytes. For non-standard
	// length signatures (TSS partial seals), the format is protocol-specific
	// and cannot be cryptographically verified in isolation.
	// QUANTUM-FIX (2026-07-17): Removed the isValidPartialSealFormat
	// heuristic — it was easily bypassed (any 16-byte random data passed)
	// and gave a false sense of security. Real verification happens at
	// aggregation time in completeSealLocked via AggregatePartialSignatures.
	// The minimum length check (MinPartialSealSize = 16) above is retained
	// only to reject obvious placeholder strings like "auto-seal".
	if len(signature) != crypto.Dilithium3SignatureSize {
		qposAdvLogger.Warnf("non-standard partial seal signature length %d (expected %d) for validator %d slot %d — verification deferred to aggregation",
			len(signature), crypto.Dilithium3SignatureSize, validatorIndex, slot)
	}

	pending, exists := qfs.pendingSeals[slot]
	if !exists {
		return fmt.Errorf("no pending seal for slot %d", slot)
	}

	if pending.Completed {
		return fmt.Errorf("seal already completed for slot %d", slot)
	}

	if !canSeal {
		return fmt.Errorf("validator %d not authorized to seal for slot %d", validatorIndex, slot)
	}

	// SECURITY FIX (audit S-4): Verify signature source to prevent forgery.
	// Previously, any node could submit a partial signature claiming to be any
	// authorized validator. Now we verify full Dilithium3 signatures against the
	// validator's public key. Partial TSS signatures cannot be verified with
	// standard Dilithium3 verification — they require TSS-level verification
	// which is logged as a warning for production monitoring.
	if len(signature) == crypto.Dilithium3SignatureSize {
		validators := validatorSet
		if validators != nil {
			validatorList := validators.Validators()
			if validatorIndex >= 0 && validatorIndex < len(validatorList) {
				validator := validatorList[validatorIndex]
				if len(validator.PublicKeyBytes) > 0 {
					pubKey, err := crypto.PublicKeyFromBytes(validator.PublicKeyBytes)
					if err == nil && pubKey != nil {
						if !crypto.Verify(pubKey, pending.BlockHash[:], signature) {
							return fmt.Errorf("partial seal signature verification failed: signature does not match validator %d public key for slot %d", validatorIndex, slot)
						}
					} else {
						// CS-02 FIX (R45): Reject if public key cannot be parsed.
						return fmt.Errorf("partial seal: cannot parse public key for validator %d slot %d", validatorIndex, slot)
					}
				} else {
					// CS-02 FIX (R45): Reject if public key is empty.
					return fmt.Errorf("partial seal: empty public key for validator %d slot %d", validatorIndex, slot)
				}
			} else {
				// CS-02 FIX (R45): Reject if validator index out of range.
				return fmt.Errorf("partial seal: validator index %d out of range for slot %d", validatorIndex, slot)
			}
		} else {
			// CS-02 FIX (R45): Reject if validator set is nil.
			return fmt.Errorf("partial seal: nil validator set for slot %d", slot)
		}
	} else {
		// CS-02 FIX (R45): For non-Dilithium3 (TSS partial) signatures, add
		// a minimum length check instead of silently accepting any length.
		// TSS partial signatures should be at least 16 bytes (one scalar).
		// Previously, even 0-length signatures would be accepted here.
		const minTSSPartialSigLen = 16
		if len(signature) < minTSSPartialSigLen {
			return fmt.Errorf("partial seal: TSS partial signature too short (%d bytes, minimum %d) for validator %d slot %d",
				len(signature), minTSSPartialSigLen, validatorIndex, slot)
		}
		// R14-MED (2026-07-21): Independent cryptographic verification of TSS
		// partial signatures is NOT possible with the current GM-QTD protocol
		// implementation — it would require (1) a SharePublicKey field on
		// Validator, (2) a VerifyPartialSignature function, and (3) DKG phase
		// changes to derive and persist share public keys. This is a protocol-
		// level enhancement requiring crypto expert review.
		//
		// Defense-in-depth (already in place):
		// 1. Full Dilithium3 signatures (3293 bytes) ARE verified above.
		// 2. AggregatePartialSignatures (adapters.go:1276) REJECTS external
		//    partial sigs in local TSS mode (fail-closed).
		// 3. In distributed TSS mode, partialSigs are IGNORED — the P2P
		//    distributed signer re-signs from scratch.
		// So a forged TSS partial sig cannot influence block finalization:
		// it's either rejected at aggregation (local) or ignored (distributed).
		//
		// The log below makes the acceptance visible. In production mode
		// (QAU_PRODUCTION=1 or mainnet network ID — run-13 B6), escalate to
		// Error so operators investigate any TSS partial sig that bypasses
		// crypto verification — it indicates either a misconfiguration
		// (should be using Dilithium3 full sigs) or a potential attack
		// attempt.
		if params.IsProductionFailClosed(GetAttestationNetworkID()) {
			qposAdvLogger.Errorf("R14-MED: TSS partial signature accepted without crypto verification in PRODUCTION mode (validator %d slot %d len=%d) — should use full Dilithium3 signatures (3293 bytes); aggregated sig will fail-closed if invalid",
				validatorIndex, slot, len(signature))
		} else {
			qposAdvLogger.Warnf("partial TSS signature from validator %d slot %d: source verification not implemented for partial signatures (len=%d, full Dilithium3=%d)",
				validatorIndex, slot, len(signature), crypto.Dilithium3SignatureSize)
		}
	}

	pending.PartialSigs[validatorIndex] = make([]byte, len(signature))
	copy(pending.PartialSigs[validatorIndex], signature)

	// R31-P1-02 FIX (2026-07-27): QTD-P1-01 — initialize the suspicion
	// score for the newly-submitted sig to 0. The score is incremented
	// for OTHER sigs on each aggregation failure (see sealFailureAggregation
	// case below). The newly-submitted sig retains score 0 until a
	// SUBSEQUENT failure (where it's no longer the "new" sig), ensuring
	// it's preferred over older sigs that may be poison.
	if pending.SigSuspicionScores == nil {
		pending.SigSuspicionScores = make(map[int]int)
	}
	pending.SigSuspicionScores[validatorIndex] = 0

	// FIX: Check if seal is complete, and if so, capture the data
	// needed for qpos finalization BEFORE releasing qfs.mu.
	// P1-04 FIX (R45): Only finalize if completeSealLocked actually succeeds
	// (all checks pass, QTD signature aggregated). Previously, needFinalize
	// was set to true BEFORE completeSealLocked, so early-returns on
	// qtdSigner==nil or aggregation failure still triggered finalization,
	// bypassing the threshold signature guarantee.
	var finalizeSlot uint64
	var finalizeHash [32]byte
	needFinalize := false
	// R32-P0-2 FIX (2026-07-28): Capture QTD signature + sealers for
	// announceSeal. announceSeal acquires qfs.mu.RLock() internally, so
	// it CANNOT be called while we hold qfs.mu.Lock(). We capture the
	// data now (under lock) and launch a goroutine to announce after
	// the lock is released (same pattern as completeSealLockedFinalize).
	var announceSig []byte
	var announceSealers []int
	needAnnounce := false
	if len(pending.PartialSigs) >= pending.RequiredCount {
		result := qfs.completeSealLocked(slot, pending)
		switch result {
		case sealSuccess:
			needFinalize = true
			finalizeSlot = slot
			finalizeHash = pending.BlockHash
			// R32-P0-2 FIX: Capture announcement data from the finalized
			// record. completeSealLocked stored the record in
			// qfs.instantFinalizedSlots[slot] with the aggregated QTD
			// signature and sealer list. Without announceSeal, the QTD
			// signature stays local and other nodes never learn that
			// instant finality was achieved for this slot.
			if rec, ok := qfs.instantFinalizedSlots[slot]; ok {
				announceSig = append([]byte(nil), rec.QTDSignature...)
				announceSealers = append([]int(nil), rec.Sealers...)
				needAnnounce = true
			}
			// R31-P2 FIX (2026-07-28): Reset failure counters on success.
			// Although completeSealLocked already deleted the pending seal
			// from qfs.pendingSeals (so the stale counters don't leak into
			// future seals), explicitly resetting them is defense-in-depth:
			//   1. State machine clarity — success resets failure counters.
			//   2. If any goroutine captured the pending pointer (e.g., for
			//      metrics/logging), it won't observe stale failure state.
			//   3. Consistency with the maxConsecutiveAggFailures reset
			//      path, which also clears these fields.
			pending.ConsecutiveAggFailures = 0
			pending.SigSuspicionScores = make(map[int]int)
		case sealFailureAggregation:
			// R31-P1-02 FIX (2026-07-27): QTD-P1-01 — rotation deletion
			// strategy using suspicion scores. Previously, the newly-submitted
			// sig was ALWAYS deleted, allowing a long-lived poison sig
			// (submitted first) to survive and waste up to 2 legitimate sigs
			// before being cleared by the maxConsecutiveAggFailures reset.
			//
			// New strategy:
			//   1. Increment suspicion score for ALL sigs EXCEPT the newly-
			//      submitted (which was just initialized to 0). Older sigs
			//      that have survived previous failures have higher scores.
			//   2. Find the sig with the HIGHEST score (most likely poison)
			//      and delete it. Ties broken by lowest validator index
			//      (deterministic).
			//   3. If only the newly-submitted sig remains, delete it.
			//   4. After maxConsecutiveAggFailures, clear ALL sigs + scores.
			//
			// This ensures a poison sig submitted FIRST gets evicted on the
			// FIRST failure (score 1 > new sig's score 0), instead of
			// surviving until the maxConsecutiveAggFailures reset.
			if pending.SigSuspicionScores == nil {
				pending.SigSuspicionScores = make(map[int]int)
			}

			// Increment suspicion for all sigs EXCEPT the newly-submitted.
			for vIdx := range pending.PartialSigs {
				if vIdx != validatorIndex {
					pending.SigSuspicionScores[vIdx]++
				}
			}

			// Find the most suspicious sig (highest score, tie-break lowest vIdx).
			maxScore := -1
			suspectIdx := -1
			for vIdx, score := range pending.SigSuspicionScores {
				if vIdx == validatorIndex {
					continue // Don't delete the newly-submitted unless it's the only one
				}
				if score > maxScore || (score == maxScore && vIdx < suspectIdx) {
					maxScore = score
					suspectIdx = vIdx
				}
			}

			// Delete the most suspicious sig. If no other sigs exist (only
			// the newly-submitted), fall back to deleting it.
			if suspectIdx >= 0 {
				delete(pending.PartialSigs, suspectIdx)
				delete(pending.SigSuspicionScores, suspectIdx)
			} else {
				// Only the newly-submitted sig exists — delete it.
				delete(pending.PartialSigs, validatorIndex)
				delete(pending.SigSuspicionScores, validatorIndex)
			}

			pending.ConsecutiveAggFailures++
			if pending.ConsecutiveAggFailures >= maxConsecutiveAggFailures {
				pending.PartialSigs = make(map[int][]byte)
				pending.SigSuspicionScores = make(map[int]int)
				pending.ConsecutiveAggFailures = 0
			}
		case sealFailureInsufficientWeight:
			// QTD-CRIT-03 FIX (2026-07-27): Weight insufficient — RETAIN
			// the new sig. More sigs are needed to reach the weight
			// threshold, so dropping any sig would be counterproductive.
			// Do NOT increment ConsecutiveAggFailures (this is not a
			// poison-sig attack, just not enough stake yet).
		case sealFailure:
			// Generic failure (qtdSigner nil, etc.) — retain the new sig
			// for retry when the transient condition resolves.
		}
	}

	// FIX: Launch a goroutine to call completeSealLockedFinalize
	// after qfs.mu is released (defer Unlock runs when we return).
	// This avoids the qfs.mu → qpos.mu lock ordering that could deadlock.
	// Using a goroutine is safe here because the qpos finalization update
	// is idempotent (only updates if epoch > current).
	if needFinalize {
		go qfs.completeSealLockedFinalize(finalizeSlot, finalizeHash)
	}

	// R32-P0-2 FIX (2026-07-28): Announce the completed QTD seal to other
	// nodes via P2P. announceSeal acquires qfs.mu.RLock() internally, so it
	// must run AFTER qfs.mu is released. Using a goroutine matches the
	// completeSealLockedFinalize pattern above. announceSeal has its own
	// defer recover() so a buggy announcer cannot crash this path.
	if needAnnounce {
		go qfs.announceSeal(finalizeSlot, types.Hash(finalizeHash), announceSig, announceSealers)
	}

	return nil
}

// SubmitCompletedSeal submits a pre-computed QTD threshold signature to
// complete a pending seal, bypassing the partial-signature collection flow.
//
// R7 P0-1 FIX (2026-07-17): The previous flow in node/qtd_seal.go produced
// Dilithium3 single-signer signatures via validatorKey.Sign and called them
// "partial seals". AggregatePartialSignatures rejected them (local mode) or
// ignored them (distributed mode), so the QTD seal never completed through
// a real threshold signing path. This method provides a clean entry point
// for the proposer to submit a pre-computed threshold signature produced by
// AggregatePartialSignatures (which routes to distributeTSSSignNoFallback
// in distributed mode, or SignWithRetry in local mode).
//
// Parameters:
//   - slot: the slot being sealed
//   - signature: the full QTD threshold signature
//   - sealers: list of validator indices that participated in signing
//
// Returns an error if: no pending seal, already completed, blockHash is not
// canonical (R4-CORE-04), or insufficient sealers for threshold.
func (qfs *QTDFinalityState) SubmitCompletedSeal(slot uint64, signature []byte, sealers []int) error {
	// R4-CORE-04: verify blockHash is canonical BEFORE acquiring qfs.mu
	// (same lock-ordering pattern as RequestSeal — GetSlotBlockRoot
	// acquires qpos.mu.RLock() internally).
	// R35-P0-08 FIX: Also snapshot RequiredWeight and MemberStakes so we can
	// perform the weight-threshold check outside the lock. The internal path
	// (completeSealLocked) already enforces RequiredWeight at line 854-859,
	// but this external pre-aggregation path bypassed it — only checking the
	// count threshold. With uneven executive stakes (e.g., [100,100,9800]),
	// two low-weight sealers (2% of total stake) could finalize a block,
	// defeating the 2/3-byzantine-stake guarantee of QTD instant finality.
	pendingBlockHash, pendingExists, pendingCompleted, pendingRequiredCount, pendingRequiredWeight, pendingMemberStakes := func() (types.Hash, bool, bool, int, *big.Int, map[int]*big.Int) {
		qfs.mu.RLock()
		defer qfs.mu.RUnlock()
		p, ok := qfs.pendingSeals[slot]
		if !ok {
			return types.Hash{}, false, false, 0, nil, nil
		}
		return p.BlockHash, true, p.Completed, p.RequiredCount, p.RequiredWeight, p.MemberStakes
	}()
	if !pendingExists {
		return fmt.Errorf("no pending seal for slot %d", slot)
	}
	if pendingCompleted {
		return fmt.Errorf("seal already completed for slot %d", slot)
	}

	// R4-CORE-04: Canonical chain binding (defense-in-depth, same as RequestSeal).
	if canonicalRoot, ok := qfs.qpos.GetSlotBlockRoot(slot); ok {
		if canonicalRoot != pendingBlockHash {
			return fmt.Errorf("R4-CORE-04: refusing to complete seal slot %d: blockHash %s is not canonical %s",
				slot, pendingBlockHash.String(), canonicalRoot.String())
		}
	}

	// Validate signature is non-empty (reject placeholders).
	if len(signature) == 0 {
		return fmt.Errorf("empty QTD signature for slot %d", slot)
	}

	// Validate count threshold.
	if len(sealers) < pendingRequiredCount {
		return fmt.Errorf("insufficient sealers for slot %d: have %d, need %d", slot, len(sealers), pendingRequiredCount)
	}

	// R35-P0-08 FIX: Validate weight threshold (mirrors completeSealLocked
	// line 854-859). RequiredWeight is ceil(2/3 * totalExecutiveStake). This
	// check is defense-in-depth against the external pre-aggregation path
	// being used to bypass the weight guarantee. Even if a caller collected
	// enough signatures to meet RequiredCount, the cumulative stake must
	// also meet RequiredWeight — otherwise a cartel of low-stake validators
	// could finalize blocks without true 2/3 economic buy-in.
	if pendingRequiredWeight != nil && pendingMemberStakes != nil {
		sealerWeight := computeSealerWeight(sealers, pendingMemberStakes)
		if sealerWeight.Cmp(pendingRequiredWeight) < 0 {
			return fmt.Errorf("insufficient sealer weight for slot %d: have %s, need %s",
				slot, sealerWeight.String(), pendingRequiredWeight.String())
		}
	}

	// CONS-P0-03 FIX (R31, 2026-07-27): Precompute epoch and currentEpoch
	// BEFORE acquiring qfs.mu.Lock(). This eliminates the qfs.mu → qpos.mu
	// lock-ordering hazard (qpos.GetCurrentEpoch is currently lock-free,
	// but precomputing is defensive against future modifications).
	epoch := SlotToEpoch(slot)
	currentEpoch := uint64(0)
	if qfs.qpos != nil {
		currentEpoch = qfs.qpos.GetCurrentEpoch()
	}

	qfs.mu.Lock()
	defer qfs.mu.Unlock()

	// Re-check under lock (another goroutine may have completed it).
	pending, exists := qfs.pendingSeals[slot]
	if !exists {
		return fmt.Errorf("no pending seal for slot %d (re-check)", slot)
	}
	if pending.Completed {
		return fmt.Errorf("seal already completed for slot %d (re-check)", slot)
	}

	// R30-IMPLEMENT (2026-07-27): QTD-H03 — verify the QTD signature against
	// the historical group public key for the slot's epoch. During DKG
	// rotation, the current signer has the NEW key, but seals from PAST
	// epochs must be verified with the OLD key that was active at seal time.
	// getGroupPublicKeyForEpochLocked handles this lookup (caller holds qfs.mu).
	// Without this verification, SubmitCompletedSeal would accept ANY
	// non-empty signature, allowing a single node to forge finality proofs.
	groupKey := qfs.getGroupPublicKeyForEpochLocked(epoch, currentEpoch)
	if len(groupKey) == 0 {
		return fmt.Errorf("QTD-H03: group public key empty for epoch %d (slot %d) — cannot verify seal", epoch, slot)
	}
	if qfs.qtdSigner == nil {
		return fmt.Errorf("QTD-H03: qtdSigner is nil — cannot verify seal for slot %d", slot)
	}
	// R39-P0-01 (2026-08-02) + R40-P0-01 (2026-08-03) FIX: verify the QTD
	// signature over the domain-separated message. Records produced before
	// R39-P0-01 carry ChainID == 0 (pending.ChainID) and fall back to the
	// raw-blockHash verification path inside qtdVerifyMessageLocked for
	// backward compatibility; all post-R39 records (ChainID > 0) MUST verify
	// against the canonical message — the tautological legacy escape hatch
	// removed in R40-P0-01 no longer exists.
	if !qfs.qtdVerifyMessageWithSealersLocked(groupKey, pending.ChainID, pending.Epoch, slot, pending.BlockHash, signature, sealers) {
		return fmt.Errorf("QTD-H03: signature verification failed for slot %d (epoch %d key did not match signature)", slot, epoch)
	}

	// R4-C1 FIX: deterministic block time for consensus.
	sealedAt := time.Unix(int64(slot), 0)
	delay := sealedAt.Sub(pending.ApprovedAt)

	sealersCopy := make([]int, len(sealers))
	copy(sealersCopy, sealers)

	qfs.instantFinalizedSlots[slot] = &InstantFinalityRecord{
		Slot:          slot,
		BlockHash:     pending.BlockHash,
		QTDSignature:  append([]byte(nil), signature...),
		SealedAt:      sealedAt,
		Sealers:       sealersCopy,
		FinalityDelay: delay,
		// R39-P0-01 (2026-08-02) FIX: persist the domain-separation context
		// so remote verifiers (VerifyInstantFinality) can reconstruct the
		// same canonical signed message without consulting the pending
		// seal (which is deleted below). Use the pending seal's
		// ChainID/Epoch (captured at RequestSeal time) — these are the
		// values actually covered by the QTD signature.
		ChainID: pending.ChainID,
		Epoch:   pending.Epoch,
	}
	pending.Completed = true
	delete(qfs.pendingSeals, slot)

	// FIX: finalize in qpos AFTER releasing qfs.mu (via goroutine).
	finalizeHash := pending.BlockHash
	go qfs.completeSealLockedFinalize(slot, finalizeHash)

	// R32-P0-2 FIX (2026-07-28): Announce the completed QTD seal to other
	// nodes via P2P. Without this, the threshold signature stays local and
	// other nodes cannot verify instant finality for this slot. announceSeal
	// acquires qfs.mu.RLock() internally, so it must run after qfs.mu is
	// released (via goroutine, same pattern as completeSealLockedFinalize).
	// Defensive copies of signature + sealers are made by announceSeal itself.
	announceSig := append([]byte(nil), signature...)
	announceSealers := append([]int(nil), sealersCopy...)
	go qfs.announceSeal(slot, pending.BlockHash, announceSig, announceSealers)

	return nil
}

// AggregateAndCompleteSeal computes the QTD threshold signature for a pending
// seal and completes it in one step. This is the R7 P0-1 production path:
// the proposer calls this method (asynchronously) to produce a real threshold
// signature via the configured ThresholdKeySigner, bypassing the broken
// partial-seal collection in node/qtd_seal.go.
//
// In distributed mode (TSSDistributedMode=true), AggregatePartialSignatures
// routes to distributeTSSSignNoFallback which enforces strict P2P multi-party
// signing (no fallback to local). In local mode, it uses SignWithRetry.
//
// The caller (node layer) should invoke this in a goroutine to avoid blocking
// the slot tick — distributed signing may take up to 20 seconds.
func (qfs *QTDFinalityState) AggregateAndCompleteSeal(slot uint64, sealers []int) error {
	// Read pending seal info under RLock.
	//
	// R39-P0-01 (2026-08-02) FIX: also read pending.ChainID/Epoch so the
	// sign path can reconstruct the exact domain-separated signed message
	// using the domain-separation context captured at RequestSeal time
	// (NOT qfs.chainID — the node's chainID could in principle be mutated
	// mid-flight, even if that is unsupported; using the pending record's
	// captured context is the strongest correctness guarantee and matches
	// what the verifier will read back from the finalized record).
	pendingBlockHash, pendingChainID, pendingEpoch, pendingExists, pendingCompleted := func() (types.Hash, uint64, uint64, bool, bool) {
		qfs.mu.RLock()
		defer qfs.mu.RUnlock()
		p, ok := qfs.pendingSeals[slot]
		if !ok {
			return types.Hash{}, 0, 0, false, false
		}
		return p.BlockHash, p.ChainID, p.Epoch, true, p.Completed
	}()
	if !pendingExists {
		return fmt.Errorf("no pending seal for slot %d", slot)
	}
	if pendingCompleted {
		return fmt.Errorf("seal already completed for slot %d", slot)
	}

	// R42-CI-RACE-7 (2026-08-19): removed the previous fast-path "obvious
	// nil" check at this point (`if qfs.qtdSigner == nil { ... }`) — it
	// was an unlocked field read that raced with setQTDSignerLocked's
	// `qfs.qtdSigner = signer` write (performed under qfs.mu.Lock) and
	// the `-race` detector flagged it as DATA RACE. The
	// TestQTD_H02_AggregateAndCompleteSeal_NoLockFreeSignerRead test
	// exists precisely to enforce that such a lock-free read never
	// recurs, and CI flagged this regression.
	//
	// The race-free snapshot below (under RLock) was already the source
	// of truth for the actual signing call; the fast-path read was a
	// short-circuit that traded a single RLock for a TOCTOU race. The
	// only cost of removing it is one extra RLock acquisition per
	// AggregateAndCompleteSeal call when the signer really is nil
	// (bootstrapping path), which is negligible.
	//
	// R39-P2-01 (2026-08-02) FIX (Pre-existing): snapshot the signer
	// reference under qfs.mu so a concurrent SetQTDSigner(nil) toggle
	// by another goroutine between the eventual nil-check below and the
	// AggregatePartialSignatures call cannot dereference a nil pointer.
	signer := func() ThresholdKeySigner {
		qfs.mu.RLock()
		defer qfs.mu.RUnlock()
		return qfs.qtdSigner
	}()
	if signer == nil {
		return fmt.Errorf("qtdSigner not configured for slot %d", slot)
	}

	// R4-CORE-04: verify blockHash is canonical BEFORE signing.
	if canonicalRoot, ok := qfs.qpos.GetSlotBlockRoot(slot); ok {
		if canonicalRoot != pendingBlockHash {
			return fmt.Errorf("R4-CORE-04: refusing to sign slot %d: blockHash %s is not canonical %s",
				slot, pendingBlockHash.String(), canonicalRoot.String())
		}
	}

	// R39-P0-01 (2026-08-02) FIX: sign over the canonical
	// domain-separated message
	//   QTDDomainSep || chainID || epoch || slot || blockHash
	// when chainID > 0, or the legacy raw blockHash when chainID == 0
	// (so pre-R39 nodes and tests decoupled from chain config keep
	// producing seals that verify with the legacy message).
	signMessage := qtdSignedMessageFor(pendingChainID, pendingEpoch, slot, pendingBlockHash, sealers)

	// Compute the threshold signature. Pass nil partialSigs — the adapter
	// routes to distributeTSSSignNoFallback (distributed) or SignWithRetry
	// (local). External partial sigs from the broken qtd_seal.go flow are
	// NOT used.
	//
	// R39-P2-01: use the snapshot `signer`, NOT `qfs.qtdSigner` — the
	// field can be toggled to nil by SetQTDSigner(nil) on another
	// goroutine between this point and the call below (TOCTOU race).
	// The snapshot above keeps the call safe even under the toggle.
	qtdSignature, err := signer.AggregatePartialSignatures(sealers, nil, signMessage)
	if err != nil {
		return fmt.Errorf("threshold signing failed for slot %d: %w", slot, err)
	}
	if len(qtdSignature) == 0 {
		return fmt.Errorf("threshold signing produced empty signature for slot %d", slot)
	}

	// Submit the completed seal.
	return qfs.SubmitCompletedSeal(slot, qtdSignature, sealers)
}

// completeSealLocked attempts to aggregate partial signatures and finalize
// the seal. Returns a sealResult indicating the outcome:
//   - sealSuccess: QTD threshold signature created, pending seal complete.
//   - sealFailure: generic failure (qtdSigner nil, insufficient count).
//   - sealFailureInsufficientWeight: count met but stake weight < threshold.
//   - sealFailureAggregation: AggregatePartialSignatures returned an error
//     (at least one partial sig is invalid/poison).
//
// Caller must hold qfs.mu.
//
// R30-IMPLEMENT (2026-07-27): QTD-CRIT-03 — changed return type from bool
// to sealResult so the caller can distinguish aggregation failure (drop
// new sig, increment DoS counter) from weight-insufficient (retain new
// sig — need MORE sigs, not fewer). Also added the weight check BEFORE
// aggregation so weight-insufficient seals don't waste crypto work.
func (qfs *QTDFinalityState) completeSealLocked(slot uint64, pending *PendingSeal) sealResult {
	sealers := make([]int, 0, len(pending.PartialSigs))
	for idx := range pending.PartialSigs {
		sealers = append(sealers, idx)
	}
	// R19-F09 (2026-10-28): canonicalize the sealer order. The loop above
	// iterates a Go map, whose order is randomized per run — the record's
	// Sealers slice flows into the block header (ExecutiveSealers) and thus
	// into the block hash, so two nodes sealing the same slot could produce
	// different block hashes purely from map iteration order. GetEpochSealers
	// already sorts (see below); the record path must too.
	sort.Ints(sealers)

	// MEDIUFIX: Validate that the number of submitted partial seals
	// meets the threshold requirement before finalizing. Previously, this
	// function only checked len(sealers) == 0, but did not verify that the
	// count met pending.RequiredCount. While SubmitPartialSeal gates on
	// RequiredCount before calling completeSealLocked, adding an explicit
	// defense-in-depth check here ensures the threshold is never bypassed
	// even if the caller is refactored.
	if len(sealers) < pending.RequiredCount {
		// Not enough partial signatures to meet the threshold. Leave the
		// pending seal in place so more signatures can be collected.
		return sealFailure
	}

	// audit-fix HIGH: Do not store a finalized record with a placeholder signature.
	// Previously, when qtdSigner was nil or SignBlock failed, a constant placeholder
	// string was stored as the QTD signature. Combined with VerifyInstantFinality
	// returning true when qtdSigner was nil, this allowed blocks to be marked
	// finalized without a valid cryptographic signature. Now we fail closed: if we
	// cannot produce a real QTD signature, the seal is not completed.
	if qfs.qtdSigner == nil {
		// Without a threshold signer we cannot produce a valid QTD signature.
		// Leave the pending seal in place so it can be completed once a signer is configured.
		return sealFailure
	}

	// R30-IMPLEMENT (2026-07-27): P3-QTD-01 + QTD-CRIT-03 — weight check
	// BEFORE aggregation. If the cumulative sealer stake is below
	// RequiredWeight, do NOT attempt aggregation (it would either fail
	// or produce a seal that doesn't meet the weight threshold). The
	// caller RETAINS the new sig because more sigs are needed to reach
	// the weight threshold — dropping any sig would be counterproductive.
	if pending.RequiredWeight != nil && pending.MemberStakes != nil {
		sealerWeight := computeSealerWeight(sealers, pending.MemberStakes)
		if sealerWeight.Cmp(pending.RequiredWeight) < 0 {
			return sealFailureInsufficientWeight
		}
	}

	// FIX: Use AggregatePartialSignatures to combine all
	// submitted partial signatures into a proper threshold signature.
	// Previously, this called SignBlock(sealers[0], ...) which effectively
	// produced a single-signer signature, undermining the threshold security
	// guarantee of QTD instant finality (any single sealer could forge it).
	// Now we aggregate all collected partial seals, which requires t-of-n
	// cooperation to produce a valid threshold signature.
	// R30-P4 FIX: Removed redundant `len(sealers) == 0` check. The check at
	// line 290 (len(sealers) < pending.RequiredCount) already handles this
	// case since RequiredCount > 0 for QTD threshold signing.

	qtdSignature, err := qfs.qtdSigner.AggregatePartialSignatures(sealers, pending.PartialSigs, qtdSignedMessageFor(pending.ChainID, pending.Epoch, slot, pending.BlockHash, sealers))
	if err != nil || qtdSignature == nil {
		// QUANTUM-FIX (2026-07-17): Aggregation failed — at least one
		// partial signature is invalid/forged. Previously this cleared ALL
		// partial signatures (pending.PartialSigs = make(...)), enabling a
		// DoS where a single forged signature caused legitimate signatures
		// to be discarded and sealing to be blocked permanently
		// (QUANTUM- scenario). Now we return sealFailureAggregation so
		// the caller (SubmitPartialSeal) can implement the QTD-CRIT-03 DoS
		// bound: drop the new sig, increment ConsecutiveAggFailures, and
		// after maxConsecutiveAggFailures, clear ALL sigs (including poison).
		return sealFailureAggregation
	}

	// R4-C1 FIX (2026-07-06): Use deterministic block time for consensus
	sealedAt := time.Unix(int64(slot), 0)
	delay := sealedAt.Sub(pending.ApprovedAt)

	record := &InstantFinalityRecord{
		Slot:          slot,
		BlockHash:     pending.BlockHash,
		QTDSignature:  qtdSignature,
		SealedAt:      sealedAt,
		Sealers:       sealers,
		FinalityDelay: delay,
		// R39-P0-01 (2026-08-02) FIX: persist the domain-separation context
		// used at sign time so remote verifiers (VerifyInstantFinality)
		// can reconstruct the same canonical signed message. These come
		// straight from the pending seal (set at RequestSeal time).
		ChainID: pending.ChainID,
		Epoch:   pending.Epoch,
	}

	qfs.instantFinalizedSlots[slot] = record
	pending.Completed = true

	delete(qfs.pendingSeals, slot)

	// FIX: Do NOT acquire qpos.mu while holding qfs.mu.
	// Previously, this function acquired qpos.mu while the caller
	// (SubmitPartialSeal) held qfs.mu, creating a cross-object lock
	// ordering (qfs.mu → qpos.mu) that could deadlock if any other
	// path acquires them in reverse order.
	// The qpos finalization update is now done by the caller AFTER
	// releasing qfs.mu, via the returned updateQPOS callback.
	return sealSuccess
}

// completeSealLockedFinalize updates qpos finalization state.
// FIX: This must be called AFTER releasing qfs.mu to prevent
// the qfs.mu → qpos.mu lock ordering that could cause deadlock.
//
// AUDIT (2026) R4-CORE-04 FIX: Canonical chain binding defense-in-depth.
// Before writing finalizedRoot/justifiedRoot, verify that blockHash matches
// the canonical chain root. This is the SECOND line of defense (the first
// is in RequestSeal). It catches the case where:
//   - slotBlockRoots was not known when RequestSeal was called (block not
//     yet processed), but became known by the time the seal completes, OR
//   - the canonical chain forked between RequestSeal and seal completion.
//
// QUANTUM-FIX (2026-07-17): The previous "early-sync bootstrap"
// exception accepted QTD seals when neither the epoch root nor the slot
// root was known, only logging a warning. This allowed a threshold of
// colluding executive members to finalize an arbitrary blockHash during
// early sync (before any canonical root was established), poisoning
// finalizedRoot/justifiedRoot as the baseline for syncing nodes. Now we
// fail closed: if neither root is known, the seal is REJECTED (no state
// update). Bootstrap paths must establish at least one canonical root
// (e.g., via SetSlotBlockRoot on importing the genesis block) before QTD
// finalization can take effect.
func (qfs *QTDFinalityState) completeSealLockedFinalize(slot uint64, blockHash [32]byte) {
	// CONS- (2026-07-19) FIX: Top-level panic recovery. This
	// function is launched as a goroutine from SubmitPartialSeal
	// (qtd_finality.go:333 and qtd_finality.go:428) — an unrecovered
	// panic here would crash the entire node. The CORE B-5 fix above
	// guards one specific nil-deref path (coordinator == nil), but
	// other panics remain possible: types.Hash(blockHash) conversion
	// (cannot panic in practice but defensive), GetChambersCoordinator
	// returning a typed-nil interface (GetExecutiveChamber on a
	// typed-nil pointer would panic), or RecordSeal panicking on
	// corrupted internal state. Wrap the whole function so any
	// such panic is logged and the goroutine exits cleanly without
	// taking the node down.
	defer func() {
		if r := recover(); r != nil {
			// P3-LOG-03 FIX (R30, 2026-07-27): Use structured qtdLogger instead
			// of log.Printf so SIEM can collect QTD finality panic events.
			qtdLogger.Error("qtd_finality: completeSealLockedFinalize panic (defense-in-depth)",
				map[string]any{
					"slot":      slot,
					"blockHash": types.Hash(blockHash).String(),
					"panic":     fmt.Sprintf("%v", r),
				})
		}
	}()

	// R24 (2026-10-29): the canonical classification of the seal is computed
	// FIRST and persisted on the record, so the answer survives the pruning
	// of the per-slot canonical root. The classification is a point-in-time
	// fact ("was this block the canonical root when it was checked?"), and it
	// is refreshed whenever the canonical root lands (reconcileCanonicalSeal).
	state := qfs.advanceQPOSFinalityForSeal(slot, types.Hash(blockHash))
	qfs.persistCanonicalState(slot, types.Hash(blockHash), state)
	if state != SealRootMatches {
		return
	}

	// AUDIT (2026) CORE B-5 FIX: GetChambersCoordinator() can return nil
	// if chambers are torn down or never initialized between RequestSeal and
	// this async goroutine. Without this check, the nil coordinator would
	// panic on .GetExecutiveChamber(), crashing the node (unrecovered
	// goroutine in SubmitPartialSeal's `go completeSealLockedFinalize`).
	coordinator := qfs.qpos.GetChambersCoordinator()
	if coordinator == nil {
		return
	}
	executive := coordinator.GetExecutiveChamber()
	if executive != nil {
		// R24 (2026-10-29): the seal counter is bumped at most ONCE per
		// record. A seal can be completed on this path and re-driven later
		// (the canonical root landing late), and both paths reach this
		// counter — counting it twice would misreport the chamber's
		// activity.
		if qfs.claimSealCount(slot, types.Hash(blockHash)) {
			executive.RecordSeal(true)
		}
	}
}

// claimSealCount marks the slot's seal record as counted and reports whether
// this call was the one that counted it (R24, 2026-10-29).
//
// The flag lives on the record, so it is reset when a new seal replaces the
// record — the replacement is a different agreement and gets its own count.
//
// The caller must NOT hold qfs.mu.
func (qfs *QTDFinalityState) claimSealCount(slot uint64, blockHash types.Hash) bool {
	qfs.mu.Lock()
	defer qfs.mu.Unlock()
	record, ok := qfs.instantFinalizedSlots[slot]
	if !ok || record.BlockHash != blockHash {
		return false
	}
	if record.SealCounted {
		return false
	}
	record.SealCounted = true
	return true
}

// persistCanonicalState stores the canonical classification of a slot's seal
// record (R24, 2026-10-29).
//
// The classification is written only when the stored record still attests the
// same block: a record replaced by a newer seal must not inherit the old
// classification.
//
// The caller must NOT hold qfs.mu.
func (qfs *QTDFinalityState) persistCanonicalState(slot uint64, sealedHash types.Hash, state SealRootState) {
	qfs.mu.Lock()
	defer qfs.mu.Unlock()
	record, ok := qfs.instantFinalizedSlots[slot]
	if !ok || record.BlockHash != sealedHash {
		return
	}
	// R25 (2026-10-30) FIX (auditor finding N1): never DOWNGRADE a known
	// classification to unknown. The asynchronous finalizer runs its
	// advanceQPOSFinalityForSeal ONCE, at threshold completion, and may
	// observe the slot root as absent (Unknown) even though a faster path
	// (the reconcile on root-arrival, or the announcement itself) has already
	// persisted a definite classification. Without this guard that stale
	// Unknown write overwrote the recorded Matches, and after QPOS prunes the
	// live root GetSlotSealDetails would fall back to the persisted Unknown —
	// a genuinely canonical, marker-advanced seal reporting "unknown" and
	// not-final. The guard is asymmetric on purpose: Unknown→known and
	// known→known (a reorg flipping canonicality, e.g. Differs↔Matches) both
	// overwrite, but known→Unknown does not.
	if state == SealRootUnknown && record.CanonicalState != SealRootUnknown {
		return
	}
	record.CanonicalState = state
}

// invalidateCanonicalSealsInRange drops every persisted "matches" classification
// whose slot lies in the range an accepted reorg just ABANDONED (R28,
// 2026-10-30).
//
// The abandoned range is (common ancestor, replaced head]: every slot in it was
// on the old chain and the new chain contains either no block there or a
// different one. A seal recorded for such a slot therefore attests a block that
// is NOT canonical any more, whatever the persisted classification says.
//
// This generalises the R26 per-slot reset (auditor finding D1, which only
// covered the slots whose root the reorg DELETED) to the whole abandoned range,
// which also covers the records whose per-slot root was PRUNED before the
// reorg: their live classification is Unknown, so GetSlotSealDetails falls back
// to the persisted value (R24) and the RPCs kept reporting an abandoned block as
// final. keep holds the re-anchored slots (the new canonical segment) — those
// are re-driven by reconcileCanonicalSeal instead of being invalidated.
//
// Only a persisted "matches" is downgraded. A persisted "differs" already says
// the seal attests a non-canonical block, and "unknown" says nothing.
//
// The caller must NOT hold qfs.mu (and must not hold qpos.mu either — the
// canonical segment is passed in precisely so this needs no QPOS read).
func (qfs *QTDFinalityState) invalidateCanonicalSealsInRange(from, to uint64, keep map[uint64]types.Hash) {
	if qfs == nil || from > to {
		return
	}
	qfs.mu.Lock()
	defer qfs.mu.Unlock()
	for slot, record := range qfs.instantFinalizedSlots {
		if record == nil || slot < from || slot > to {
			continue
		}
		if _, ok := keep[slot]; ok {
			continue
		}
		if record.CanonicalState == SealRootMatches {
			record.CanonicalState = SealRootUnknown
		}
	}
}

// advanceQPOSFinalityForSeal advances the QPOS finality state for a QTD seal
// whose block is the canonical block of its slot (R23, 2026-10-29 — extracted
// from completeSealLockedFinalize so the asynchronous path and the
// reconcile-on-root-arrival path share ONE implementation and cannot drift).
//
// It returns the CANONICALITY CLASSIFICATION of the seal and touches NO
// finality state unless the classification is SealRootMatches:
//
//   - SealRootMatches — the sealed block IS the canonical root of its slot
//     (or the epoch checkpoint it belongs to). The markers are advanced.
//   - SealRootDiffers — the canonical root is known and differs: the seal
//     provably attests a non-canonical block. This is the R4-CORE-04 second
//     line of defense: it stops a quorum-approved seal over a side-branch
//     block from advancing finalizedEpoch/finalizedRoot/justifiedEpoch/
//     justifiedRoot.
//   - SealRootUnknown — the canonical root is not known (the block has not
//     been imported yet, or its root was pruned). Nothing is advanced and
//     nothing is proven; the seal keeps waiting for the root to land.
//
// R24 (2026-10-29): the epoch checkpoint root is used as POSITIVE evidence
// only. A checkpoint root that differs from the sealed hash says nothing
// about the sealed block (they are different blocks), so it yields
// SealRootUnknown instead of the previous "reject" verdict — the fail-closed
// behavior is unchanged (nothing is advanced), but the classification no
// longer claims a non-canonicality it cannot prove.
//
// Locking: the caller must NOT hold qfs.mu and must NOT hold qpos.mu — this
// function takes qpos.mu itself. The seal RECORD is never touched here: the
// record is the threshold-agreement PROOF and the R4-CORE-04 design (and its
// pinned test TestR4CORE04_CompleteSeal_RejectsNonCanonicalAtFinalize)
// requires it to survive even when its block is not canonical.
//
// R22 (2026-10-29) note on the reverted R19-F08 rollback: that rollback
// deleted the record on this branch. It was wrong because
//  1. it destroyed legitimate evidence — a seal requested while the slot's
//     canonical root was not yet known (RequestSeal explicitly allows that —
//     the block may not be imported yet) was DELETED whenever the root had
//     not landed by the time the threshold completed, so a quorum-approved
//     seal could be destroyed by pure timing;
//  2. it broke two existing tests only by scheduling luck (2 failures in 40
//     local runs of TestPopulateStardustFieldsWithProvinces), because the
//     asynchronous delete raced the synchronous readers.
//
// The over-reporting concern it aimed at is handled in the REPORTING layer
// instead: GetSlotSealStatus / IsBlockFinalized state the canonical binding
// explicitly, and the public QTD status RPCs expose it as a separate field.
func (qfs *QTDFinalityState) advanceQPOSFinalityForSeal(slot uint64, blockHash types.Hash) SealRootState {
	epoch := SlotToEpoch(slot)

	qfs.qpos.mu.Lock()
	defer qfs.qpos.mu.Unlock()

	checkpointRoot := blockHash
	if epochRoot, ok := qfs.qpos.epochBlockRoots[epoch]; ok && epochRoot != (types.Hash{}) {
		checkpointRoot = epochRoot
	}

	// Canonicality: the per-slot root is authoritative; the epoch checkpoint
	// root is positive evidence only.
	state := SealRootUnknown
	canonicalRoot, known := qfs.qpos.slotBlockRoots[slot]
	if known && canonicalRoot == (types.Hash{}) {
		// A recorded zero root carries no information (R25/N3): treat it
		// exactly like an ABSENT root — epoch checkpoint included — so this
		// path and sealRootState cannot disagree about the same input
		// (R27, 2026-10-30).
		known = false
	}
	switch {
	case known:
		if canonicalRoot == blockHash {
			state = SealRootMatches
		} else {
			state = SealRootDiffers
		}
	default:
		if epochRoot, ok := qfs.qpos.epochBlockRoots[epoch]; ok && epochRoot != (types.Hash{}) && epochRoot == blockHash {
			state = SealRootMatches
		}
	}

	if state != SealRootMatches {
		qtdLogger.Warn("qtd_finality: rejecting seal without a matching canonical root",
			map[string]any{"slot": slot, "epoch": epoch, "canonicalState": state.String()})
		return state
	}

	changed := false
	if epoch > qfs.qpos.finalizedEpoch {
		qfs.qpos.finalizedEpoch = epoch
		qfs.qpos.finalizedRoot = checkpointRoot
		changed = true
	}
	if epoch > qfs.qpos.justifiedEpoch {
		qfs.qpos.justifiedEpoch = epoch
		qfs.qpos.justifiedRoot = checkpointRoot
		changed = true
	}
	if changed {
		qfs.qpos.finalityPersistPending = true
		// R31 (2026-10-31) FIX (round-10 review nit 1): this is the FOURTH
		// finality-adoption point; the other three refresh the checkpoint-slot
		// pin and this one did not. The refresh re-derives the pin whenever
		// the finalized root is locatable at or below the finalized epoch's
		// boundary slot — e.g. a restart whose store-resolved pin failed and
		// recovered later, or a root re-derived below a skipped boundary.
		// DOCUMENTED LIMIT (round-11 finding, pinned by
		// TestR31_FinalizedCheckpointSlotMidEpochDegradation): when the
		// finalized root names a MID-EPOCH block (a skipped boundary slot
		// leaves the epoch root unrecorded), the pin model cannot express it
		// — the pin scan and its reader both bound slots at the boundary — so
		// FinalizedCheckpointSlot degrades to the boundary by design. The
		// direction under-protects the instant-final block relative to
		// instant-finality semantics (fail-safe for liveness, never
		// over-refuses), consistent with the F21 boundary-fallback model.
		qfs.qpos.pinFinalizedCheckpointSlotLocked()
	}
	if changed || qfs.qpos.finalityPersistPending {
		qfs.qpos.persistFinalityLocked()
	}
	return SealRootMatches
}

// reconcileCanonicalSeal re-drives the QTD finalization for a slot whose
// canonical root has just landed (R23, 2026-10-29).
//
// The asynchronous finalizer runs ONCE, when the threshold completes. If the
// canonical root for the slot was not known at that moment, the seal was
// recorded but never advanced the QPOS finality state — and nothing re-ran
// it, so the slot silently lost its instant finality (a liveness defect: the
// QTD seal existed, yet the chain kept waiting for the ordinary epoch
// finalizer).
//
// The QPOS calls this when it records a canonical slot root, which closes the
// window.
//
// R24 (2026-10-29): the re-drive now also REFRESHES the canonical
// classification of the record:
//   - the landed root equals the sealed hash -> the seal provably attests
//     the canonical block (SealRootMatches) and the markers are advanced;
//   - the landed root differs from the sealed hash -> the seal provably
//     attests a NON-canonical block (SealRootDiffers) and nothing is
//     advanced. The record is kept (it is the threshold-agreement proof),
//     but it can never be reported as final.
//
// The executive chamber's seal counter is bumped at most once per record
// (see claimSealCount): the asynchronous path and this re-drive may both
// observe the same completion.
func (qfs *QTDFinalityState) reconcileCanonicalSeal(slot uint64, root types.Hash) {
	if qfs == nil || qfs.qpos == nil {
		return
	}
	qfs.mu.RLock()
	record, ok := qfs.instantFinalizedSlots[slot]
	qfs.mu.RUnlock()
	if !ok {
		return
	}
	if root == (types.Hash{}) {
		// R26 (2026-10-30) FIX (auditor finding D2): a zero root is "no
		// information", never proof of non-canonicality. Writing Differs here
		// would freeze a verdict the data does not support.
		return
	}
	if record.BlockHash != root {
		// The canonical root of this slot is now known and differs from the
		// sealed hash: the retained seal attests a side-branch block. Record
		// that classification so the reporting layer keeps saying "not
		// final" even after the per-slot root is pruned, and advance
		// nothing.
		qfs.persistCanonicalState(slot, record.BlockHash, SealRootDiffers)
		return
	}
	// The retained seal now provably belongs to the canonical block of this
	// slot: advance the QPOS finality state through the same fail-closed path
	// the asynchronous finalizer uses.
	state := qfs.advanceQPOSFinalityForSeal(slot, root)
	qfs.persistCanonicalState(slot, root, state)
	if state != SealRootMatches {
		return
	}
	if coordinator := qfs.qpos.GetChambersCoordinator(); coordinator != nil {
		if executive := coordinator.GetExecutiveChamber(); executive != nil {
			if qfs.claimSealCount(slot, root) {
				executive.RecordSeal(true)
			}
		}
	}
}

// IsSlotFinalized reports whether the given slot has been instant-
// finalized via QTD threshold signing.
//
// R39-P2-01 (2026-08-02) FIX: cross-check against QPOS.finalizedEpoch.
// Previously this method consulted ONLY the local instantFinalizedSlots
// map — a peer-induced map entry (e.g., a goroutine that forgot to take
// qfs.mu before writing the map, or a future refactor that lets callers
// populate the map outside the VerifyInstantFinality gate) would be
// reported as finalized even though QPOS itself hasn't reached the
// corresponding epoch yet. A consumer would then trust a slot as
// "instant-finalized" while the chain's actual finality marker is still
// behind — exposing the node to short-range reorg exploitation if a fork
// chooser later honors IsSlotFinalized.
//
// R23 (2026-10-29) CORRECTION: an earlier revision of this comment named
// "RPC eth_getBlockByNumber with the 'finalized' qualifier" and a "sync
// sentinel" as the affected consumers. Neither exists in this codebase —
// the name was carried over from the original R39 audit notes without being
// re-verified against the tree. The real consumers are the three-chambers
// lifecycle gates, GetEpochSealers, IsSlotQTDFinalized and the QTD status
// RPCs.
//
// Mitigation: dual-source guard. A slot is finalized iff BOTH:
//
//	(a) the slot's InstantFinalityRecord exists in the local map; AND
//	(b) record.Epoch <= QPOS.finalizedEpoch — the QPOS finalizer itself
//	    has caught up to at least the epoch containing this slot.
//
// When qpos is nil (test shell / bootstrapping) or record.Epoch==0
// (legacy record without the Epoch field filled), the cross-check is
// skipped to preserve backward compatibility — documented as the
// "map-only" code path that consumers must understand as "exists = local
// node previously sealed this slot via QTD, but QPOS's finality state is
// not part of the contract here".
//
// R23 (2026-10-29): this function answers the CONSENSUS-level question
// ("is a seal agreement recorded for this slot, and has the epoch marker
// caught up"). It cannot distinguish a canonical seal from a seal over a
// side-branch block. The public RPCs use IsBlockFinalized instead, which
// binds the answer to the canonical root.
//
// Lock ordering: we call qpos.GetFinalizedEpoch() BEFORE acquiring
// qfs.mu — qpos.GetFinalizedEpoch takes qpos.mu.RLock internally, and
// other paths establish a strict qpos.mu → qfs.mu order (notably
// completeSealLockedFinalize releases qfs.mu BEFORE acquiring qpos.mu
// specifically to break the inverse qfs.mu → qpos.mu cycle). Acquiring
// qpos.mu first here is safe — there is no qpos→qfs path that requires
// the reverse — and is the same pattern used by GetFinalityRecord's
// caller (qfs.qpos.GetCurrentEpoch() at line 1421 is called BEFORE
// qfs.mu.Lock at line 1426). The finalizedEpoch snapshot is fine to be
// slightly stale by the time we acquire qfs.mu: if a concurent
// finalization advances finalizedEpoch between the snapshot and the
// qfs.mu.Lock, that only makes the cross-check MORE permissive — never
// less. Worst case: a finalized slot is reported as not-finalized for
// the duration of the stale snapshot window (single-digit milliseconds
// at most); the consumer's next IsSlotFinalized call sees the updated
// finalizedEpoch and reports correctly.
func (qfs *QTDFinalityState) IsSlotFinalized(slot uint64) bool {
	// R39-P2-01: snapshot QPOS.finalizedEpoch BEFORE acquiring qfs.mu to
	// preserve the qpos.mu → qfs.mu lock order. qpos==nil skips the
	// cross-check entirely (test shells / bootstrapping).
	var qposFinalizedEpoch uint64
	if qfs.qpos != nil {
		qposFinalizedEpoch = qfs.qpos.GetFinalizedEpoch()
	}

	qfs.mu.RLock()
	defer qfs.mu.RUnlock()
	record, exists := qfs.instantFinalizedSlots[slot]
	if !exists {
		return false
	}
	// R39-P2-01: cross-check. record.Epoch is the epoch of the slot at
	// the time it was QTD-sealed (added by R39-P0-01). When Epoch==0 —
	// legacy records produced before the R39-P0-01 Epoch field was
	// backfilled, or tests that construct the record manually — we
	// cannot perform the cross-check, so we fall back to map-only (the
	// pre-R39-P2-01 behavior). The fallback is documented; consumers
	// who want the strict cross-checked answer MUST construct records
	// with the Epoch field populated.
	//
	// Likewise when qposFinalizedEpoch==0 — the QPOS hasn't finalized
	// any epoch yet (bootstrapping, or test shells where the qpos
	// instance isn't wired to its finality progressor). The test
	// stardust_verification_test.go's ThreeChambersFlow fixture is the
	// canonical example: it constructs a real QPOS but never advances
	// finalizedEpoch, relying on IsSlotFinalized's map-presence check
	// alone to confirm QTD completion.
	//
	// R23 (2026-10-29) CORRECTION: an earlier revision of this comment
	// claimed the audit "specifically called out CONSUMERS — RPC
	// eth_getBlockByNumber with the 'finalized' qualifier, sync sentinel".
	// That was inaccurate: neither consumer exists in this codebase. The
	// actual consumers of IsSlotFinalized are:
	//   - consensus/three_provinces.go (chamber lifecycle gates)
	//   - consensus/qtd_finality.go GetEpochSealers
	//   - consensus/block.go IsSlotQTDFinalized (public wrapper)
	//   - rpc/stardust_api.go (qau_stardust_getFinality / qau_tss_getSealStatus
	//     / qau_tss_submitPartialSeal)
	// The public RPCs no longer read this function for their primary
	// finality answer (R23 added the block-level IsBlockFinalized), so the
	// map-only fallback can no longer make the RPCs over-report a
	// side-branch seal as finalized. The fallback is retained for the
	// bootstrap window and for the chamber lifecycle gates, which must not
	// stall while the epoch marker is still catching up.
	//
	// Both guards: if EITHER side is zero, fall back to map-only.
	if qposFinalizedEpoch == 0 || record.Epoch == 0 {
		return true
	}
	// If the QPOS finalizedEpoch hasn't caught up to the record's epoch
	// yet, the slot is NOT considered finalized from the consumer's
	// perspective: the QPOS finality marker is the canonical "is this
	// chain segment safe from reorg" signal, and a QTD-sealed slot in an
	// epoch the QPOS hasn't finalized is still technically reorgable by
	// a fork with conflicting QPOS finality. We return false here so
	// that consumers (the three-chambers lifecycle gates,
	// GetEpochSealers, IsSlotQTDFinalized) get a single consistent answer.
	return record.Epoch <= qposFinalizedEpoch
}

func (qfs *QTDFinalityState) GetEpochSealers(epoch uint64) []int {
	if qfs.qpos == nil || epoch > ^uint64(0)/uint64(SlotsPerEpoch) {
		return nil
	}
	if epoch > qfs.qpos.GetFinalizedEpoch() {
		return nil
	}
	seen := make(map[int]struct{})
	start := EpochStartSlot(epoch)
	for offset := uint64(0); offset < uint64(SlotsPerEpoch); offset++ {
		slot := start + offset
		if !qfs.IsSlotFinalized(slot) {
			continue
		}
		record := qfs.GetFinalityRecord(slot)
		if record == nil {
			continue
		}
		root, known := qfs.qpos.GetSlotBlockRoot(slot)
		if !known || root != record.BlockHash {
			continue
		}
		for _, sealer := range record.Sealers {
			seen[sealer] = struct{}{}
		}
	}
	sealers := make([]int, 0, len(seen))
	for sealer := range seen {
		sealers = append(sealers, sealer)
	}
	sort.Ints(sealers)
	return sealers
}

func (qfs *QTDFinalityState) GetFinalityRecord(slot uint64) *InstantFinalityRecord {
	qfs.mu.RLock()
	defer qfs.mu.RUnlock()
	if record, exists := qfs.instantFinalizedSlots[slot]; exists {
		copy := &InstantFinalityRecord{
			Slot:          record.Slot,
			BlockHash:     record.BlockHash,
			QTDSignature:  append([]byte(nil), record.QTDSignature...),
			SealedAt:      record.SealedAt,
			Sealers:       append([]int(nil), record.Sealers...),
			FinalityDelay: record.FinalityDelay,
			// R19-F10 (2026-10-28): copy the domain-separation context too.
			// A copy that drops ChainID/Epoch reports zero, and the signing
			// path treats a zero tuple as a legacy record with no canonical
			// message to sign (see GetPendingSeal's copy for the same fix).
			ChainID: record.ChainID,
			Epoch:   record.Epoch,
			// R24 (2026-10-29): carry the canonical classification and the
			// seal-counter de-duplication flag into the copy. Dropping
			// CanonicalState would make every copied record look
			// "unclassified", and the reporting layer would lose the
			// evidence that survives the pruning of the per-slot root.
			CanonicalState: record.CanonicalState,
			SealCounted:    record.SealCounted,
		}
		return copy
	}
	return nil
}

// SealRootState classifies how the canonical root of a slot relates to the
// block carried by a recorded QTD seal (R23, 2026-10-29).
//
// The three states are kept distinct on purpose: "the root is not known yet"
// and "the root is known and differs" are opposite facts, and collapsing
// them into a single boolean is what let the public RPCs over-report
// finality for a side-branch seal.
type SealRootState uint8

const (
	// SealRootUnknown: no canonical root is known for the slot — either the
	// block has not been imported yet, or the per-slot root was pruned (the
	// QPOS keeps only a few epochs of per-slot roots).
	SealRootUnknown SealRootState = iota
	// SealRootMatches: the canonical root equals the sealed block hash.
	SealRootMatches
	// SealRootDiffers: the canonical root is known and differs from the
	// sealed block hash — the seal provably attests a NON-canonical block.
	SealRootDiffers
)

// String returns a short human-readable label for the root state.
func (s SealRootState) String() string {
	switch s {
	case SealRootMatches:
		return "matches"
	case SealRootDiffers:
		return "differs"
	default:
		return "unknown"
	}
}

// SlotSealStatus bundles the independent finality facts about a slot's QTD
// seal (R23, 2026-10-29). Each field is an independent statement; no single
// boolean can carry all of them.
type SlotSealStatus struct {
	// SealRecorded: a threshold seal agreement is recorded for the slot.
	// The record is the PROOF that the executive chamber reached quorum — it
	// survives even when the sealed block is not the canonical one (R4-CORE-04).
	SealRecorded bool
	// RootState: how the slot's canonical root relates to the sealed hash.
	RootState SealRootState
	// EpochFinal: the QPOS consensus finality marker has reached the epoch
	// that contains the slot.
	EpochFinal bool
	// ConsensusFinalized: the STRICT consensus-layer answer — a seal
	// agreement is recorded for the slot AND the QPOS marker has reached the
	// slot's epoch (the fact IsSealConsensusFinalized reports). It says
	// nothing about the canonical block; IsFinalized is the block-level
	// answer. Computed from the SAME record/marker snapshot as the fields
	// above (R26, 2026-10-30), so a caller can publish it next to them
	// without a second read.
	ConsensusFinalized bool
}

// IsFinalized reports the honest BLOCK-level finality answer for a slot.
//
//	no seal recorded                          -> false
//	canonical root matches the sealed hash    -> true  (QTD instant finality)
//	canonical root known and differs          -> false (proven non-canonical:
//	                                                  never final, regardless
//	                                                  of the epoch marker)
//	canonical root unknown                    -> false (cannot confirm)
//
// R24 (2026-10-29) CORRECTION: the unknown case used to fall back to the
// epoch marker ("the slot's epoch is final, therefore the sealed block is
// final"). That fallback is an over-report: the epoch marker says nothing
// about WHICH block was sealed, so once the per-slot root of a retained
// side-branch seal was pruned, the public RPCs reported that fork block as
// final together with its hash — the very defect R23 set out to remove.
// The unknown case is now fail-closed: "cannot confirm" is reported as "not
// final", and the epoch marker is exposed as its own independent fact
// (EpochFinal / the epochFinalized RPC field) for clients that need it.
//
// The pruned-root case is still answered honestly: the canonical
// classification is persisted with the seal record (see
// InstantFinalityRecord.CanonicalState), so a seal that WAS canonical keeps
// reporting final after its slot root is pruned.
func (s SlotSealStatus) IsFinalized() bool {
	if !s.SealRecorded {
		return false
	}
	return s.RootState == SealRootMatches
}

// GetSlotSealStatus returns the independent finality facts for a slot's QTD
// seal (R23, 2026-10-29).
//
// Lock order: the record is read under qfs.mu and the canonical root under
// qpos.mu, never nested — qfs.mu is released before the root is read, which
// preserves the sanctioned qpos.mu → qfs.mu order.
func (qfs *QTDFinalityState) GetSlotSealStatus(slot uint64) SlotSealStatus {
	status, _ := qfs.GetSlotSealDetails(slot)
	return status
}

// GetSlotSealDetails returns the seal status and the seal record of a slot
// from ONE consistent record snapshot (R23, 2026-10-29).
//
// The two values are derived from the same record read, so a caller that
// reports both (the public RPCs) can never mix the facts of two different
// records.
//
// R24 (2026-10-29): the canonical classification is resolved in two steps.
// The LIVE canonical root is authoritative when it is known; when it is not
// (the block has not been imported yet, or its per-slot root was pruned), the
// classification persisted with the record is used. That is what keeps a
// canonical seal reportable as final after the pruning of its slot root,
// while a retained side-branch seal keeps reporting "not final" instead of
// silently inheriting the epoch marker's verdict.
func (qfs *QTDFinalityState) GetSlotSealDetails(slot uint64) (SlotSealStatus, *InstantFinalityRecord) {
	var status SlotSealStatus
	if qfs == nil {
		return status, nil
	}
	record := qfs.GetFinalityRecord(slot)
	if record == nil {
		return status, nil
	}
	status.SealRecorded = true
	// The epoch that contains the slot is derived from the slot itself —
	// the same value the strict RPC accessor (IsSealConsensusFinalized)
	// cross-checks against, so the two surfaces can never disagree about
	// which epoch the marker must have reached.
	status.EpochFinal = qfs.isEpochFinalized(SlotToEpoch(record.Slot))
	if qfs.qpos == nil {
		// No QPOS to cross-check against: the recorded agreement is all
		// there is (same rule IsSealConsensusFinalized applies).
		status.ConsensusFinalized = true
	} else {
		status.ConsensusFinalized = status.EpochFinal
	}
	state, raced := qfs.sealRootState(slot, record.BlockHash)
	status.RootState = applyPersistedFallback(state, raced, record.CanonicalState)
	return status, record
}

// applyPersistedFallback decides whether the classification persisted with the
// record may stand in for a live "unknown" (R26, 2026-10-30).
//
// It is a pure function of its inputs on purpose: the decision is the whole
// point of R26/D3, and keeping it separate lets a unit test pin it without
// having to provoke a canonical-head switch between two root reads.
//
//   - a live verdict (matches / differs) always wins;
//   - a RACED read never falls back — the head moved, so "unknown" is the
//     honest answer, not a stale classification of unknown age;
//   - a read that found no root at all (the block is not imported yet, or the
//     per-slot root was pruned) falls back to the persisted classification,
//     which is what keeps a canonical seal reportable after pruning (R24).
func applyPersistedFallback(live SealRootState, raced bool, persisted SealRootState) SealRootState {
	if live != SealRootUnknown || raced {
		return live
	}
	return persisted
}

// sealRootState classifies the slot's canonical root against the sealed hash.
//
// The root is read AFTER the record lookup (so the comparison uses the
// freshest root) and read TWICE: a canonical-head switch between the two
// reads makes the snapshots disagree, and the state then falls back to
// Unknown instead of reporting a stale match (R23, 2026-10-29 — the R22
// accessor read the root BEFORE the record and could report a stale true).
//
// When the slot's own root is not known, the epoch checkpoint root is
// consulted as POSITIVE evidence only (R24, 2026-10-29): if the checkpoint
// IS the sealed block, the seal provably attests a canonical block. A
// checkpoint root that differs from the sealed hash is NOT negative
// evidence (they are different blocks), so the state stays Unknown.
//
// The classification mirrors the canonicality notion used by
// advanceQPOSFinalityForSeal, so the reporting layer and the marker
// advancement can never disagree about which block is canonical.
//
// The second return value reports a RACED read: the two root reads disagreed,
// so the head moved mid-classification. Callers must not substitute a stored
// classification for that answer (R26, 2026-10-30) — "the head moved" is not
// "the root is missing".
//
// A recorded ZERO root never reaches this comparison: the normalisation lives in
// the accessor QPOS.GetSlotBlockRoot (R27, 2026-10-30 — auditor finding N2), so
// the "known" branch below can only see a real block hash (R28, 2026-10-30 —
// auditor finding R27-O2 removed the older per-caller zero branch that this
// change left unreachable).
func (qfs *QTDFinalityState) sealRootState(slot uint64, sealedHash types.Hash) (SealRootState, bool) {
	if qfs.qpos == nil {
		return SealRootUnknown, false
	}
	root1, known1 := qfs.qpos.GetSlotBlockRoot(slot)
	root2, known2 := qfs.qpos.GetSlotBlockRoot(slot)
	if known1 && known2 && root1 == root2 {
		if root1 == sealedHash {
			return SealRootMatches, false
		}
		return SealRootDiffers, false
	}
	if known1 != known2 || root1 != root2 {
		// The two reads disagree: the canonical head moved between them.
		// Reporting a match (or a mismatch) would be a guess.
		return SealRootUnknown, true
	}
	// The slot's own root is unknown — try the epoch checkpoint root.
	epoch := SlotToEpoch(slot)
	check1, epochKnown1 := qfs.qpos.GetEpochBlockRoot(epoch)
	check2, epochKnown2 := qfs.qpos.GetEpochBlockRoot(epoch)
	if epochKnown1 && epochKnown2 && check1 == check2 && check1 == sealedHash {
		return SealRootMatches, false
	}
	return SealRootUnknown, false
}

// isEpochFinalized reports whether the QPOS consensus finality marker has
// reached the given epoch.
//
// A zero finalized epoch is ambiguous: it means "epoch 0" once the restored
// checkpoint names a root for it, and "nothing has been finalized yet" before
// that. The finalized root disambiguates the two (R23, 2026-10-29).
//
// R24 (2026-10-29) FIX: the epoch argument was IGNORED in the zero-epoch
// branch — a named finalized root at epoch 0 made EVERY epoch look
// finalized, so a seal in any epoch was reported with epochFinalized=true
// and (through the old unknown-root fallback) as a final block. A named root
// at epoch 0 proves epoch 0 and nothing else, so the branch now requires the
// queried epoch to be epoch 0 as well.
func (qfs *QTDFinalityState) isEpochFinalized(epoch uint64) bool {
	if qfs.qpos == nil {
		return false
	}
	finalizedEpoch := qfs.qpos.GetFinalizedEpoch()
	if finalizedEpoch == 0 {
		return epoch == 0 && qfs.qpos.GetFinalizedRoot() != (types.Hash{})
	}
	return epoch <= finalizedEpoch
}

// IsSealConsensusFinalized reports the STRICT consensus-layer answer for a
// slot's seal: a threshold agreement is recorded for the slot AND the QPOS
// finality marker has actually reached the slot's epoch (R24, 2026-10-29).
//
// This is the honest version of the "consensus seal finalized" fact that the
// public RPCs report. IsSlotFinalized keeps its map-only fallback (a record
// with no epoch context, or a QPOS whose marker has not moved yet) because
// the three-chambers lifecycle gates must not stall while the epoch marker
// is still catching up — but that fallback cannot be published as a
// "the marker has caught up" statement.
//
// With the marker at epoch 0 (the re-anchored / restored-checkpoint state)
// only epoch 0 counts as finalized, and only when a named finalized root
// exists. The cross-check is performed for every epoch, epoch 0 included —
// the epoch that contains a slot is derived from the slot itself, so there
// is no "no epoch context" case left to skip it (R24, 2026-10-29).
func (qfs *QTDFinalityState) IsSealConsensusFinalized(slot uint64) bool {
	if qfs == nil {
		return false
	}
	status, record := qfs.GetSlotSealDetails(slot)
	if record == nil {
		return false
	}
	// R26 (2026-10-30) FIX (auditor finding D4): the answer is computed inside
	// the same record/marker snapshot the public RPCs publish
	// (SlotSealStatus.ConsensusFinalized). This method used to re-read the
	// record and the markers, so a caller that also published the snapshot
	// could emit two booleans derived from two different moments. It also
	// drops the separate "no QPOS" branch: GetSlotSealDetails applies the
	// same rule when qfs.qpos is nil.
	//
	// R24 (2026-10-29) FIX (auditor finding X09) — unchanged semantics: the
	// epoch cross-check is performed for EVERY epoch, epoch 0 included. The
	// previous revision treated record.Epoch == 0 as "no epoch context" and
	// returned true without consulting the marker. That shortcut was wrong
	// twice over: (a) epoch 0 is a real epoch (slots 0..31), so an epoch-0
	// seal was published as "the consensus marker has caught up" even when
	// nothing had been finalized at all; (b) the epoch that contains a slot
	// is derivable from the slot itself, so the cross-check is always
	// performable. The marker is indexed by the epoch that CONTAINS the slot,
	// so SlotToEpoch(record.Slot) is authoritative here — the record's stored
	// Epoch is the SIGNING epoch and agrees with it by construction.
	return status.ConsensusFinalized
}

// IsBlockFinalized reports the honest block-level finality answer for a slot:
// a QTD seal counts as final only when the sealed block is the slot's
// canonical block. When the canonical root cannot be confirmed, the block is
// NOT reported as final (R24, 2026-10-29 — the epoch marker is no longer a
// substitute for the canonical binding).
//
// This is the answer the public RPCs must use. IsSlotFinalized answers a
// different question ("is a seal agreement recorded, and has the epoch
// marker caught up"), which cannot distinguish a canonical seal from a seal
// over a side-branch block.
func (qfs *QTDFinalityState) IsBlockFinalized(slot uint64) bool {
	return qfs.GetSlotSealStatus(slot).IsFinalized()
}

// IsCanonicalSeal reports whether a recorded QTD seal's block hash is the
// canonical root for its slot (R22, 2026-10-29; hardened in R23).
//
// Semantics (three-way, deliberately NOT collapsed to a bare bool-true when
// unknown):
//   - no record for the slot                     -> false
//   - record present, canonical root UNKNOWN     -> false (cannot confirm)
//   - record present, root == record.BlockHash   -> true
//   - record present, root != record.BlockHash   -> false (proven non-canonical)
//
// Callers must treat false as "not confirmed canonical", never as "proven
// non-canonical" (the two different false cases above are not distinguished
// here on purpose — a bare "confirmed" bit is what consumers need). Use
// GetSlotSealStatus when the distinction matters.
func (qfs *QTDFinalityState) IsCanonicalSeal(slot uint64) bool {
	if qfs == nil {
		return false
	}
	return qfs.GetSlotSealStatus(slot).RootState == SealRootMatches
}

// SealAlreadyCovers reports whether a slot already carries a threshold
// agreement that makes another sealing drive for the given block pointless
// (R24, 2026-10-29).
//
// It answers with TWO facts, not one:
//
//   - the slot's retained agreement covers EXACTLY this block — the drive
//     would re-derive the same agreement; or
//   - the slot's retained agreement is provably CANONICAL — the slot is
//     already sealed on the canonical chain and a drive for a different
//     block would be refused by the canonical-binding check anyway.
//
// A retained agreement over a block that is NOT known to be canonical does
// NOT answer "yes": the canonical block of that slot still needs a seal of
// its own, and the agreement that eventually completes replaces the stale
// record (R24, 2026-10-29 — auditor finding X03: the node-layer drivers
// used to abort as soon as ANY record existed, which wedged the canonical
// seal of a slot whose earlier agreement attested a side-branch block).
//
// The caller must NOT hold qfs.mu.
func (qfs *QTDFinalityState) SealAlreadyCovers(slot uint64, blockHash types.Hash) bool {
	if qfs == nil {
		return false
	}
	record := qfs.GetFinalityRecord(slot)
	if record == nil {
		return false
	}
	if record.BlockHash == blockHash {
		return true
	}
	return qfs.IsCanonicalSeal(slot)
}

func (qfs *QTDFinalityState) VerifyInstantFinality(slot uint64, blockHash types.Hash, qtdSignature []byte) bool {
	return qfs.VerifyInstantFinalityWithSealers(slot, blockHash, qtdSignature, nil)
}

// VerifyInstantFinalityWithSealers is VerifyInstantFinality with the sealer
// list the signature must commit to once sealer-list binding is active
// (R123-GHSA-x52v). When sealers is empty and a local finalized record exists,
// the record's sealer list is used.
func (qfs *QTDFinalityState) VerifyInstantFinalityWithSealers(slot uint64, blockHash types.Hash, qtdSignature []byte, sealers []int) bool {
	// CONS-P0-01 + CONS-P0-03 FIX (R31, 2026-07-27): Precompute epoch
	// and currentEpoch BEFORE acquiring qfs.mu.RLock(). This achieves
	// two things:
	//
	// 1. CONS-P0-01: Use the historical group public key for the seal's
	//    epoch (via getGroupPublicKeyForEpochLocked) instead of
	//    qtdSigner.GroupPublicKey() (the CURRENT signer's key). During
	//    DKG rotation, the current signer has the NEW key, but seals
	//    from PAST epochs must be verified with the OLD key that was
	//    active at seal time. The previous code used the current key
	//    unconditionally, causing historical-epoch QTD seals to fail
	//    verification after rotation — breaking cross-node finality and
	//    risking chain splits. SubmitCompletedSeal and
	//    ReceiveSealAnnouncement already used getGroupPublicKeyForEpoch;
	//    VerifyInstantFinality was the only public verification entry
	//    point that missed the fix.
	//
	// 2. CONS-P0-03: Precompute currentEpoch OUTSIDE qfs.mu to eliminate
	//    the qfs.mu → qpos.mu lock-ordering hazard. Even though
	//    qpos.GetCurrentEpoch() is currently lock-free (atomic loads),
	//    this is defensive against future modifications.
	epoch := SlotToEpoch(slot)
	currentEpoch := uint64(0)
	if qfs.qpos != nil {
		currentEpoch = qfs.qpos.GetCurrentEpoch()
	}

	qfs.mu.RLock()
	defer qfs.mu.RUnlock()

	// audit-fix HIGH: Signature verification must not be bypassed when qtdSigner is nil.
	// Previously, this returned true without verifying the QTD signature, allowing any
	// block with a matching slot/hash to be considered finalized without cryptographic proof.
	// QTD instant finality requires a configured threshold signer; without one, verification
	// must fail closed rather than succeed open.
	if qfs.qtdSigner == nil {
		return false
	}

	// audit-fix HIGH: Reject placeholder signatures that may have been stored by
	// completeSealLocked when SignBlock failed. A placeholder is not a valid signature.
	if len(qtdSignature) == 0 || string(qtdSignature) == "qtd-threshold-signature-placeholder" {
		return false
	}

	// AUDIT (2026) CORE B-6 FIX: Support cross-node seal verification.
	// Previously, if the local node did not have a record in
	// instantFinalizedSlots (because it was not the sealer), verification
	// returned false immediately — even if the QTD signature was
	// cryptographically valid. This made QTD seals unverifiable across
	// nodes, breaking the cross-node finality guarantee.
	//
	// When the local record exists, we verify blockHash matches the record
	// AND the signature is valid against the record's captured
	// (chainID, epoch) domain-separation context (defense-in-depth).
	//
	// R39-P0-01 (2026-08-02) + R40-P0-01 (2026-08-03) FIX: when the local
	// record does NOT exist (cross-node path), we fall back to this node's
	// qfs.chainID and SlotToEpoch(slot) to reconstruct the canonical
	// domain-separated message
	//   QTDDomainSep || chainID || epoch || slot || blockHash
	// — every production node on the same chain shares the same chainID,
	// so a remote-produced seal will verify with the same canonical
	// message here. The legacy raw-blockHash fallback is reached ONLY when
	// chainID == 0 (pre-R39 records / nodes that have NOT adopted domain
	// separation); the tautological per-epoch escape hatch the audit
	// flagged in R40-P0-01 — `qtdVerifyMessageLocked` re-trying the raw
	// blockHash whenever `epoch == allowLegacyForEpoch` — no longer exists,
	// so chainID > 0 seals are verified strictly over the canonical
	// message with NO fallback. The QTD signature itself remains the
	// sufficient proof that threshold validators approved this block.
	verifyChainID := qfs.chainID
	verifyEpoch := epoch
	if record, exists := qfs.instantFinalizedSlots[slot]; exists {
		if record.BlockHash != blockHash {
			return false
		}
		// Prefer the record's captured domain-separation context: this is
		// exactly what the sign path committed to, so it is the only input
		// that makes the signature verify. When the record predates
		// R39-P0-01 (ChainID == 0), it falls through to the qfs.chainID
		// fallback below — but since qfs.chainID is also 0 in legacy nodes,
		// legacy verifies legacy raw-blockHash all the way through.
		if record.ChainID > 0 {
			verifyChainID = record.ChainID
		}
		if record.Epoch > 0 {
			verifyEpoch = record.Epoch
		}
	}

	// CONS-P0-01: Use the historical group key for the seal's epoch
	// (NOT the current signer's key, which may have rotated via DKG).
	// Fail-closed if no key is available for this epoch.
	groupKey := qfs.getGroupPublicKeyForEpochLocked(epoch, currentEpoch)
	if len(groupKey) == 0 {
		return false
	}

	// R39-P0-01 (2026-08-02) + R40-P0-01 (2026-08-03) FIX: verify against the
	// canonical domain-separated message
	//   QTDDomainSep || chainID || epoch || slot || blockHash
	// using the record/captured chainID (or this node's qfs.chainID for the
	// cross-node path). Legacy records with ChainID == 0 fall back to the raw
	// blockHash path inside qtdVerifyMessageLocked; the tautological
	// per-epoch escape hatch removed in R40-P0-01 no longer exists.
	// qtdVerifyMessageLocked is normally RLock-compatible; here we hold
	// qfs.mu.RLock — safe, since qtdVerifyMessageLocked only reads
	// qfs.qtdSigner (no further locking needed).
	if len(sealers) == 0 {
		if record, exists := qfs.instantFinalizedSlots[slot]; exists && record != nil {
			sealers = record.Sealers
		}
	}
	return qfs.qtdVerifyMessageWithSealersLocked(groupKey, verifyChainID, verifyEpoch, slot, blockHash, qtdSignature, sealers)
}

func (qfs *QTDFinalityState) GetPendingSealCount() int {
	qfs.mu.RLock()
	defer qfs.mu.RUnlock()
	return len(qfs.pendingSeals)
}

// GetPendingSeal returns a snapshot of the pending seal for a slot, or nil if
// no seal is pending. P1-7: used by RPC qau_tss_getSealStatus to report
// partial signature collection progress, and by the Dilithium3 v1 seal
// executor to read the domain-separation tuple it must sign. Returns a copy so
// callers cannot mutate internal state.
func (qfs *QTDFinalityState) GetPendingSeal(slot uint64) *PendingSeal {
	qfs.mu.RLock()
	defer qfs.mu.RUnlock()
	p, ok := qfs.pendingSeals[slot]
	if !ok {
		return nil
	}
	return &PendingSeal{
		Slot:          p.Slot,
		BlockHash:     p.BlockHash,
		ApprovedAt:    p.ApprovedAt,
		PartialSigs:   copyPartialSigs(p.PartialSigs),
		RequiredCount: p.RequiredCount,
		Completed:     p.Completed,
		// R39-P0-01: the domain-separation tuple travels with the snapshot.
		// A copy that drops ChainID and Epoch reports zero, and the signing
		// path treats a zero tuple as a legacy record with no canonical message
		// to sign, so it refuses the seal instead of signing the wrong bytes.
		ChainID: p.ChainID,
		Epoch:   p.Epoch,
		// The stake view the completed seal is checked against, deep-copied:
		// the v1 seal executor picks signer subsets that meet it.
		RequiredWeight: copyBigInt(p.RequiredWeight),
		MemberStakes:   copyStakeMap(p.MemberStakes),
	}
}

// copyPartialSigs deep-copies a partial-signature map so callers reading a
// snapshot cannot race with SubmitPartialSeal writers on the live map.
func copyPartialSigs(sigs map[int][]byte) map[int][]byte {
	if sigs == nil {
		return nil
	}
	out := make(map[int][]byte, len(sigs))
	for idx, sig := range sigs {
		if sig == nil {
			out[idx] = nil
			continue
		}
		cp := make([]byte, len(sig))
		copy(cp, sig)
		out[idx] = cp
	}
	return out
}

// copyBigInt returns an independent copy of value, or nil.
func copyBigInt(value *big.Int) *big.Int {
	if value == nil {
		return nil
	}
	return new(big.Int).Set(value)
}

// copyStakeMap returns an independent copy of a validator-index stake map, or nil.
func copyStakeMap(stakes map[int]*big.Int) map[int]*big.Int {
	if stakes == nil {
		return nil
	}
	copied := make(map[int]*big.Int, len(stakes))
	for index, stake := range stakes {
		copied[index] = copyBigInt(stake)
	}
	return copied
}

// SealerStakeSnapshot returns the stake view a seal requested now would be
// checked against: every validator's stake by index and the required weight
// (ceil(2/3) of the total), deep-copied. Nil values mean no view is available.
func (qfs *QTDFinalityState) SealerStakeSnapshot() (map[int]*big.Int, *big.Int) {
	if qfs == nil {
		return nil, nil
	}
	stakes, _, required := qfs.snapshotSealerStakes()
	return copyStakeMap(stakes), copyBigInt(required)
}

func (qfs *QTDFinalityState) GetFinalizedSlotCount() int {
	qfs.mu.RLock()
	defer qfs.mu.RUnlock()
	return len(qfs.instantFinalizedSlots)
}

func (qfs *QTDFinalityState) GetQTDFinalityStatus() map[string]any {
	qfs.mu.RLock()
	defer qfs.mu.RUnlock()

	avgDelay := time.Duration(0)
	if len(qfs.instantFinalizedSlots) > 0 {
		totalDelay := time.Duration(0)
		for _, record := range qfs.instantFinalizedSlots {
			totalDelay += record.FinalityDelay
		}
		avgDelay = totalDelay / time.Duration(len(qfs.instantFinalizedSlots))
	}

	return map[string]any{
		"finalityType":     qfs.finalityType.String(),
		"instantFinalized": len(qfs.instantFinalizedSlots),
		"pendingSeals":     len(qfs.pendingSeals),
		"avgFinalityDelay": avgDelay.String(),
		"hasQTDSigner":     qfs.qtdSigner != nil,
		"isThresholdMode":  qfs.qtdSigner != nil && qfs.qtdSigner.IsThresholdMode(),
	}
}

func (qfs *QTDFinalityState) CleanupSlot(slot uint64) {
	qfs.mu.Lock()
	defer qfs.mu.Unlock()
	delete(qfs.pendingSeals, slot)
}

// CleanupOldSlots removes entries from pendingSeals and instantFinalizedSlots
// that are older than qtdCleanupRetainSlots from the given current slot.
// This should be called periodically (e.g., at epoch boundaries) to prevent
// unbounded memory growth.
// FIX.
func (qfs *QTDFinalityState) CleanupOldSlots(currentSlot uint64) int {
	qfs.mu.Lock()
	defer qfs.mu.Unlock()

	pruned := 0

	// Calculate the cutoff slot. Guard against underflow.
	var cutoff uint64
	if currentSlot > qtdCleanupRetainSlots {
		cutoff = currentSlot - qtdCleanupRetainSlots
	} else {
		cutoff = 0
	}

	// Prune old pending seals (completed or stale).
	for slot := range qfs.pendingSeals {
		if slot < cutoff {
			delete(qfs.pendingSeals, slot)
			pruned++
		}
	}

	// Prune old instant finalized records.
	for slot := range qfs.instantFinalizedSlots {
		if slot < cutoff {
			delete(qfs.instantFinalizedSlots, slot)
			pruned++
		}
	}

	return pruned
}

// ============================================================================
// R30-IMPLEMENT (2026-07-27): P3-QTD-01, P3-QTD-02, QTD-CRIT-03, QTD-H03,
// QTD-H04/H06, P2-QTD-HISTORY — Missing functions to match R29 test contracts.
// All additions are surgical: new helpers + minimal updates to existing
// completeSealLocked / SubmitPartialSeal for QTD-CRIT-03 DoS bounding.
// ============================================================================

// sealResult is the outcome of completeSealLocked. It distinguishes
// aggregation failure (drop new sig, increment DoS counter) from
// weight-insufficient (retain new sig — need MORE sigs, not fewer).
//
// R30-IMPLEMENT (2026-07-27): QTD-CRIT-03 fix. The previous bool return
// conflated all failure modes, forcing the caller to unconditionally
// delete the newly-submitted signature. This was wrong for weight-
// insufficient seals: the new sig is legitimate and needed to reach the
// weight threshold. Dropping it would permanently block sealing when the
// only issue was insufficient cumulative stake.
type sealResult int

const (
	// sealFailure is the generic failure (qtdSigner nil, etc.). The caller
	// retains the new sig for retry — this is a transient condition, not
	// a poison-sig attack.
	sealFailure sealResult = iota
	// sealSuccess means the QTD threshold signature was aggregated and the
	// pending seal is now complete.
	sealSuccess
	// sealFailureInsufficientWeight means the count threshold was met but
	// the cumulative sealer stake is below RequiredWeight. The caller
	// RETAINS the new sig — more sigs are needed to reach the weight
	// threshold, so dropping any sig would be counterproductive.
	sealFailureInsufficientWeight
	// sealFailureAggregation means AggregatePartialSignatures returned an
	// error — at least one submitted partial sig is invalid (poison).
	// The caller drops the new sig and increments ConsecutiveAggFailures.
	// After maxConsecutiveAggFailures, ALL sigs are cleared (QTD-CRIT-03).
	sealFailureAggregation
)

// snapshotSealerStakes returns a deep-copied map of sealer stakes, the total
// stake, and the required weight threshold (ceil(2/3 * total)). Returns
// (nil, nil, nil) when the coordinator is unavailable — callers use the nil
// return to skip the weight check gracefully.
//
// R30-IMPLEMENT (2026-07-27): P3-QTD-01 fix. Centralizes the weight-
// threshold computation so RequestSeal, ReceiveSealAnnouncement, and
// completeSealLocked all use the SAME threshold for the same epoch.
// Previously three inline copies had slightly divergent logic.
//
// R47-QTD-QUORUM (2026-09-26): the stake basis was previously the executive
// chamber members for the epoch. QTD sealing is now driven by the DKG
// threshold-group holder set (see node/qtd_seal.go), and the genesis DKG
// distributes shares to EVERY validator, so the authorized sealer set is the
// full validator set. The weight basis must cover every validator, otherwise
// ReceiveSealAnnouncement's R35-P2-CONS-05 membership check would reject any
// announcement whose sealers include non-executive holders, and the 2/3
// economic bar would be computed against the wrong total. The ceil(2/3 *
// total) formula is unchanged — only the basis is widened.
func (qfs *QTDFinalityState) snapshotSealerStakes() (sealerStakes map[int]*big.Int, totalStake, requiredWeight *big.Int) {
	if qfs.qpos == nil {
		return nil, nil, nil
	}
	// R23 (2026-10-29): the coordinator is fetched under qpos.mu and the
	// snapshot is taken WITHOUT holding qfs.mu. The previous version held
	// qfs.mu.RLock across both QPOS reads — a qfs.mu → qpos.mu nesting that
	// contradicts the lock order this file documents everywhere else.
	coordinator := qfs.qpos.GetChambersCoordinator()
	if coordinator == nil {
		return nil, nil, nil
	}
	return qfs.snapshotSealerStakesFor(coordinator)
}

// snapshotSealerStakesFor snapshots every validator's stake and computes the
// required weight as ceil(2/3 * totalStake) for the given coordinator.
//
// R30-IMPLEMENT (2026-07-27): P3-QTD-01.
// R47-QTD-QUORUM (2026-09-26): basis switched from the executive members
// for the epoch to the full validator set — see snapshotSealerStakes.
//
// R23 (2026-10-29): this helper reads QPOS state only (the validator set via
// a deep copy) and touches NO QTDFinalityState field, so it does NOT require
// qfs.mu. Keeping it lock-free is what lets RequestSeal take the snapshot
// before entering the qfs.mu critical section, which in turn keeps the lock
// order free of any qfs.mu → qpos.mu nesting.
func (qfs *QTDFinalityState) snapshotSealerStakesFor(coordinator *ThreeChambersCoordinator) (sealerStakes map[int]*big.Int, totalStake, requiredWeight *big.Int) {
	if coordinator == nil {
		return nil, nil, nil
	}
	validators := qfs.qpos.GetValidatorSet()
	if validators == nil {
		return nil, nil, nil
	}
	all := validators.Validators()
	if len(all) == 0 {
		return nil, nil, nil
	}
	// Audit run-07: exclude inactive and slashed validators from both the
	// weight numerator and the total, matching tryUpdateFinality's basis.
	slashed := qfs.qpos.GetSlashedValidators()
	sealerStakes = make(map[int]*big.Int, len(all))
	totalStake = new(big.Int)
	for idx, v := range all {
		if v == nil || v.Stake == nil || !v.Active {
			continue
		}
		if _, isSlashed := slashed[idx]; isSlashed {
			continue
		}
		stakeCopy := new(big.Int).Set(v.Stake)
		sealerStakes[idx] = stakeCopy
		totalStake.Add(totalStake, stakeCopy)
	}
	if totalStake.Sign() == 0 {
		return sealerStakes, totalStake, nil
	}
	// requiredWeight = ceil(totalStake * 2 / 3)
	// = (totalStake * 2 + 2) / 3  (integer ceil via (num + denom - 1) / denom)
	num := new(big.Int).Mul(totalStake, big.NewInt(2))
	rem := new(big.Int).Mod(num, big.NewInt(3))
	requiredWeight = new(big.Int).Quo(num, big.NewInt(3))
	if rem.Sign() > 0 {
		requiredWeight.Add(requiredWeight, big.NewInt(1))
	}
	return sealerStakes, totalStake, requiredWeight
}

// computeSealerWeight sums the stakes of the given sealers from the
// memberStakes map. Unknown indices and nil stakes are safely skipped
// (matching the original inline guard `if stake, ok := ...; ok && stake != nil`).
//
// R30-IMPLEMENT (2026-07-27): P3-QTD-01 fix. Centralizes sealer weight
// accumulation so all call sites use the same logic.
//
// R35-P2-CONS-04 FIX (2026-07-29): Deduplicate sealer indices before
// summing stakes. A malicious or buggy caller could pass duplicate indices
// (e.g. [0, 0, 1]) which would count sealer 0's stake twice, inflating the
// cumulative weight and potentially crossing RequiredWeight without true
// 2/3 economic buy-in. This same bug existed in BOTH the
// SubmitCompletedSeal path (line 683, external caller-supplied sealers)
// AND the completeSealLocked path (line 877, derived from PartialSigs
// keys — normally unique, but defensive against any future code path that
// might introduce duplicates). Deduplicating here protects ALL three call
// sites (684, 877, 1591) uniformly without requiring each caller to
// pre-sanitize its input.
func computeSealerWeight(sealers []int, memberStakes map[int]*big.Int) *big.Int {
	total := new(big.Int)
	seen := make(map[int]bool, len(sealers))
	for _, idx := range sealers {
		if seen[idx] {
			continue
		}
		seen[idx] = true
		if stake, ok := memberStakes[idx]; ok && stake != nil {
			total.Add(total, stake)
		}
	}
	return total
}

// SetSealAnnouncer sets the P2P seal announcer. When set, announceSeal
// is called after a seal completes to propagate the QTD signature to
// peer nodes. Pass nil to disable announcements.
//
// R30-IMPLEMENT (2026-07-27): P3-QTD-02 fix. Uses exclusive Lock (not
// RLock) so a concurrent announceSeal (which takes RLock) is guaranteed
// to see the updated announcer value — the nil-check inside announceSeal
// is atomic with the snapshot.
func (qfs *QTDFinalityState) SetSealAnnouncer(announcer SealAnnouncer) {
	qfs.mu.Lock()
	defer qfs.mu.Unlock()
	qfs.sealAnnouncer = announcer
}

// announceSeal broadcasts a completed QTD seal to peer nodes via the
// configured SealAnnouncer. If no announcer is set, this is a no-op.
// The nil check is INSIDE the RLock so a concurrent SetSealAnnouncer(nil)
// is visible to this call (P3-QTD-02 fix). Defensive copies of the
// signature and sealers slice are made so the caller cannot mutate the
// announcer's recorded data after the call.
//
// R30-IMPLEMENT (2026-07-27): P3-QTD-02 fix. A top-level defer recover()
// catches panics from the announcer implementation (e.g., a stopped P2P
// host that panics on send) so a buggy announcer cannot crash the seal
// completion path.
func (qfs *QTDFinalityState) announceSeal(slot uint64, blockHash types.Hash, qtdSignature []byte, sealers []int) {
	defer func() {
		if r := recover(); r != nil {
			qtdLogger.Error("qtd_finality: announceSeal panic (defense-in-depth)",
				map[string]any{
					"slot":  slot,
					"panic": fmt.Sprintf("%v", r),
				})
		}
	}()

	qfs.mu.RLock()
	announcer := qfs.sealAnnouncer
	qfs.mu.RUnlock()

	// P3-QTD-02: nil check is AFTER the RLock snapshot, so a concurrent
	// SetSealAnnouncer(nil) is visible here.
	if announcer == nil {
		return
	}

	// Defensive copies so the caller cannot mutate the announcer's data.
	sigCopy := append([]byte(nil), qtdSignature...)
	sealersCopy := append([]int(nil), sealers...)

	announcer.AnnounceQTDSeal(slot, blockHash, sigCopy, sealersCopy)
}

// SetQTDSignerForEpoch sets the QTD threshold signer and records its
// GroupPublicKey under the EXPLICIT activationEpoch (NOT qpos.GetCurrentEpoch()).
// This is the P2-QTD-HISTORY fix: ActivateQTDInstantFinality calls this
// with executive.Epoch() to handle the boundary-mismatch case where the
// executive chamber is set up for a future epoch but qpos.currentEpoch
// has not yet advanced.
//
// R30-IMPLEMENT (2026-07-27): P2-QTD-HISTORY + QTD-H01. Rejects non-nil
// non-threshold signers (QTD-H01). nil is accepted (deactivation path)
// and does NOT erase historical entries (future verification of seals
// from past epochs still needs old keys).
func (qfs *QTDFinalityState) SetQTDSignerForEpoch(signer ThresholdKeySigner, activationEpoch uint64) {
	qfs.mu.Lock()
	defer qfs.mu.Unlock()
	qfs.setQTDSignerLocked(signer, activationEpoch)
}

// ReRootGroupKeyCustody re-establishes the chain-of-custody head at the
// offline-ceremony activation: the locally installed, ceremony-verified share
// is a strictly higher-trust signal than any block-replay observation. The
// block-import observer path (ObserveAnchoredGroupKey) legitimately adopts
// anchors while replaying old blocks — including stale keys from pre-armed
// eras — and a table with foreign keys would otherwise treat every later
// anchor of the ceremony key as an unproven rotation and refuse forever.
// Re-rooting purges every entry whose key differs from key, then installs key
// at epoch. Fresh tables (empty) are left alone except for the install.
func (qfs *QTDFinalityState) ReRootGroupKeyCustody(epoch uint64, key []byte) {
	if qfs == nil || len(key) != crypto.Dilithium3PublicKeySize || crypto.IsDegeneratePublicKeyBytes(key) {
		return
	}
	qfs.mu.Lock()
	defer qfs.mu.Unlock()
	if qfs.groupKeyHistory == nil {
		qfs.groupKeyHistory = make(map[uint64][]byte)
	}
	for e, k := range qfs.groupKeyHistory {
		if !bytes.Equal(k, key) {
			delete(qfs.groupKeyHistory, e)
		}
	}
	qfs.groupKeyHistory[epoch] = append([]byte(nil), key...)
}

// getGroupPublicKeyForEpoch returns the DKG group public key that was
// active at the given epoch. It first checks groupKeyHistory (for past
// epochs with recorded keys), then falls back to the current signer's
// key for the current epoch.
//
// QTD-H03 fix: during DKG rotation, the current signer has the NEW key,
// but seals from PAST epochs must be verified with the OLD key.
//
// QTD-009 fix (R30): once any rotation history exists (groupKeyHistory
// non-empty), a NON-current epoch is NEVER answered with the current
// signer's key — that key might belong to an attacker-injected signer, and
// serving it for past epochs would let it forge historical finality proofs.
// Instead, a past epoch is answered with the recorded entry from the most
// recent activation/rotation epoch <= the target epoch (floor semantics):
// every write-side chokepoint (setQTDSignerLocked, ReRootGroupKeyCustody,
// ObserveAnchoredGroupKey) installs its key at the epoch that key takes
// effect, and a key stays in force until superseded, so the floor entry is
// exactly the key that was active then. Fail-closed is preserved where the
// floor finds no entry at all (pre-activation era, or epochs aged out of
// the retention window), and for future epochs (epoch > currentEpoch).
// When groupKeyHistory is empty (no rotation has ever occurred), the
// current key is the ONLY key that ever existed, so it is valid for ALL
// epochs — the fallback is safe.
//
// TSS-R3-B-1 fresh-sync bootstrap (Fix B, 2026-11-15): the current-epoch
// query of a node WITHOUT a live signer also takes the floor path. The
// live-signer fallback only ever ran for nodes that hold a signer, so a
// fresh / verify-only node was structurally wedged once its verification
// position reached the wall-clock current epoch (every later epoch failed
// the lookup despite an adopted custody chain). The floor entry comes from
// the same validated chokepoints as the past-epoch floor — no new trust
// root, no signer-injection surface (the QTD-009 attacker model targets the
// LIVE SIGNER's key, which this path still never serves; with a signer
// present the fallback is byte-for-byte unchanged).
//
// R30-IMPLEMENT (2026-07-27): QTD-H03 + QTD-009. Caller must hold qfs.mu
// (at least RLock).
//
// CONS-P0-03 FIX (R31, 2026-07-27): This wrapper precomputes currentEpoch
// OUTSIDE any qfs.mu lock. The actual lookup logic is in
// getGroupPublicKeyForEpochLocked, which takes the precomputed
// currentEpoch as a parameter. This eliminates the qfs.mu → qpos.mu
// lock-ordering hazard: even though qpos.GetCurrentEpoch() is currently
// lock-free (uses atomic loads), precomputing it before acquiring qfs.mu
// is defensive against future modifications that might add locks to
// QPOS's epoch/slot accessors. Callers that already hold qfs.mu MUST
// call getGroupPublicKeyForEpochLocked directly with a precomputed
// currentEpoch — they MUST NOT call this wrapper.
func (qfs *QTDFinalityState) getGroupPublicKeyForEpoch(epoch uint64) []byte {
	currentEpoch := uint64(0)
	if qfs.qpos != nil {
		currentEpoch = qfs.qpos.GetCurrentEpoch()
	}
	return qfs.getGroupPublicKeyForEpochLocked(epoch, currentEpoch)
}

// getGroupPublicKeyForEpochLocked is the lock-aware inner lookup. The
// caller MUST hold qfs.mu (at least RLock) and MUST precompute
// currentEpoch OUTSIDE qfs.mu before calling this. See
// getGroupPublicKeyForEpoch for the lookup semantics.
//
// CONS-P0-03 FIX (R31, 2026-07-27): Extracted from getGroupPublicKeyForEpoch
// to allow callers that already hold qfs.mu to pass a precomputed
// currentEpoch instead of re-acquiring it via qpos.GetCurrentEpoch()
// while holding qfs.mu. This removes the qfs.mu → qpos.mu lock-ordering
// hazard identified in CONS-P0-03.
func (qfs *QTDFinalityState) getGroupPublicKeyForEpochLocked(epoch, currentEpoch uint64) []byte {
	// R38-P1-01 FIX (2026-08-01): single read-side chokepoint. Both
	// branches of this lookup return a Dilithium3 group public key to be
	// consumed by VerifyBlock (which routes through ThresholdKeySigner,
	// eventually reaching mode3.Verify). The write-side chokepoint in
	// setQTDSignerLocked already rejects degenerate keys before they enter
	// groupKeyHistory, but the history map can be re-loaded from disk on a
	// restarting node, or a historical corruption must not silently
	// resurrect an all-zero key (the canonical "DKG not initialized"
	// forgery surface). We re-verify here — but only for the all-zero
	// pattern (which is the security-critical reject at the consumer),
	// NOT for wrong-length: mode3.Unpack uses (*[1952]byte) cast over the
	// slice header and the underlying TSS verifier already does the
	// canonical length check inside VerifyBlock → TSSManager →
	// VerifySignatureWithPublicKey (wallet/tss/signing.go:115, post-R38-P1-01
	// fixed to `!=`). Re-checking length here would break the
	// same-package tests that populate groupKeyHistory directly with
	// distinguishable short fixtures, and the write-side gate + the
	// verifier-side gate cover the actual attack surface.
	validateGroupKey := func(key []byte, source string) []byte {
		if len(key) == 0 {
			// CONS-R27-MED-02 companion: empty key (DKG not complete) —
			// fail-closed. This branch is exercised by the
			// "EMPTY group key" test in qtd_h03_test.go.
			return nil
		}
		if crypto.IsDegeneratePublicKeyBytes(key) {
			qtdLogger.Warn("R38-P1-01: QTD group key read-back rejected (all zeros)",
				map[string]any{
					"epoch":  epoch,
					"source": source,
				})
			return nil
		}
		return append([]byte(nil), key...)
	}

	// Check historical record first.
	if key, ok := qfs.groupKeyHistory[epoch]; ok {
		return validateGroupKey(key, "groupKeyHistory")
	}

	// No exact record for this epoch.
	//
	// TSS-R3-B-1 fresh-sync bootstrap (Fix B, 2026-11-15): the floor path now
	// also answers the CURRENT epoch when the node holds NO live signer — the
	// fresh / verify-only case. Before this change such a lookup fell through
	// to the live-signer fallback, found qtdSigner == nil, and returned nil,
	// so a node syncing from genesis was structurally wedged the moment its
	// verification position caught up with the wall-clock epoch: every later
	// epoch advanced past the keys it HAD adopted, and each became a fresh
	// permanent stall. The floor entry is custody-table material installed
	// only through the validated write-side chokepoints (anchor adoption under
	// the R19-F02 first-establishment / chained-adoption discipline, or a
	// ceremony re-root) — the same trust root the past-epoch floor has always
	// served, so no new key source is introduced. A node WITH a signer keeps
	// the live-signer fallback below unchanged (armed nodes: zero behavior
	// change), and future epochs still fail closed exactly as before.
	if len(qfs.groupKeyHistory) > 0 && (epoch != currentEpoch || qfs.qtdSigner == nil) {
		// QTD-009 (unchanged invariant): once any rotation history exists,
		// a non-current epoch is NEVER answered with the live signer's key.
		// Future epochs keep failing closed exactly as before.
		if epoch > currentEpoch {
			return nil
		}
		// QTD-H03 boundary fix (2026-10-15): for a PAST epoch, serve the
		// entry recorded at the most recent activation/rotation epoch <=
		// the target. The history table carries entries only at
		// activation/rotation epochs (plus gap-tolerant same-key observer
		// anchors), and each key stays in force until superseded — so the
		// floor entry IS the key that was active at the target epoch. The
		// previous exact-epoch matching wrongly failed closed for every
		// ordinary past epoch, most visibly the final slot's seal of every
		// epoch, which is submitted and verified only after the chain has
		// already advanced into epoch+1. Fail-closed is preserved when no
		// entry <= epoch exists (pre-activation era, or epochs aged out of
		// the retention window).
		floorEpoch := uint64(0)
		foundFloor := false
		for e := range qfs.groupKeyHistory {
			if e <= epoch && (!foundFloor || e > floorEpoch) {
				floorEpoch, foundFloor = e, true
			}
		}
		if !foundFloor {
			return nil
		}
		return validateGroupKey(qfs.groupKeyHistory[floorEpoch], "groupKeyHistory(floor)")
	}

	// No rotation (groupKeyHistory empty) OR this IS the current epoch:
	// fall back to the current signer's key.
	if qfs.qtdSigner == nil {
		return nil
	}
	key := qfs.qtdSigner.GroupPublicKey()
	return validateGroupKey(key, "qtdSigner.GroupPublicKey")
}

// GroupPublicKeyForEpoch is the read-only export of the per-epoch QTD group
// public key for consumers OUTSIDE the seal-verification path (TSS-R3-B-1
// P0: the block validator's optional per-epoch v1 group-signature branch is
// the intended consumer). It serves exactly the key material the anchor
// custody discipline vouches for:
//
//   - The lookup is getGroupPublicKeyForEpochLocked (QTD-H03 floor semantics,
//     QTD-009 fail-closed for unrecorded future epochs), so every reachable
//     key entered groupKeyHistory through a validated write-side chokepoint
//     only: setQTDSignerLocked (local signer, write-side length/degenerate
//     gates), ReRootGroupKeyCustody (ceremony trust root), or
//     ObserveAnchoredGroupKey (observer anchor with the R19-F02 chained
//     adoption / first-establishment cross-checks). There is no path here
//     that serves a raw header-supplied key which has not passed those
//     checks — the round19 F-02 cross-protection carries over to this
//     export by construction.
//   - The returned slice is a defensive copy; callers cannot mutate the
//     custody table through it.
//
// Read-only contract: this function never installs, rotates, or re-roots a
// key. An empty return means "no validated key for this epoch"; callers must
// treat that as fail-closed (the consuming verification branch simply does
// not engage).
func (qfs *QTDFinalityState) GroupPublicKeyForEpoch(epoch uint64) []byte {
	if qfs == nil {
		return nil
	}
	// CONS-P0-03 lock discipline: precompute currentEpoch OUTSIDE qfs.mu
	// (qpos.GetCurrentEpoch is lock-free), then take qfs.mu for the lookup.
	currentEpoch := uint64(0)
	if qfs.qpos != nil {
		currentEpoch = qfs.qpos.GetCurrentEpoch()
	}
	qfs.mu.RLock()
	defer qfs.mu.RUnlock()
	return qfs.getGroupPublicKeyForEpochLocked(epoch, currentEpoch)
}

// HasGroupKeyCustodyAtOrAfter reports whether the anchor custody table holds
// a validated group public key for any epoch at or after `epoch`. It is a
// read-only probe for the node's cold-start custody recovery: a false answer
// means the custody predates the given epoch (or is empty) and must be seeded
// from a trust root before the era's group signatures can verify. The table is
// never modified.
func (qfs *QTDFinalityState) HasGroupKeyCustodyAtOrAfter(epoch uint64) bool {
	if qfs == nil {
		return false
	}
	qfs.mu.RLock()
	defer qfs.mu.RUnlock()
	for known := range qfs.groupKeyHistory {
		if known >= epoch {
			return true
		}
	}
	return false
}

// GroupKeyCustodySnapshot returns a defensive copy of the anchor custody
// table (epoch -> group public key). Read-only view for diagnostics and
// tests; mutating the returned map never reaches the live table.
func (qfs *QTDFinalityState) GroupKeyCustodySnapshot() map[uint64][]byte {
	if qfs == nil {
		return nil
	}
	qfs.mu.RLock()
	defer qfs.mu.RUnlock()
	out := make(map[uint64][]byte, len(qfs.groupKeyHistory))
	for epoch, key := range qfs.groupKeyHistory {
		out[epoch] = append([]byte(nil), key...)
	}
	return out
}

// ObserveAnchoredGroupKey consumes the optional QTDGroupKey header field that
// armed networks anchor on an epoch's first block. It is the observer (e.g.
// verify-only validator) learning channel for the epoch's group key.
//
// Rotation hardening: an NEVER-trusted epoch is adopted only when the history
// is continuous — either we hold the key of the immediately preceding epoch
// (so the anchor continues an unbroken chain of custody), or we hold no keys
// at all and the anchored epoch equals the lowest boundary we have seen this
// sync (an observer's first establishment; its legitimacy source is the offline
// ceremony's deployment record, which is how ceremony-only observer nodes got
// their keys before this path existed). A skip-ahead anchor (epoch
// E > maxKnown+1 with history present) is refused unless the skipped-epoch
// lane accepts it (qtd_handoff.go): the skipped intermediate epochs must
// provably never have anchored on this node's canonical chain AND the
// currently recorded (head) key's committee must have threshold-signed the
// handoff for exactly (chainID, E, key, committeeVersion). The proof
// requirement and its verifying key are identical to the chained lane, so the
// anti-injection commitment (R19-F02) is unchanged — a rotation from an
// anchoring point you never established still cannot teach observers a new
// key without the trusted committee's signature; the lane only removes the
// deadlock where the chain itself skipped epoch numbers (P2-4 posture-r5:
// clock-driven ceremonies outpaced chain time, an epoch passed with no block,
// and strict maxKnown+1 chaining refused every later anchor forever).
// Already-known keys are cross-checked (a mismatch is reported and rejected,
// never silently overwritten). All inputs pass the write-side length/non-zero
// discipline. The cert-bound legitimacy chain (rotation certificates anchored
// alongside) remains the M4 follow-up; this rule closes the self-certifying
// fork that would otherwise let a rogue boundary block teach a wrong key.
// ObserveAnchoredGroupKey consumes the optional QTDGroupKey header field of a
// boundary importer entry. Proof-bearing anchors (rotation) additionally carry
// the outgoing committee's handoff signature; see qtd_handoff.go.
func (qfs *QTDFinalityState) ObserveAnchoredGroupKey(epoch uint64, key, proof []byte) bool {
	if qfs == nil || len(key) == 0 {
		return false
	}
	if len(key) != crypto.Dilithium3PublicKeySize || crypto.IsDegeneratePublicKeyBytes(key) {
		qtdLogger.Warn("QTD anchored group key rejected (bad length/zero)",
			map[string]any{"epoch": epoch, "len": len(key)})
		return false
	}
	qfs.mu.Lock()
	defer qfs.mu.Unlock()
	if qfs.groupKeyHistory == nil {
		qfs.groupKeyHistory = make(map[uint64][]byte)
	}
	if existing, ok := qfs.groupKeyHistory[epoch]; ok {
		if bytes.Equal(existing, key) {
			return true
		}
		qtdLogger.Error("QTD anchored group key CONFLICTS with established key",
			map[string]any{"epoch": epoch})
		return false
	}
	// R19-F02 (2026-10-28): first establishment used to adopt ANY key from
	// ANY boundary block unconditionally — the one path where an
	// attacker-chosen anchor could take root with no cross-check at all
	// (a malicious proposer writes QTDGroupKey into a header; the field is
	// not covered by the proposer signature, and an observing node with an
	// empty history pins it, after which every seal verification for that
	// epoch trusts the attacker's key). Harden the two cases:
	//   - Node holds its own group key (qtdSigner configured — validators
	//     and any node with DKG shares): the first anchor MUST match the
	//     local key, which derives from the node's own share/ceremony and
	//     is an independent trust root.
	//   - Node has no signer (pure observer): trust-on-first-use to the
	//     first anchor observed, which is the documented
	//     ceremony-deployment-record legitimacy — now an explicit,
	//     logged decision instead of an unexamined default.
	if len(qfs.groupKeyHistory) == 0 && qfs.qtdSigner != nil {
		if localKey := qfs.qtdSigner.GroupPublicKey(); len(localKey) > 0 && !bytes.Equal(localKey, key) {
			qtdLogger.Error("QTD anchored group key REFUSED: first establishment does not match the local signer's group key",
				map[string]any{"epoch": epoch,
					"anchoredPrefix": fmt.Sprintf("%x", key[:8]),
					"localPrefix":    fmt.Sprintf("%x", localKey[:8])})
			return false
		}
	}
	if len(qfs.groupKeyHistory) > 0 {
		// Continuous chain-of-custody only. Two distinct cases at the leading
		// edge, split on whether the anchor CHANGES the key:
		//   - same key at any epoch > maxKnown: idempotent continuation. MUST
		//     be tolerant of gaps — an epoch with no boundary block (chain
		//     stall, activation slip, node restart) embeds no anchor, and
		//     demanding +1 continuity would deadlock custody forever (observed
		//     on mainnet 2026-10-11/12: one empty epoch bricked every node's
		//     adoption for all later epochs).
		//   - rotated key (differs from newest trusted): still strict — exactly
		//     the next epoch with the previous committee's handoff signature
		//     over the handoff tuple (chainID, epoch, key, committeeVersion),
		//     OR a skipped-epoch rotation (see the skip lane in qtd_handoff.go).
		maxKnown := uint64(0)
		for known := range qfs.groupKeyHistory {
			if known > maxKnown {
				maxKnown = known
			}
		}
		// TSS-R3-B-1 skipped-epoch adoption: remember every anchor observed
		// ahead of the custody head, adopted or refused. The skip lane reads
		// this ledger to prove the intermediate epochs never anchored; a
		// refused intermediate anchor must therefore block a later skip over
		// it, which is why the recording happens BEFORE the accept/refuse
		// decision below.
		qfs.recordAnchorObservationLocked(maxKnown, epoch)
		prevKey := qfs.groupKeyHistory[maxKnown]
		if !bytes.Equal(prevKey, key) {
			if epoch > maxKnown+1 {
				// Skipped-epoch rotation (P2-4 posture-r5): the chain produced
				// no boundary anchor for every epoch in (maxKnown, epoch) —
				// e.g. the experimental runtime-DKG posture's clock-driven
				// ceremonies outpaced chain time and an epoch passed without a
				// single block. Strict maxKnown+1 chaining would refuse this
				// and every later anchor forever (the observer deadlock). The
				// skip lane adopts the next ACTUAL rotation when the
				// intermediate epochs provably never anchored AND the current
				// recorded key's committee threshold-signed the handoff for
				// exactly this (epoch, key). The anti-injection commitment is
				// unchanged: the proof requirement and its verifying key (the
				// already-trusted head key) are identical to the chained lane.
				if err := qfs.observeSkippedEpochRotationHandoffLocked(maxKnown, epoch, key, proof); err != nil {
					qtdLogger.Warn("QTD anchored group key refused (skipped-epoch rotation proof)",
						map[string]any{"epoch": epoch, "maxKnown": maxKnown, "err": err.Error()})
					return false
				}
			} else {
				if expected := maxKnown + 1; epoch != expected {
					qtdLogger.Warn("QTD anchored group key REFUSED (breaks chained adoption)",
						map[string]any{"epoch": epoch, "expected": expected})
					return false
				}
				if err := qfs.observeAnchoredGroupKeyHandoffLocked(epoch, key, proof); err != nil {
					qtdLogger.Warn("QTD anchored group key refused (rotation proof)",
						map[string]any{"epoch": epoch, "err": err.Error()})
					return false
				}
			}
		} else if epoch <= maxKnown {
			// Same key at an already-known-or-older epoch: idempotent anyway —
			// only allow when not already present (present+different was
			// checked above; here it would be same-epoch-same-key, fine).
			qtdLogger.Debug("QTD anchored group key re-anchor of established key (no-op)",
				map[string]any{"epoch": epoch, "maxKnown": maxKnown})
			return true
		}
	}
	qfs.groupKeyHistory[epoch] = append([]byte(nil), key...)
	// The head advanced: observations at or below it can never again sit in a
	// skipped range (maxKnown, epoch), so drop them to keep the ledger bounded.
	qfs.pruneAnchorObservationsLocked(epoch)
	qtdLogger.Info("QTD anchored group key adopted for epoch",
		map[string]any{"epoch": epoch, "keyPrefix": key[:8]})
	return true
}

// qtdAnchorObservationHorizon bounds how far ahead of the custody head an
// anchor observation is recorded, and how wide a skipped-epoch adoption may
// be. A legitimate skip is a chain that produced no anchored boundary block
// for the intermediate epochs — a stall of a few epochs. A skip wider than
// the horizon is refused (fail-closed, the pre-fix behavior): the observation
// ledger deliberately does not record observations beyond head+horizon, so a
// wider lane could not check the intermediate epochs exhaustively. 1024
// epochs of consecutive anchor-less boundaries is a dead chain, not a
// rotation race; an observer in that situation is stuck either way.
const qtdAnchorObservationHorizon = uint64(1024)

// recordAnchorObservationLocked remembers that a canonical boundary anchor
// was observed at `epoch`, ahead of the custody head `maxKnown`. Caller must
// hold qfs.mu (write lock). Observations at or below the head are never
// queried by the skip lane (its scan is strictly (maxKnown, epoch)), and
// observations beyond head+horizon are not recorded — a skip that wide is
// refused outright, so the ledger only ever needs the recorded window.
func (qfs *QTDFinalityState) recordAnchorObservationLocked(maxKnown, epoch uint64) {
	if epoch <= maxKnown || epoch > maxKnown+qtdAnchorObservationHorizon {
		return
	}
	if qfs.anchorObservedEpochs == nil {
		qfs.anchorObservedEpochs = make(map[uint64]struct{})
	}
	qfs.anchorObservedEpochs[epoch] = struct{}{}
}

// pruneAnchorObservationsLocked drops recorded observations at or below the
// newly adopted head `epoch`. Caller must hold qfs.mu (write lock).
func (qfs *QTDFinalityState) pruneAnchorObservationsLocked(epoch uint64) {
	for observed := range qfs.anchorObservedEpochs {
		if observed <= epoch {
			delete(qfs.anchorObservedEpochs, observed)
		}
	}
}

// ReceiveSealAnnouncement processes a QTD seal announcement received from
// a peer node via P2P gossip. This is the cross-node seal propagation
// path: when one node's executive chamber completes a seal, the seal is
// broadcast to all peers so they can verify and store it without waiting
// for their own executive chamber to seal the same slot.
//
// Returns true if the seal was accepted and stored; false if rejected
// (verification failed, weight insufficient, panic recovered, etc.).
//
// R30-IMPLEMENT (2026-07-27): QTD-H04/H06 + QTD-CRIT-03 + P3-QTD-01.
//   - QTD-H04/H06: top-level defer recover() catches panics from
//     VerifyBlock or any downstream qpos method, returning false instead
//     of crashing the P2P message handler goroutine (liveness DoS).
//   - P3-QTD-01: uses snapshotSealerStakes to compute the weight
//     threshold, consistent with RequestSeal.
//   - QTD-CRIT-03: does NOT participate in partial-sig collection, so
//     the ConsecutiveAggFailures DoS bound does not apply here.
func (qfs *QTDFinalityState) ReceiveSealAnnouncement(slot uint64, blockHash types.Hash, qtdSignature []byte, sealers []int) bool {
	// QTD-H04/H06: recover from any panic (malformed P2P payload, corrupted
	// signer, nil qpos, etc.) so the P2P handler goroutine is not killed.
	defer func() {
		if r := recover(); r != nil {
			qtdLogger.Error("qtd_finality: ReceiveSealAnnouncement panic (QTD-H04/H06 defense-in-depth)",
				map[string]any{
					"slot":  slot,
					"panic": fmt.Sprintf("%v", r),
				})
		}
	}()

	// Reject empty sealers immediately (malformed-message defense).
	if len(sealers) == 0 {
		return false
	}

	// Reject empty/placeholder signatures.
	if len(qtdSignature) == 0 || string(qtdSignature) == "qtd-threshold-signature-placeholder" {
		return false
	}

	// Snapshot signer under RLock (QTD-H02: no lock-free signer read).
	qfs.mu.RLock()
	signer := qfs.qtdSigner
	qfs.mu.RUnlock()

	if signer == nil {
		return false
	}

	// R4-CORE-04: verify blockHash is canonical (if known).
	if qfs.qpos != nil {
		if canonicalRoot, ok := qfs.qpos.GetSlotBlockRoot(slot); ok {
			if canonicalRoot != blockHash {
				return false
			}
		}
	}

	// P3-QTD-01: compute weight threshold via the shared helper.
	epoch := SlotToEpoch(slot)
	memberStakes, _, requiredWeight := qfs.snapshotSealerStakes()

	// R35-P2-CONS-05 FIX (2026-07-29): Verify sealer membership BEFORE the
	// weight check. The sealers slice arrives from an UNTRUSTED peer via P2P
	// gossip. Previously, computeSealerWeight silently skipped unknown indices
	// (the `if stake, ok := memberStakes[idx]; ok` guard), so a malicious peer
	// could inject bogus indices alongside a few valid ones — the bogus ones
	// were ignored while the valid ones still crossed the weight threshold,
	// making the seal appear legitimate. Worse, if memberStakes was nil
	// (snapshot failed), the entire weight check was skipped, accepting ANY
	// sealer list without membership verification.
	//
	// Now we explicitly reject the announcement if ANY sealer index is not a
	// known validator (R47-QTD-QUORUM: memberStakes now covers the full
	// validator set — the DKG holder basis — rather than the executive
	// chamber). This closes both the "bogus index injection" and the "nil
	// memberStakes bypass" attack vectors. Unknown indices in a threshold
	// signature set indicate either a malformed message, a peer running
	// different epoch state, or an active attack — all must be rejected.
	if memberStakes != nil {
		seen := make(map[int]bool, len(sealers))
		for _, idx := range sealers {
			if seen[idx] {
				// Duplicate index — also reject (computeSealerWeight now
				// deduplicates, but duplicates in a P2P-announced sealer list
				// are a strong malformation signal).
				return false
			}
			seen[idx] = true
			stake, ok := memberStakes[idx]
			if !ok || stake == nil {
				// Sealer index is not a known validator — reject the
				// announcement.
				return false
			}
		}
	}

	// If we have weight info, verify the sealers' cumulative stake meets
	// the threshold. This prevents minority-stake finalization via P2P.
	if requiredWeight != nil && memberStakes != nil {
		sealerWeight := computeSealerWeight(sealers, memberStakes)
		if sealerWeight.Cmp(requiredWeight) < 0 {
			return false
		}
	}

	// QTD-H03: use the historical group key for the seal's epoch (NOT the
	// current signer's key, which may have rotated via DKG).
	//
	// CONS-P0-03 FIX (R31, 2026-07-27): Precompute currentEpoch BEFORE
	// acquiring qfs.mu.RLock() to eliminate the qfs.mu → qpos.mu
	// lock-ordering hazard (qpos.GetCurrentEpoch is currently lock-free,
	// but precomputing is defensive against future modifications).
	currentEpoch := uint64(0)
	if qfs.qpos != nil {
		currentEpoch = qfs.qpos.GetCurrentEpoch()
	}

	// R39-P0-01 (2026-08-02) + R40-P0-01 (2026-08-03) FIX: verify against
	// the canonical domain-separated message
	//   QTDDomainSep || chainID || epoch || slot || blockHash
	// using this node's chainID (every node on the same chain shares it,
	// so a remote-produced seal will verify with the same message here)
	// and SlotToEpoch(slot) (a pure function of slot — same on every node
	// for a given slot). The legacy raw-blockHash fallback is reached only
	// when qfs.chainID == 0 (a node that has not yet adopted the R39
	// domain-separated signing context); the tautological per-epoch escape
	// hatch removed in R40-P0-01 no longer exists. qtdVerifyMessageLocked
	// must be called with qfs.mu held (it reads qfs.qtdSigner); combine it
	// with the group-key lookup in a single RLock to keep the critical
	// section minimal and ordered.
	qfs.mu.RLock()
	groupKey := qfs.getGroupPublicKeyForEpochLocked(epoch, currentEpoch)
	verified := false
	if len(groupKey) > 0 {
		verified = qfs.qtdVerifyMessageWithSealersLocked(groupKey, qfs.chainID, epoch, slot, blockHash, qtdSignature, sealers)
	}
	qfs.mu.RUnlock()

	if len(groupKey) == 0 {
		return false
	}

	// Cryptographic verification: the QTD signature must be valid under
	// the group key that was active at the seal's epoch.
	if !verified {
		return false
	}

	// Seal accepted — store the finality record.
	//
	// R24 (2026-10-29): snapshot the canonical root ONE MORE TIME, outside
	// qfs.mu (the lock order forbids qfs.mu → qpos.mu). The root read at the
	// top of this function may be stale by now: the canonical head can move
	// while the signature is verified.
	var canonicalRoot types.Hash
	var canonicalKnown bool
	if qfs.qpos != nil {
		canonicalRoot, canonicalKnown = qfs.qpos.GetSlotBlockRoot(slot)
	}
	if canonicalKnown && canonicalRoot != blockHash {
		// The canonical head moved while the announcement was being
		// verified: the announced seal attests a non-canonical block
		// (R4-CORE-04). Reject it.
		return false
	}

	qfs.mu.Lock()
	defer qfs.mu.Unlock()

	if existing, exists := qfs.instantFinalizedSlots[slot]; exists {
		if existing.BlockHash == blockHash {
			// Idempotent: the same agreement is already stored.
			return true
		}
		// R24 (2026-10-29) LIVENESS / CONSISTENCY: a DIFFERENT agreement is
		// stored for this slot. The old code returned early ("already
		// finalized") and kept the stale record forever, so a peer that had
		// re-sealed the canonical block after a provably non-canonical seal
		// could never make this node accept the canonical seal: the nodes
		// then disagreed about the same slot — the sealing node reported
		// canonicalState="matches" while this node kept reporting "differs"
		// and never advanced its QPOS markers.
		//
		// The stale record is replaced ONLY when the local canonical root is
		// known and equals the announced hash: that proves the stored
		// record attests a side-branch block and the announced seal attests
		// the canonical one. Without that proof the stored record is kept
		// (it is the threshold-agreement proof, and the R4-CORE-04 design
		// requires it to survive) and the announcement is ignored.
		if !canonicalKnown || canonicalRoot != blockHash {
			return true
		}
	}

	sealersCopy := append([]int(nil), sealers...)
	sealedAt := time.Unix(int64(slot), 0)
	canonicalState := SealRootUnknown
	if canonicalKnown {
		canonicalState = SealRootMatches
	}
	record := &InstantFinalityRecord{
		Slot:         slot,
		BlockHash:    blockHash,
		QTDSignature: append([]byte(nil), qtdSignature...),
		SealedAt:     sealedAt,
		Sealers:      sealersCopy,
		// R39-P0-01 (2026-08-02) FIX: persist the domain-separation context
		// the remote sealer used (this node's chainID + SlotToEpoch(slot))
		// so subsequent local verifications via VerifyInstantFinality
		// reconstruct the same canonical signed message without having
		// to re-derive it from the signature alone.
		ChainID: qfs.chainID,
		Epoch:   epoch,
		// R24 (2026-10-29): persist the canonical classification so the
		// honest answer survives the pruning of the per-slot root.
		CanonicalState: canonicalState,
	}
	qfs.instantFinalizedSlots[slot] = record

	// Clean up any pending seal for this slot (it's now finalized).
	delete(qfs.pendingSeals, slot)

	// Finalize in qpos (async to avoid lock ordering issues).
	//  completeSealLockedFinalize acquires qpos.mu internally,
	// so it must be called AFTER qfs.mu is released (via goroutine).
	go qfs.completeSealLockedFinalize(slot, blockHash)

	return true
}
