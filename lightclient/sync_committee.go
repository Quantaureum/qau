// Quantaureum Node source, version 1.0.0.
package lightclient

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/quantaureum/qau/consensus"
	"github.com/quantaureum/qau/crypto"
	"github.com/quantaureum/qau/encoding"
)

var (
	ErrSyncCommitteeNotAvailable   = errors.New("sync committee not available")
	ErrInsufficientSyncSignatures  = errors.New("insufficient sync committee signatures")
	ErrInvalidSyncCommitteeBits    = errors.New("invalid sync committee bitfield")
	ErrSyncCommitteeSigMismatch    = errors.New("sync committee signature count mismatch with bitfield")
	ErrSyncCommitteePeriodMismatch = errors.New("header epoch outside loaded sync committee period")
)

// MinSyncCommitteeSignatures returns the minimum number of sync committee
// members that must sign a header: ceil(2n/3).
//
// R5-SYNC-THRESHOLD FIX (2026-11-08): the previous formula
// int(float64(n) * 2 / 3) truncated toward zero whenever 2n/3 is not an
// integer — a 4-member committee required only 2 signatures (50%), a 7-member
// committee 4 (57%) — so a minority could get a header accepted by light
// clients, breaking the 2/3 safety floor. Integer arithmetic keeps the
// ceiling exact for every committee size and is the single source of truth
// for the participation check. (The reported n=6 -> 3 value does not
// reproduce: 2n/3 is exact for multiples of 3, where the old code already
// required 4.)
func MinSyncCommitteeSignatures(n int) int {
	if n <= 0 {
		return 0
	}
	// ceil(2n/3) == floor((2n + 2)/3) for positive integers.
	return (2*n + 2) / 3
}

// SyncCommitteeInfo holds the sync committee data needed by light clients.
type SyncCommitteeInfo struct {
	Period           uint64
	ValidatorPubKeys [][]byte // Public keys of committee members (Dilithium3)
	AggregatePubKey  []byte   // For BLS-compatible systems (not used with Dilithium3)
}

// SyncCommitteeVerifier verifies block headers using sync committee signatures.
type SyncCommitteeVerifier struct {
	currentCommittee *SyncCommitteeInfo
	nextCommittee    *SyncCommitteeInfo
}

// NewSyncCommitteeVerifier creates a new sync committee verifier.
func NewSyncCommitteeVerifier() *SyncCommitteeVerifier {
	return &SyncCommitteeVerifier{}
}

// UpdateCurrentCommittee updates the current sync committee.
func (v *SyncCommitteeVerifier) UpdateCurrentCommittee(info *SyncCommitteeInfo) {
	v.currentCommittee = info
}

// UpdateNextCommittee updates the next sync committee.
func (v *SyncCommitteeVerifier) UpdateNextCommittee(info *SyncCommitteeInfo) {
	v.nextCommittee = info
}

// RotateCommittee rotates to the next sync committee.
func (v *SyncCommitteeVerifier) RotateCommittee() {
	v.currentCommittee = v.nextCommittee
	v.nextCommittee = nil
}

// GetCurrentCommittee returns the current sync committee info.
func (v *SyncCommitteeVerifier) GetCurrentCommittee() *SyncCommitteeInfo {
	return v.currentCommittee
}

// HasActiveCommittee reports whether a non-empty sync committee is loaded.
// Callers must not treat a nil VerifyBlockHeader result as signature-verified
// when this returns false: the header was accepted as a pre-sync-committee
// block, not verified.
func (v *SyncCommitteeVerifier) HasActiveCommittee() bool {
	return v.currentCommittee != nil && len(v.currentCommittee.ValidatorPubKeys) > 0
}

// VerifyBlockHeader verifies a block header using the sync committee signature.
// It returns nil only when the signature was verified, or when no committee is
// loaded and the header carries no sync committee data (pre-sync-committee
// block). It returns ErrSyncCommitteeNotAvailable when the header carries sync
// committee data but no committee is configured.
func (v *SyncCommitteeVerifier) VerifyBlockHeader(header *encoding.BlockHeader) error {
	if header == nil {
		return ErrInvalidHeader
	}

	if v.currentCommittee == nil || len(v.currentCommittee.ValidatorPubKeys) == 0 {
		// AUDIT (2026) CRIT-02: Fail-closed when committee is not
		// configured but the header carries sync committee signatures.
		// Previously, empty sig/bits returned nil (valid) — fail-open.
		if len(header.SyncCommitteeSig) > 0 || len(header.SyncCommitteeBits) > 0 {
			return ErrSyncCommitteeNotAvailable
		}
		return nil // No sync committee data and no committee configured — pre-sync-committee block
	}

	// Bind the header to the loaded committee period: a committee for period P
	// must not verify headers whose epoch falls in any other period.
	if headerPeriod := header.Epoch / consensus.SyncCommitteePeriod; headerPeriod != v.currentCommittee.Period {
		return fmt.Errorf("%w: header epoch %d (period %d) does not match loaded committee period %d",
			ErrSyncCommitteePeriodMismatch, header.Epoch, headerPeriod, v.currentCommittee.Period)
	}

	committeeSize := len(v.currentCommittee.ValidatorPubKeys)
	bitfield := header.SyncCommitteeBits

	// AUDIT (2026) CRIT-02: Reject oversized bitfields. An attacker can
	// set bits at indices >= committeeSize to inflate participantCount without
	// any actual signature verification (the verification loop only iterates
	// [0, committeeSize)). Limit bitfield to exactly ceil(committeeSize/8) bytes.
	maxBitfieldLen := (committeeSize + 7) / 8
	if len(bitfield) > maxBitfieldLen {
		return fmt.Errorf("%w: bitfield length %d exceeds maximum %d for committee size %d",
			ErrInvalidSyncCommitteeBits, len(bitfield), maxBitfieldLen, committeeSize)
	}
	// Reject set bits beyond the committee membership in the final byte.
	for i := committeeSize; i < len(bitfield)*8; i++ {
		if isBitSet(bitfield, i) {
			return fmt.Errorf("%w: bitfield has set bit %d beyond committee size %d",
				ErrInvalidSyncCommitteeBits, i, committeeSize)
		}
	}

	// AUDIT (2026) CRIT-02: Fail-closed when signatures/bits are empty
	// but committee is configured. Previously returned nil (valid).
	if len(header.SyncCommitteeSig) == 0 || len(bitfield) == 0 {
		return ErrInsufficientSyncSignatures
	}

	// Count participating members from bitfield — only in-bounds bits.
	participantCount := 0
	for i := 0; i < committeeSize; i++ {
		if isBitSet(bitfield, i) {
			participantCount++
		}
	}
	if participantCount == 0 {
		return ErrInsufficientSyncSignatures
	}

	// Check minimum participation (ceil(2n/3)); committeeSize > 0 here.
	minRequired := MinSyncCommitteeSignatures(committeeSize)
	if participantCount < minRequired {
		return fmt.Errorf("%w: got %d, need at least %d of %d",
			ErrInsufficientSyncSignatures, participantCount, minRequired, committeeSize)
	}

	// Parse concatenated signatures
	signatures := parseConcatenatedSignatures(header.SyncCommitteeSig, bitfield, committeeSize)
	if len(signatures) != participantCount {
		return ErrSyncCommitteeSigMismatch
	}

	// Compute the signing data (same as what committee members signed)
	signingData, err := computeSyncCommitteeSigningData(header)
	if err != nil {
		return fmt.Errorf("compute sync committee signing data: %w", err)
	}

	// Verify each signature
	sigIdx := 0
	for i := 0; i < committeeSize; i++ {
		if !isBitSet(bitfield, i) {
			continue
		}
		if sigIdx >= len(signatures) {
			return ErrSyncCommitteeSigMismatch
		}

		pubKeyBytes := v.currentCommittee.ValidatorPubKeys[i]
		pubKey, err := crypto.PublicKeyFromBytes(pubKeyBytes)
		if err != nil {
			return fmt.Errorf("invalid committee member public key at index %d: %w", i, err)
		}

		if !crypto.Verify(pubKey, signingData, signatures[sigIdx]) {
			return fmt.Errorf("sync committee signature verification failed at index %d", i)
		}
		sigIdx++
	}

	return nil
}

// computeSyncCommitteeSigningData returns the exact payload that sync
// committee members sign and the verifier checks.
//
// R2-15 FIX: both sides now reuse consensus.BuildSyncCommitteeMessage (the
// producer's builder) and derive blockRoot from
// encoding.BlockHeaderSigningRoot, which clears SyncCommitteeSig/Bits and the
// other post-signing fields. The previous implementation used a different
// domain tag and field order than the producer, and it hashed the header
// including the sync committee signature itself — a self-reference no honest
// signer could satisfy.
func computeSyncCommitteeSigningData(header *encoding.BlockHeader) ([]byte, error) {
	blockRoot, err := encoding.BlockHeaderSigningRoot(header)
	if err != nil {
		return nil, err
	}
	return consensus.BuildSyncCommitteeMessage(
		header.ChainID, header.Epoch, header.Height, header.Slot, blockRoot,
	), nil
}

// countSetBits counts the number of set bits in a bitfield.
func countSetBits(bitfield []byte) int {
	count := 0
	for _, b := range bitfield {
		for i := 0; i < 8; i++ {
			if b&(1<<i) != 0 {
				count++
			}
		}
	}
	return count
}

// isBitSet checks if a specific bit is set in the bitfield.
func isBitSet(bitfield []byte, index int) bool {
	if index < 0 {
		return false
	}
	byteIdx := index / 8
	if byteIdx >= len(bitfield) {
		return false
	}
	bitIdx := index % 8
	return bitfield[byteIdx]&(1<<bitIdx) != 0
}

// parseConcatenatedSignatures parses concatenated Dilithium3 signatures based on the bitfield.
// Each Dilithium3 signature is 3293 bytes.
// AUDIT (2026) CRIT-02: Only count in-bounds bits (indices < committeeSize).
func parseConcatenatedSignatures(aggregatedSig []byte, bitfield []byte, committeeSize int) [][]byte {
	participantCount := 0
	for i := 0; i < committeeSize; i++ {
		if isBitSet(bitfield, i) {
			participantCount++
		}
	}
	if participantCount == 0 {
		return nil
	}

	// Dilithium3 signature size
	const dilithium3SigSize = 3293

	expectedLen := participantCount * dilithium3SigSize
	if len(aggregatedSig) < expectedLen {
		// Try variable-length parsing
		return parseVariableLengthSignatures(aggregatedSig, participantCount)
	}
	if len(aggregatedSig) != expectedLen {
		// Reject trailing signature bytes rather than silently ignoring them.
		return nil
	}

	signatures := make([][]byte, 0, participantCount)
	for i := 0; i < participantCount; i++ {
		start := i * dilithium3SigSize
		end := start + dilithium3SigSize
		if end > len(aggregatedSig) {
			break
		}
		sig := make([]byte, dilithium3SigSize)
		copy(sig, aggregatedSig[start:end])
		signatures = append(signatures, sig)
	}
	return signatures
}

// parseVariableLengthSignatures parses signatures with length prefixes.
func parseVariableLengthSignatures(data []byte, expectedCount int) [][]byte {
	signatures := make([][]byte, 0, expectedCount)
	offset := 0
	for offset+2 <= len(data) && len(signatures) < expectedCount {
		sigLen := int(binary.BigEndian.Uint16(data[offset : offset+2]))
		offset += 2
		if offset+sigLen > len(data) {
			break
		}
		sig := make([]byte, sigLen)
		copy(sig, data[offset:offset+sigLen])
		signatures = append(signatures, sig)
		offset += sigLen
	}
	return signatures
}
