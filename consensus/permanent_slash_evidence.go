// Quantaureum Node source, version 1.0.0.
package consensus

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"

	qcrypto "github.com/quantaureum/qau/crypto"
	"github.com/quantaureum/qau/types"
)

const (
	maxPermanentSlashEvidenceEntries = 64
	maxPermanentSlashVoteSigBytes    = 8192
	maxPermanentSlashEvidenceAge     = int64(7 * 24 * 60 * 60)
)

var (
	errPermanentSlashEvidenceMalformed = errors.New("permanent slash evidence: malformed")
	errPermanentSlashEvidenceInvalid   = errors.New("permanent slash evidence: invalid")
)

// PermanentSlashEvidenceReason reports whether reason is one of the permanent
// ban offenses whose on-chain state marker must be committed deterministically.
func PermanentSlashEvidenceReason(reason SlashingReason) bool {
	return reason == SlashingReasonDoubleSigning ||
		reason == SlashingReasonSurroundVote ||
		reason == SlashingReasonDoubleVote
}

func encodePermanentVote(v *Vote) ([]byte, error) {
	if v == nil {
		return nil, errPermanentSlashEvidenceMalformed
	}
	if len(v.Signature) == 0 || len(v.Signature) > maxPermanentSlashVoteSigBytes {
		return nil, errPermanentSlashEvidenceMalformed
	}
	const fixed = 1 + 8 + 4 + 32 + 20 + 8 + 8 + 32 + 32 + 8 + 4
	if v.ValidatorIndex < 0 {
		return nil, errPermanentSlashEvidenceMalformed
	}
	buf := make([]byte, fixed+4+len(v.Signature))
	off := 0
	buf[off] = byte(v.Type)
	off++
	binary.BigEndian.PutUint64(buf[off:], v.Height)
	off += 8
	binary.BigEndian.PutUint32(buf[off:], v.Round)
	off += 4
	copy(buf[off:], v.BlockHash[:])
	off += 32
	copy(buf[off:], v.ValidatorAddr[:])
	off += 20
	binary.BigEndian.PutUint64(buf[off:], v.SourceEpoch)
	off += 8
	binary.BigEndian.PutUint64(buf[off:], v.TargetEpoch)
	off += 8
	copy(buf[off:], v.SourceRoot[:])
	off += 32
	copy(buf[off:], v.TargetRoot[:])
	off += 32
	binary.BigEndian.PutUint64(buf[off:], v.KeyVersion)
	off += 8
	binary.BigEndian.PutUint32(buf[off:], uint32(v.ValidatorIndex))
	off += 4
	binary.BigEndian.PutUint32(buf[off:], uint32(len(v.Signature)))
	off += 4
	copy(buf[off:], v.Signature)
	return buf, nil
}

func decodePermanentVote(data []byte, off *int) (*Vote, error) {
	const fixed = 1 + 8 + 4 + 32 + 20 + 8 + 8 + 32 + 32 + 8 + 4
	if len(data)-*off < fixed+4 {
		return nil, errPermanentSlashEvidenceMalformed
	}
	b := data[*off:]
	v := &Vote{}
	v.Type = VoteType(b[0])
	pos := 1
	v.Height = binary.BigEndian.Uint64(b[pos:])
	pos += 8
	v.Round = binary.BigEndian.Uint32(b[pos:])
	pos += 4
	copy(v.BlockHash[:], b[pos:pos+32])
	pos += 32
	copy(v.ValidatorAddr[:], b[pos:pos+20])
	pos += 20
	v.SourceEpoch = binary.BigEndian.Uint64(b[pos:])
	pos += 8
	v.TargetEpoch = binary.BigEndian.Uint64(b[pos:])
	pos += 8
	copy(v.SourceRoot[:], b[pos:pos+32])
	pos += 32
	copy(v.TargetRoot[:], b[pos:pos+32])
	pos += 32
	v.KeyVersion = binary.BigEndian.Uint64(b[pos:])
	pos += 8
	idx := binary.BigEndian.Uint32(b[pos:])
	if idx > math.MaxInt32 {
		return nil, errPermanentSlashEvidenceMalformed
	}
	v.ValidatorIndex = int(idx)
	pos += 4
	sigLen := binary.BigEndian.Uint32(b[pos:])
	pos += 4
	if sigLen == 0 || sigLen > maxPermanentSlashVoteSigBytes || uint64(len(b)) < uint64(pos)+uint64(sigLen) {
		return nil, errPermanentSlashEvidenceMalformed
	}
	v.Signature = append([]byte(nil), b[pos:pos+int(sigLen)]...)
	*off += fixed + 4 + int(sigLen)
	return v, nil
}

// EncodePermanentSlashEvidence serializes permanent-ban evidence entries into
// a canonical bounded byte blob suitable for the block header.
func EncodePermanentSlashEvidence(evidence []*SlashingEvidence) ([]byte, error) {
	if len(evidence) == 0 {
		return nil, nil
	}
	if len(evidence) > maxPermanentSlashEvidenceEntries {
		return nil, fmt.Errorf("%w: too many entries %d", errPermanentSlashEvidenceMalformed, len(evidence))
	}
	buf := make([]byte, 0, 4+len(evidence)*512)
	var count [4]byte
	binary.BigEndian.PutUint32(count[:], uint32(len(evidence)))
	buf = append(buf, count[:]...)
	for _, ev := range evidence {
		if ev == nil || !PermanentSlashEvidenceReason(ev.Reason) {
			return nil, fmt.Errorf("%w: unsupported reason", errPermanentSlashEvidenceMalformed)
		}
		v1, err := encodePermanentVote(ev.Vote1)
		if err != nil {
			return nil, err
		}
		var v2 []byte
		if ev.Vote2 != nil {
			v2, err = encodePermanentVote(ev.Vote2)
			if err != nil {
				return nil, err
			}
		}
		buf = append(buf, byte(ev.Reason))
		var ts [8]byte
		binary.BigEndian.PutUint64(ts[:], uint64(ev.Timestamp))
		buf = append(buf, ts[:]...)
		var h [8]byte
		binary.BigEndian.PutUint64(h[:], ev.Height)
		buf = append(buf, h[:]...)
		buf = append(buf, ev.ValidatorAddr[:]...)
		var pkLen [4]byte
		binary.BigEndian.PutUint32(pkLen[:], uint32(len(ev.ValidatorPubKey)))
		buf = append(buf, pkLen[:]...)
		buf = append(buf, ev.ValidatorPubKey...)
		var l1 [4]byte
		binary.BigEndian.PutUint32(l1[:], uint32(len(v1)))
		buf = append(buf, l1[:]...)
		buf = append(buf, v1...)
		var l2 [4]byte
		if v2 != nil {
			binary.BigEndian.PutUint32(l2[:], uint32(len(v2)))
			buf = append(buf, l2[:]...)
			buf = append(buf, v2...)
		} else {
			buf = append(buf, l2[:]...)
		}
	}
	return buf, nil
}

// DecodePermanentSlashEvidence parses the canonical blob, rejecting trailing or
// truncated data.
func DecodePermanentSlashEvidence(data []byte) ([]*SlashingEvidence, error) {
	if len(data) == 0 {
		return nil, nil
	}
	if len(data) < 4 {
		return nil, errPermanentSlashEvidenceMalformed
	}
	count := binary.BigEndian.Uint32(data[0:4])
	if count == 0 || count > maxPermanentSlashEvidenceEntries {
		return nil, fmt.Errorf("%w: invalid count %d", errPermanentSlashEvidenceMalformed, count)
	}
	off := 4
	out := make([]*SlashingEvidence, 0, count)
	for i := uint32(0); i < count; i++ {
		if len(data)-off < 1+8+8+20+4+4 {
			return nil, errPermanentSlashEvidenceMalformed
		}
		ev := &SlashingEvidence{}
		ev.Reason = SlashingReason(data[off])
		off++
		ev.Timestamp = int64(binary.BigEndian.Uint64(data[off:]))
		off += 8
		ev.Height = binary.BigEndian.Uint64(data[off:])
		off += 8
		copy(ev.ValidatorAddr[:], data[off:off+20])
		off += 20
		pkLen := binary.BigEndian.Uint32(data[off:])
		off += 4
		if pkLen > 0 {
			if pkLen > 8192 || uint64(pkLen) > uint64(len(data)-off) {
				return nil, errPermanentSlashEvidenceMalformed
			}
			ev.ValidatorPubKey = append([]byte(nil), data[off:off+int(pkLen)]...)
			off += int(pkLen)
		}
		l1 := binary.BigEndian.Uint32(data[off:])
		off += 4
		if uint64(l1) > uint64(len(data)-off) {
			return nil, errPermanentSlashEvidenceMalformed
		}
		v1End := off + int(l1)
		v1, err := decodePermanentVote(data[:v1End], &off)
		if err != nil {
			return nil, err
		}
		ev.Vote1 = v1
		if len(data)-off < 4 {
			return nil, errPermanentSlashEvidenceMalformed
		}
		l2 := binary.BigEndian.Uint32(data[off:])
		off += 4
		if l2 > 0 {
			if uint64(l2) > uint64(len(data)-off) {
				return nil, errPermanentSlashEvidenceMalformed
			}
			v2End := off + int(l2)
			v2, err := decodePermanentVote(data[:v2End], &off)
			if err != nil {
				return nil, err
			}
			ev.Vote2 = v2
		}
		out = append(out, ev)
	}
	if off != len(data) {
		return nil, fmt.Errorf("%w: trailing data", errPermanentSlashEvidenceMalformed)
	}
	return out, nil
}

// VerifyPermanentSlashEvidence validates a permanent offense proof against
// deterministic block time and the validator's registered public key.
func VerifyPermanentSlashEvidence(ev *SlashingEvidence, blockTime int64, pubKeyLookup func(types.Address) ([]byte, error)) error {
	if ev == nil || !PermanentSlashEvidenceReason(ev.Reason) {
		return errPermanentSlashEvidenceInvalid
	}
	if ev.ValidatorAddr == (types.Address{}) || len(ev.ValidatorAddr) == 0 {
		return errPermanentSlashEvidenceInvalid
	}
	if blockTime <= 0 {
		return errPermanentSlashEvidenceInvalid
	}
	if ev.Timestamp <= 0 {
		return errPermanentSlashEvidenceInvalid
	}
	if age := blockTime - ev.Timestamp; age > maxPermanentSlashEvidenceAge {
		return errPermanentSlashEvidenceInvalid
	}
	if ev.Timestamp > blockTime+10 {
		return errPermanentSlashEvidenceInvalid
	}
	v1, v2 := ev.Vote1, ev.Vote2
	if v1 == nil || v2 == nil {
		return errPermanentSlashEvidenceInvalid
	}
	if v1.ValidatorAddr != ev.ValidatorAddr || v2.ValidatorAddr != ev.ValidatorAddr || v1.ValidatorAddr != v2.ValidatorAddr {
		return errPermanentSlashEvidenceInvalid
	}
	v2Slashing := SlashingEvidenceV2Active(voteSigningEpoch(v1)) && SlashingEvidenceV2Active(voteSigningEpoch(v2))
	if ev.Reason == SlashingReasonSurroundVote && v2Slashing {
		// Attestation votes record the attestation slot in Height; a
		// surround pair may span different slots, so only round/type/hash
		// are bound here and the FFG epoch relationship is checked below.
		if v1.Round != v2.Round || v1.Type != v2.Type || v1.BlockHash == v2.BlockHash {
			return errPermanentSlashEvidenceInvalid
		}
	} else if v1.Height != v2.Height || v1.Round != v2.Round || v1.Type != v2.Type || v1.BlockHash == v2.BlockHash {
		return errPermanentSlashEvidenceInvalid
	}
	if ev.Reason == SlashingReasonSurroundVote {
		if v1.Type != VoteTypeAttestation || v2.Type != VoteTypeAttestation {
			return errPermanentSlashEvidenceInvalid
		}
		if v1.SourceEpoch == 0 || v2.SourceEpoch == 0 || v1.SourceEpoch >= v1.TargetEpoch || v2.SourceEpoch >= v2.TargetEpoch {
			return errPermanentSlashEvidenceInvalid
		}
		if v1.SourceRoot == (types.Hash{}) || v1.TargetRoot == (types.Hash{}) ||
			v2.SourceRoot == (types.Hash{}) || v2.TargetRoot == (types.Hash{}) {
			return errPermanentSlashEvidenceInvalid
		}
		v1Surrounds := v1.SourceEpoch < v2.SourceEpoch && v2.TargetEpoch < v1.TargetEpoch
		v2Surrounds := v2.SourceEpoch < v1.SourceEpoch && v1.TargetEpoch < v2.TargetEpoch
		if !v1Surrounds && !v2Surrounds {
			return errPermanentSlashEvidenceInvalid
		}
		if ev.Height != v1.Height && ev.Height != v2.Height {
			return errPermanentSlashEvidenceInvalid
		}
	}
	var pubBytes []byte
	if len(ev.ValidatorPubKey) > 0 {
		if len(ev.ValidatorPubKey) != qcrypto.Dilithium3PublicKeySize {
			return errPermanentSlashEvidenceInvalid
		}
		if qcrypto.PublicKeyAddressFromBytes(ev.ValidatorPubKey) != ev.ValidatorAddr {
			return errPermanentSlashEvidenceInvalid
		}
		pubBytes = ev.ValidatorPubKey
	} else {
		if pubKeyLookup == nil {
			return errPermanentSlashEvidenceInvalid
		}
		var err error
		pubBytes, err = pubKeyLookup(ev.ValidatorAddr)
		if err != nil || len(pubBytes) == 0 {
			return errPermanentSlashEvidenceInvalid
		}
	}
	pubKey, err := qcrypto.PublicKeyFromBytes(pubBytes)
	if err != nil {
		return errPermanentSlashEvidenceInvalid
	}
	if !v1.Verify(pubKey) || !v2.Verify(pubKey) {
		return errPermanentSlashEvidenceInvalid
	}
	return nil
}

// VerifyPermanentSlashEvidenceWithSet validates evidence using the QPOS
// validator set's registered public keys.
func VerifyPermanentSlashEvidenceWithSet(ev *SlashingEvidence, blockTime int64, vs *ValidatorSet) error {
	if vs == nil {
		return errPermanentSlashEvidenceInvalid
	}
	return VerifyPermanentSlashEvidence(ev, blockTime, func(addr types.Address) ([]byte, error) {
		v := vs.GetValidator(addr)
		if v == nil || len(v.PublicKeyBytes) == 0 {
			return nil, errPermanentSlashEvidenceInvalid
		}
		return v.PublicKeyBytes, nil
	})
}

// deepCopyPermanentEvidence copies the fields required for queueing/encoding.
func deepCopyPermanentEvidence(ev *SlashingEvidence) *SlashingEvidence {
	if ev == nil {
		return nil
	}
	cp := *ev
	if ev.Vote1 != nil {
		cp.Vote1 = deepCopyVote(ev.Vote1)
	}
	if ev.Vote2 != nil {
		cp.Vote2 = deepCopyVote(ev.Vote2)
	}
	if ev.ValidatorPubKey != nil {
		cp.ValidatorPubKey = append([]byte(nil), ev.ValidatorPubKey...)
	}
	return &cp
}
