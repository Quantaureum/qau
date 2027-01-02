// Quantaureum Node source, version 1.0.0.
package qtd

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"sort"

	"github.com/quantaureum/qau/crypto"
)

// TSS-FIX — KYBER768 KEM-BASED PAIRWISE MASKING
//
// The H-aggregator receives Z0Share = λ_i·c·(t0_i - s2_i) from each
// participant and sums them to obtain c·(t0-s2) for hint computation.
// Pairwise masks cancel in aggregation and protect individual z0_i
// transmissions and non-aggregator participants from network eavesdroppers.
//
// GHSA-xwvp C-16: the previous pairwise masking used classical X25519 ECDH.
// This implementation uses Kyber768 KEM: for each pair (lo, hi), participant
// lo encapsulates a shared secret to hi's Kyber768 public key and publishes
// the ciphertext; hi decapsulates it with its Kyber768 private key. Both sides
// derive the same HMAC mask from the KEM shared secret and session ID.
//
// The aggregated H-aggregator residual c·(t0-s2) is NOT hidden by pairwise
// masks (they cancel by construction). The distributed path that exposes this
// value remains disabled at the node layer until distributed hint generation
// removes the clear aggregate (see distributedTSSEnabled in node/adapters.go).

// DHMaskKeyPair holds an ephemeral Kyber768 keypair for a participant.
// Each signing session generates a fresh keypair for forward secrecy.
type DHMaskKeyPair struct {
	ParticipantID int
	PrivateKey    *crypto.KyberPrivateKey
	PublicKey     []byte // Kyber768 public key bytes (1184 bytes)
}

// GenerateDHMaskKeyPair generates a fresh Kyber768 keypair for participant ID.
func GenerateDHMaskKeyPair(participantID int) (*DHMaskKeyPair, error) {
	kp, err := crypto.GenerateKyberKeyPair()
	if err != nil {
		return nil, fmt.Errorf("failed to generate Kyber768 keypair: %w", err)
	}
	pub, err := kp.Public.Bytes()
	if err != nil {
		_ = kp.Private.Destroy()
		return nil, fmt.Errorf("failed to marshal Kyber768 public key: %w", err)
	}
	return &DHMaskKeyPair{
		ParticipantID: participantID,
		PrivateKey:    kp.Private,
		PublicKey:     pub,
	}, nil
}

// DHMaskPairKey returns the canonical lookup key for a participant pair.
func DHMaskPairKey(idA, idB int) string {
	lo, hi := idA, idB
	if lo > hi {
		lo, hi = hi, lo
	}
	return fmt.Sprintf("%d-%d", lo, hi)
}

// EncapsulatePairwiseSecret encapsulates a fresh Kyber768 shared secret to
// the peer's public key. Returns (sharedSecret, ciphertext, error).
func EncapsulatePairwiseSecret(peerPub []byte) ([]byte, []byte, error) {
	if len(peerPub) != crypto.KyberPublicKeySize {
		return nil, nil, fmt.Errorf("invalid peer Kyber public key length: got %d, want %d", len(peerPub), crypto.KyberPublicKeySize)
	}
	pub, err := crypto.KyberPublicKeyFromBytes(peerPub)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to parse peer Kyber public key: %w", err)
	}
	sharedSecret, ciphertext, err := crypto.KyberEncapsulate(pub)
	if err != nil {
		return nil, nil, fmt.Errorf("Kyber768 encapsulation failed: %w", err)
	}
	return sharedSecret, ciphertext, nil
}

// DecapsulatePairwiseSecret decapsulates a Kyber768 ciphertext with the local
// participant's Kyber768 private key.
func DecapsulatePairwiseSecret(localPriv *crypto.KyberPrivateKey, ciphertext []byte) ([]byte, error) {
	if localPriv == nil {
		return nil, fmt.Errorf("nil local Kyber private key")
	}
	if len(ciphertext) != crypto.KyberCiphertextSize {
		return nil, fmt.Errorf("invalid Kyber ciphertext length: got %d, want %d", len(ciphertext), crypto.KyberCiphertextSize)
	}
	sharedSecret, err := localPriv.Decapsulate(ciphertext)
	if err != nil {
		return nil, fmt.Errorf("Kyber768 decapsulation failed: %w", err)
	}
	return sharedSecret, nil
}

// derivePairwiseMask generates a PolyVec mask from a KEM shared secret.
// The mask is deterministic for both participants given the same shared
// secret, session ID, and participant IDs.
func derivePairwiseMask(sharedSecret []byte, sessionID []byte, idA, idB int) (PolyVec, error) {
	if len(sharedSecret) == 0 {
		return nil, fmt.Errorf("empty shared secret")
	}
	lo, hi := idA, idB
	if lo > hi {
		lo, hi = hi, lo
	}
	mask := make(PolyVec, Dilithium3K)
	var idBuf [8]byte
	const bytesPerCoeff = 4
	const rejectionThreshold = uint32(0xFFFFFFFF) - uint32(0xFFFFFFFF%Q)

	blockIndex := uint32(0)
	nextBlock := func() []byte {
		blockMac := hmac.New(sha256.New, sharedSecret)
		blockMac.Write([]byte("qtd-z0-kem-mask-v1"))
		blockMac.Write(sessionID)
		binary.BigEndian.PutUint64(idBuf[:], uint64(lo))
		blockMac.Write(idBuf[:])
		binary.BigEndian.PutUint64(idBuf[:], uint64(hi))
		blockMac.Write(idBuf[:])
		var ctrBuf [4]byte
		binary.BigEndian.PutUint32(ctrBuf[:], blockIndex)
		blockMac.Write(ctrBuf[:])
		blockIndex++
		return blockMac.Sum(nil)
	}

	expanded := nextBlock()
	idx := 0
	nextSample := func() uint32 {
		for {
			if idx+bytesPerCoeff > len(expanded) {
				expanded = nextBlock()
				idx = 0
			}
			raw := binary.BigEndian.Uint32(expanded[idx : idx+bytesPerCoeff])
			idx += bytesPerCoeff
			if raw <= rejectionThreshold {
				return raw
			}
		}
	}

	for i := 0; i < Dilithium3K; i++ {
		for j := 0; j < N; j++ {
			raw := nextSample()
			mask[i][j] = int32(uint64(raw) % uint64(Q))
		}
	}
	return mask, nil
}

// ComputeParticipantMask computes the NET mask that participant `selfID`
// should add to their z0 contribution using Kyber768 KEM pairwise ciphertexts.
//
// The optional exchange map carries the per-pair Kyber768 ciphertexts keyed by
// DHMaskPairKey(lo, hi). For a pair where selfID < otherID, self encapsulates
// a fresh shared secret to other's public key and records the ciphertext in
// the map (the caller transports it to the higher-ID participant). For pairs
// where selfID > otherID, the ciphertext must already be present in the map
// and is decapsulated with localPriv. Masks cancel in aggregation.
func ComputeParticipantMask(selfID int, localPriv *crypto.KyberPrivateKey, peerPublicKeys map[int][]byte, sessionID []byte, exchange ...map[string][]byte) (PolyVec, error) {
	if localPriv == nil {
		return nil, fmt.Errorf("nil Kyber private key")
	}
	if len(sessionID) == 0 {
		return nil, fmt.Errorf("empty session ID")
	}
	ciphertexts := make(map[string][]byte)
	if len(exchange) > 0 && exchange[0] != nil {
		ciphertexts = exchange[0]
	}

	ids := make([]int, 0, len(peerPublicKeys))
	for pid := range peerPublicKeys {
		if pid != selfID {
			ids = append(ids, pid)
		}
	}
	sort.Ints(ids)

	netMask := make(PolyVec, Dilithium3K)
	for _, otherID := range ids {
		otherPub := peerPublicKeys[otherID]
		if len(otherPub) != crypto.KyberPublicKeySize {
			return nil, fmt.Errorf("participant %d: invalid Kyber public key length %d (want %d)", otherID, len(otherPub), crypto.KyberPublicKeySize)
		}
		var sharedSecret []byte
		var err error
		if selfID < otherID {
			var ct []byte
			sharedSecret, ct, err = EncapsulatePairwiseSecret(otherPub)
			if err != nil {
				return nil, fmt.Errorf("Kyber mask encapsulation for participant %d: %w", otherID, err)
			}
			ciphertexts[DHMaskPairKey(selfID, otherID)] = append([]byte(nil), ct...)
		} else {
			key := DHMaskPairKey(otherID, selfID)
			ct := ciphertexts[key]
			if len(ct) == 0 {
				return nil, fmt.Errorf("missing Kyber768 masking ciphertext from participant %d for pair %d-%d", otherID, otherID, selfID)
			}
			sharedSecret, err = DecapsulatePairwiseSecret(localPriv, ct)
			if err != nil {
				return nil, fmt.Errorf("Kyber mask decapsulation from participant %d: %w", otherID, err)
			}
		}

		pairMask, err := derivePairwiseMask(sharedSecret, sessionID, selfID, otherID)
		for i := range sharedSecret {
			sharedSecret[i] = 0
		}
		if err != nil {
			return nil, fmt.Errorf("derive mask with participant %d: %w", otherID, err)
		}

		if selfID < otherID {
			for i := 0; i < Dilithium3K; i++ {
				var sum Poly
				sum.Add(&netMask[i], &pairMask[i])
				netMask[i] = sum
			}
		} else {
			for i := 0; i < Dilithium3K; i++ {
				var neg Poly
				for j := 0; j < N; j++ {
					neg[j] = int32(uint64(Q) - uint64(pairMask[i][j])%uint64(Q))
					if neg[j] >= Q {
						neg[j] -= Q
					}
				}
				var sum Poly
				sum.Add(&netMask[i], &neg)
				netMask[i] = sum
			}
		}
		for i := range pairMask {
			pairMask[i].Zero()
		}
	}
	return netMask, nil
}

// ApplyMaskToZ0 adds a net mask to a z0 contribution:
//
//	masked_z0 = z0 + netMask (mod Q)
//
// This is used by computeZ0ContributionWithDHMask to produce the masked
// Z0Share that is transmitted to the H-aggregator.
func ApplyMaskToZ0(z0 PolyVec, mask PolyVec) (PolyVec, error) {
	if len(z0) != len(mask) {
		return nil, fmt.Errorf("length mismatch: z0 has %d polys, mask has %d", len(z0), len(mask))
	}
	result := make(PolyVec, len(z0))
	for i := 0; i < len(z0); i++ {
		result[i].Add(&z0[i], &mask[i])
	}
	return result, nil
}

// VerifyMasksCancel verifies that a set of participant masks sum to zero
// (i.e., masks cancel in aggregation). This is a TEST/VERIFICATION helper
// used to confirm protocol correctness.
func VerifyMasksCancel(masks []PolyVec) bool {
	if len(masks) == 0 {
		return true
	}
	length := len(masks[0])
	acc := make(PolyVec, length)
	for _, m := range masks {
		if len(m) != length {
			return false
		}
		for i := 0; i < length; i++ {
			var sum Poly
			sum.Add(&acc[i], &m[i])
			acc[i] = sum
		}
	}
	return isPolyVecZero(acc)
}

// GenerateSessionID derives a unique session identifier from the session's
// message and participant set. This binds DH masks to a specific signing
// session, preventing mask reuse across sessions.
func GenerateSessionID(message []byte, participants []int) []byte {
	h := sha256.New()
	h.Write([]byte("qtd-session-id-v1"))
	var lbuf [8]byte
	binary.BigEndian.PutUint64(lbuf[:], uint64(len(message)))
	h.Write(lbuf[:])
	h.Write(message)
	binary.BigEndian.PutUint64(lbuf[:], uint64(len(participants)))
	h.Write(lbuf[:])
	for _, pid := range participants {
		binary.BigEndian.PutUint64(lbuf[:], uint64(pid))
		h.Write(lbuf[:])
	}
	return h.Sum(nil)
}
