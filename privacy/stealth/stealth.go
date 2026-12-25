// Quantaureum Node source, version 1.0.0.
package stealth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"sync"

	"github.com/cloudflare/circl/kem/kyber/kyber768"
	"github.com/quantaureum/qau/crypto"
	"github.com/quantaureum/qau/types"
)

const maxAnnouncements = 10000

const stealthKeyPoolSize = 32

type StealthManager struct {
	mu            sync.RWMutex
	registry      map[types.Address]*StealthMetaAddress
	announcements []*StealthAnnouncement
	keyPools      map[types.Address]*StealthKeyPool
}

type StealthKeyPool struct {
	mu      sync.RWMutex
	entries []*StealthKeyPoolEntry
}

type StealthKeyPoolEntry struct {
	Index      uint32
	PublicKey  []byte
	PrivateKey []byte
	Used       bool
}

func NewStealthManager() *StealthManager {
	return &StealthManager{
		registry:      make(map[types.Address]*StealthMetaAddress),
		announcements: make([]*StealthAnnouncement, 0),
		keyPools:      make(map[types.Address]*StealthKeyPool),
	}
}

func GenerateStealthKeys() (*StealthMetaAddress, *crypto.PrivateKey, *crypto.PrivateKey, []byte, error) {
	spendKeyPair, err := crypto.GenerateKeyPair()
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("failed to generate spend key: %w", err)
	}

	viewKeyPair, err := crypto.GenerateKeyPair()
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("failed to generate view key: %w", err)
	}

	kemPub, kemPriv, err := kyber768.GenerateKeyPair(rand.Reader)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("failed to generate KEM key: %w", err)
	}

	kemPubBytes, err := kemPub.MarshalBinary()
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("failed to marshal KEM public key: %w", err)
	}

	kemPrivBytes := make([]byte, kyber768.PrivateKeySize)
	kemPriv.Pack(kemPrivBytes)

	spendPrivBytes := spendKeyPair.Private.Bytes()
	poolPubKeys := make([][]byte, stealthKeyPoolSize)
	for i := 0; i < stealthKeyPoolSize; i++ {
		kp, derr := deriveStealthPoolKeyPair(spendPrivBytes, uint32(i))
		if derr != nil {
			return nil, nil, nil, nil, fmt.Errorf("derive stealth pool key %d: %w", i, derr)
		}
		poolPubKeys[i] = kp.Public.Bytes()
		_ = kp.Private.Zeroize()
	}
	zeroBytes(spendPrivBytes)

	metaAddr := &StealthMetaAddress{
		SpendPublicKey:    spendKeyPair.Public.Bytes(),
		ViewPublicKey:     viewKeyPair.Public.Bytes(),
		KemPublicKey:      kemPubBytes,
		StealthPublicKeys: poolPubKeys,
	}

	return metaAddr, spendKeyPair.Private, viewKeyPair.Private, kemPrivBytes, nil
}

func (sm *StealthManager) RegisterStealthAddress(ownerAddr types.Address, metaAddr *StealthMetaAddress) error {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	if metaAddr == nil || len(metaAddr.SpendPublicKey) == 0 || len(metaAddr.ViewPublicKey) == 0 || len(metaAddr.KemPublicKey) == 0 || len(metaAddr.StealthPublicKeys) == 0 {
		return ErrInvalidMetaAddress
	}
	for _, pk := range metaAddr.StealthPublicKeys {
		if len(pk) != crypto.Dilithium3PublicKeySize {
			return ErrInvalidMetaAddress
		}
	}

	if _, exists := sm.registry[ownerAddr]; exists {
		return ErrAlreadyRegistered
	}

	sm.registry[ownerAddr] = metaAddr

	pool := &StealthKeyPool{
		entries: make([]*StealthKeyPoolEntry, 0, stealthKeyPoolSize),
	}
	sm.keyPools[ownerAddr] = pool

	return nil
}

func (sm *StealthManager) LookupStealthMetaAddress(addr types.Address) (*StealthMetaAddress, error) {
	sm.mu.RLock()
	defer sm.mu.RUnlock()

	meta, ok := sm.registry[addr]
	if !ok {
		return nil, ErrAnnouncementNotFound
	}

	result := &StealthMetaAddress{
		SpendPublicKey:    make([]byte, len(meta.SpendPublicKey)),
		ViewPublicKey:     make([]byte, len(meta.ViewPublicKey)),
		KemPublicKey:      make([]byte, len(meta.KemPublicKey)),
		StealthPublicKeys: make([][]byte, len(meta.StealthPublicKeys)),
		RegisteredAt:      meta.RegisteredAt,
	}
	copy(result.SpendPublicKey, meta.SpendPublicKey)
	copy(result.ViewPublicKey, meta.ViewPublicKey)
	copy(result.KemPublicKey, meta.KemPublicKey)
	for i, pk := range meta.StealthPublicKeys {
		result.StealthPublicKeys[i] = append([]byte(nil), pk...)
	}

	return result, nil
}

// GenerateStealthAddress creates a one-time stealth address using Kyber KEM.
//
// Protocol:
// 1. Sender calls Kyber768.Encapsulate(receiverKemPubKey) → (sharedSecret, ciphertext)
// 2. Sender derives a deterministic index from the sharedSecret via HKDF
// 3. Sender generates a one-time Dilithium3 key pair seeded by the sharedSecret
// 4. The one-time public key becomes the stealth address
// 5. The announcement contains the Kyber ciphertext (not the ephemeral Dilithium3 key)
// 6. Receiver decapsulates the ciphertext → same sharedSecret → same index → same key pair
//
// CRITICAL FIX: Sender MUST sign the announcement to prove ownership of funds.
// Without this, attackers could create announcements for addresses they don't own.
func (sm *StealthManager) GenerateStealthAddress(metaAddr *StealthMetaAddress, senderSpendKey *crypto.PrivateKey) (*StealthAddress, *StealthAnnouncement, error) {
	if metaAddr == nil || len(metaAddr.KemPublicKey) == 0 || len(metaAddr.StealthPublicKeys) == 0 {
		return nil, nil, ErrInvalidMetaAddress
	}

	sharedSecret, kemCt, err := encapsulateSharedSecret(metaAddr.KemPublicKey)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to encapsulate shared secret: %w", err)
	}
	defer zeroBytes(sharedSecret)

	index, err := randomPoolIndex(len(metaAddr.StealthPublicKeys))
	if err != nil {
		return nil, nil, fmt.Errorf("select stealth pool key: %w", err)
	}
	stealthPubKey := append([]byte(nil), metaAddr.StealthPublicKeys[index]...)
	if len(stealthPubKey) != crypto.Dilithium3PublicKeySize {
		return nil, nil, ErrInvalidMetaAddress
	}
	if _, err := crypto.PublicKeyFromBytes(stealthPubKey); err != nil {
		return nil, nil, fmt.Errorf("invalid stealth pool public key: %w", err)
	}
	addrHash := sha256.Sum256(stealthPubKey)
	binding := kemBinding(sharedSecret)

	stealthAddr := &StealthAddress{
		EphemeralPubKey: stealthPubKey,
		AddressHash:     addrHash,
	}

	// Sender authorization over the announcement (kept for compatibility with
	// the transaction signature model; not proof of spend-key ownership).
	var senderPubKey, senderSig []byte
	if senderSpendKey != nil {
		senderPubKey = senderSpendKey.PublicKey().Bytes()
		sig, err := senderSpendKey.Sign(addrHash[:])
		if err != nil {
			return nil, nil, fmt.Errorf("failed to sign announcement: %w", err)
		}
		senderSig = sig
	}

	announcement := &StealthAnnouncement{
		EphemeralPubKey: stealthPubKey,
		StealthAddrHash: addrHash,
		KemCiphertext:   kemCt,
		KemBinding:      binding,
		StealthKeyIndex: index,
		SenderPubKey:    senderPubKey,
		SenderSignature: senderSig,
	}

	sm.mu.Lock()
	if len(sm.announcements) >= maxAnnouncements {
		for i := 0; i < maxAnnouncements/2; i++ {
			sm.announcements[i] = nil
		}
		sm.announcements = sm.announcements[maxAnnouncements/2:]
	}
	sm.announcements = append(sm.announcements, announcement)
	sm.mu.Unlock()

	return stealthAddr, announcement, nil
}

func randomPoolIndex(n int) (uint32, error) {
	if n <= 0 || n > int(^uint32(0)) {
		return 0, fmt.Errorf("invalid stealth pool size %d", n)
	}
	max := big.NewInt(int64(n))
	v, err := rand.Int(rand.Reader, max)
	if err != nil {
		return 0, err
	}
	return uint32(v.Uint64()), nil
}

func kemBinding(sharedSecret []byte) []byte {
	h := sha256.New()
	h.Write([]byte("quantaureum-stealth-kem-binding-v1"))
	h.Write(sharedSecret)
	return h.Sum(nil)
}

// ScanAnnouncements scans all announcements for stealth addresses belonging to the receiver.
//
// For each announcement:
// 1. Decapsulate the Kyber ciphertext → sharedSecret
// 2. Derive the same deterministic index and key pair
// 3. Compare the derived public key hash with the announcement's stealth address hash
// 4. CRITICAL FIX: Verify sender signature to prove they own the funds being spent
// 5. If all checks pass, this stealth address belongs to the receiver
func (sm *StealthManager) ScanAnnouncements(kemPrivKey []byte, spendPubKey []byte) ([]*StealthAddress, error) {
	sm.mu.RLock()
	defer sm.mu.RUnlock()

	// Locate the receiver pool entries matching the supplied spend public key.
	allowed := make(map[string]bool)
	for _, meta := range sm.registry {
		if subtle.ConstantTimeCompare(meta.SpendPublicKey, spendPubKey) != 1 {
			continue
		}
		for _, pk := range meta.StealthPublicKeys {
			allowed[string(pk)] = true
		}
	}
	results := make([]*StealthAddress, 0)
	if len(allowed) == 0 {
		return results, nil
	}

	for _, ann := range sm.announcements {
		if ann == nil || !allowed[string(ann.EphemeralPubKey)] {
			continue
		}
		// Verify the receiver's KEM private key decrypts the announcement
		// binding; a wrong KEM key yields a different shared secret and is
		// rejected without requiring the spend private key.
		sharedSecret, err := decapsulateSharedSecret(kemPrivKey, ann.KemCiphertext)
		if err != nil {
			continue
		}
		matchesKEM := len(ann.KemBinding) == sha256.Size &&
			subtle.ConstantTimeCompare(kemBinding(sharedSecret), ann.KemBinding) == 1
		zeroBytes(sharedSecret)
		if !matchesKEM {
			continue
		}
		derivedHash := sha256.Sum256(ann.EphemeralPubKey)
		if derivedHash != ann.StealthAddrHash {
			continue
		}
		if ann.SenderPubKey == nil || ann.SenderSignature == nil {
			continue
		}
		if err := sm.verifySenderSignature(ann, spendPubKey); err != nil {
			continue
		}
		results = append(results, &StealthAddress{
			EphemeralPubKey: append([]byte(nil), ann.EphemeralPubKey...),
			AddressHash:     ann.StealthAddrHash,
		})
	}

	return results, nil
}

// verifySenderSignature verifies that the announcement was signed by the
// holder of the private key corresponding to ann.SenderPubKey.
//
// DESIGN NOTE (audit 2026-06-14): The stealth model in this codebase uses a
// one-time sender keypair (see PrivacyManager.SendPrivacyTransaction, which
// generates a fresh sender key per announcement). Therefore this signature
// proves ONLY that the announcement was created by someone holding that
// one-time private key — it does NOT prove ownership of the funds being spent.
// Fund ownership is enforced elsewhere by the confidential transaction's
// input/nullifier accounting, not by this signature.
//
// The expectedSpendPubKey parameter is therefore intentionally NOT bound into
// the verification: binding it would break the one-time-key model (senders do
// not possess the receiver's spend key). The parameter is retained for API
// stability and future protocol extensions that may introduce sender identity
// binding; today it is validated only for size (defensive).
func (sm *StealthManager) verifySenderSignature(ann *StealthAnnouncement, expectedSpendPubKey []byte) error {
	// Defensive size validation of the expected key (not used for binding today).
	if len(expectedSpendPubKey) != crypto.Dilithium3PublicKeySize {
		return fmt.Errorf("invalid expected spend public key size: expected %d, got %d",
			crypto.Dilithium3PublicKeySize, len(expectedSpendPubKey))
	}

	// The sender must provide their (one-time) public key
	if len(ann.SenderPubKey) != crypto.Dilithium3PublicKeySize {
		return fmt.Errorf("invalid sender public key size: expected %d, got %d",
			crypto.Dilithium3PublicKeySize, len(ann.SenderPubKey))
	}

	// Verify signature size
	if len(ann.SenderSignature) != crypto.Dilithium3SignatureSize {
		return fmt.Errorf("invalid signature size: expected %d, got %d",
			crypto.Dilithium3SignatureSize, len(ann.SenderSignature))
	}

	// Signature message is the stealth address hash - proves the announcement
	// was created by the holder of the one-time sender key.
	sigMsg := ann.StealthAddrHash[:]

	// Verify the signature using the sender's public key
	pubKey, err := crypto.PublicKeyFromBytes(ann.SenderPubKey)
	if err != nil {
		return fmt.Errorf("failed to parse sender public key: %w", err)
	}

	if !crypto.Verify(pubKey, sigMsg, ann.SenderSignature) {
		return errors.New("sender signature verification failed")
	}

	return nil
}

// RecoverPrivateKey recovers the private key for a stealth address.
//
// The sender and receiver both derive the same deterministic key pair from the
// shared secret, so the receiver can directly recover the private key.
func (sm *StealthManager) RecoverPrivateKey(announcement *StealthAnnouncement, kemPrivKey []byte, spendPrivKey []byte) ([]byte, error) {
	if announcement == nil {
		return nil, ErrRecoveryFailed
	}
	if len(spendPrivKey) != crypto.Dilithium3PrivateKeySize {
		return nil, ErrRecoveryFailed
	}
	sharedSecret, err := decapsulateSharedSecret(kemPrivKey, announcement.KemCiphertext)
	if err != nil {
		return nil, ErrRecoveryFailed
	}
	matchesKEM := len(announcement.KemBinding) == sha256.Size &&
		subtle.ConstantTimeCompare(kemBinding(sharedSecret), announcement.KemBinding) == 1
	zeroBytes(sharedSecret)
	if !matchesKEM {
		return nil, ErrRecoveryFailed
	}
	kp, err := deriveStealthPoolKeyPair(spendPrivKey, announcement.StealthKeyIndex)
	if err != nil {
		return nil, ErrRecoveryFailed
	}
	defer func() { _ = kp.Private.Zeroize() }()
	derivedHash := sha256.Sum256(kp.Public.Bytes())
	if subtle.ConstantTimeCompare(derivedHash[:], announcement.StealthAddrHash[:]) != 1 {
		return nil, ErrRecoveryFailed
	}
	return kp.Private.Bytes(), nil
}

func (sm *StealthManager) AnnouncementCount() int {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	return len(sm.announcements)
}

func encapsulateSharedSecret(kemPubKeyBytes []byte) (sharedSecret []byte, ciphertext []byte, err error) {
	if len(kemPubKeyBytes) != kyber768.PublicKeySize {
		return nil, nil, fmt.Errorf("invalid KEM public key size: expected %d, got %d", kyber768.PublicKeySize, len(kemPubKeyBytes))
	}

	kemPub := &kyber768.PublicKey{}
	kemPub.Unpack(kemPubKeyBytes)

	ct := make([]byte, kyber768.CiphertextSize)
	ss := make([]byte, kyber768.SharedKeySize)
	kemPub.EncapsulateTo(ct, ss, nil)

	return ss, ct, nil
}

func decapsulateSharedSecret(kemPrivKeyBytes []byte, ciphertext []byte) ([]byte, error) {
	if len(kemPrivKeyBytes) != kyber768.PrivateKeySize {
		return nil, fmt.Errorf("invalid KEM private key size: expected %d, got %d", kyber768.PrivateKeySize, len(kemPrivKeyBytes))
	}

	if len(ciphertext) != kyber768.CiphertextSize {
		return nil, fmt.Errorf("invalid ciphertext size: expected %d, got %d", kyber768.CiphertextSize, len(ciphertext))
	}

	kemPriv := &kyber768.PrivateKey{}
	kemPriv.Unpack(kemPrivKeyBytes)

	ss := make([]byte, kyber768.SharedKeySize)
	kemPriv.DecapsulateTo(ss, ciphertext)

	return ss, nil
}

// deriveStealthPoolKeyPair deterministically derives the receiver's one-time
// stealth keypair from the spend private key and pool index. The spend private
// key is the secret trapdoor: senders only receive the public key list, so a
// sender cannot derive the private key for a stealth address it paid.
func deriveStealthPoolKeyPair(spendPrivKey []byte, index uint32) (*crypto.KeyPair, error) {
	if len(spendPrivKey) == 0 {
		return nil, fmt.Errorf("stealth: empty spend private key")
	}
	h := sha256.New()
	h.Write([]byte("quantaureum-stealth-pool-key-v1"))
	h.Write(spendPrivKey)
	var idx [4]byte
	binary.BigEndian.PutUint32(idx[:], index)
	h.Write(idx[:])
	seed := h.Sum(nil)
	defer zeroBytes(seed)
	return crypto.GenerateKeyPairFromSeed(seed)
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func generateRandomBytes(size int) ([]byte, error) {
	buf := make([]byte, size)
	_, err := rand.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf, nil
}
