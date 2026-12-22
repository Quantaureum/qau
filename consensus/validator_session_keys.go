// Quantaureum Node source, version 1.0.0.
// R131 (Validator Key Sovereignty) — consensus-side session-key registry.
//
// Data flow:
//
//	TxTypeValidatorKey tx lands in a block
//	  → node.syncValidatorKeysFromBlock (post-commit hook, mirrors staking)
//	    → QPOS.ApplyValidatorKeyTx(from, data, height)
//	      → registry updated (lazy epoch-boundary promotion)
//
// Verification hot paths:
//
//	verifyAttestationSignature resolves the EFFECTIVE pubkey via
//	EffectiveSessionPubKey(addr, currentEpoch). If a session key is active
//	it — and ONLY it — is accepted; otherwise the validator's genesis
//	base identity key is used. Fail-closed, no dual-acceptance window.
//	Block header verification applies the same epoch-bounded resolution
//	(plus revocation) through core.EpochValidatorLookup when
//	BlockSessionKeyEnforcementActive(header.Epoch) is armed, and the
//	block producer signs through activeSigningKey(epoch).
//
// Revocation semantics: a validator whose identity is revoked by its bound
// Master address stops producing/attesting; attestations are rejected at the
// signature-verification boundary.
//
// Ops encoded in tx.Data (canonical binary, all integers big-endian):
//
//	[0:4]  magic "QVK1"
//	[4]    op (0x01=bind_master, 0x02=rotate_session, 0x03=revoke)
//	[5:25] target validator address
//	op-specific payload:
//	  bind_master:     [25:45] master address
//	  rotate_session:  [25:33] activationEpoch (u64 BE), [33:35] pkLen (u16 BE),
//	                   [35:35+pkLen] session pubkey (Dilithium3, 1952 bytes)
//	  revoke:          (none)
//
// Authorization rules (identity := tx.From):
//
//	bind_master     — from == target validator; only when no master bound,
//	                  or when from == current master (rebind)
//	rotate_session  — from == target validator identity
//	revoke          — from == registry[target].MasterAddress and master != 0
package consensus

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"

	"github.com/quantaureum/qau/types"
)

// Validator-key op codes for TxTypeValidatorKey payloads.
const (
	VKOpBindMaster    byte = 0x01
	VKOpRotateSession byte = 0x02
	VKOpRevoke        byte = 0x03
)

// blockSessionKeyEnforcementActivation gates epoch-bounded session-key and
// revocation enforcement for block proposal signatures (audit run-2 finding
// audit2/session-key-block-signing-gap). 0 (the default) keeps the legacy
// base-identity-key verification for every block header, which is required so
// from-zero replay of historical blocks reproduces the canonical chain. From
// the configured epoch onward a block header's individual signature must be
// signed by the validator's effective key at header.Epoch (the active session
// key when one is registered) and a revoked validator's block is rejected.
// Must be identical on every node and armed only at a coordinated future
// epoch.
var blockSessionKeyEnforcementActivation atomic.Uint64

// SetBlockSessionKeyEnforcementActivation installs the activation epoch for
// block proposal session-key/revocation enforcement. 0 disables it.
func SetBlockSessionKeyEnforcementActivation(epoch uint64) {
	blockSessionKeyEnforcementActivation.Store(epoch)
}

// BlockSessionKeyEnforcementActivation returns the configured activation epoch
// (0 = disabled).
func BlockSessionKeyEnforcementActivation() uint64 {
	return blockSessionKeyEnforcementActivation.Load()
}

// BlockSessionKeyEnforcementActive reports whether block header signatures for
// the given epoch must resolve the epoch-bounded effective key and revocation
// state.
func BlockSessionKeyEnforcementActive(epoch uint64) bool {
	activation := blockSessionKeyEnforcementActivation.Load()
	return activation != 0 && epoch >= activation
}

var vkMagic = []byte("QVK1")

var (
	ErrVKBadPayload     = errors.New("validator-key: malformed payload")
	ErrVKReplay         = errors.New("validator-key: op height is not strictly newer than the last applied op")
	ErrVKNotValidator   = errors.New("validator-key: target is not a registered validator")
	ErrVKUnauthorized   = errors.New("validator-key: unauthorized caller")
	ErrVKBadActivation  = errors.New("validator-key: activation epoch must be in the future")
	ErrVKNoMaster       = errors.New("validator-key: no master bound for validator")
	ErrVKValidatorDown  = errors.New("validator-key: validator identity is revoked")
	ErrVKWrongSessionPK = errors.New("validator-key: session pubkey wrong size")
)

// ValidatorSessionKey is one append-only session-key history entry: PubKey is
// the signing key effective from ActivationEpoch until the next entry.
type ValidatorSessionKey struct {
	PubKey          []byte `json:"pubkey"`
	ActivationEpoch uint64 `json:"activation_epoch"`
}

// ValidatorKeyState is the per-validator record (R131 §2.2, extended).
type ValidatorKeyState struct {
	ValidatorAddress types.Address `json:"validator_address"`
	// Active session signing key. Empty until the first rotation lands.
	// Retained for RPC/snapshot compatibility; KeyHistory is authoritative.
	SessionPubKey   []byte `json:"session_pubkey,omitempty"`
	ActivationEpoch uint64 `json:"activation_epoch,omitempty"`
	PendingPubKey   []byte `json:"pending_pubkey,omitempty"`
	PendingEpoch    uint64 `json:"pending_epoch,omitempty"`
	// KeyHistory is the append-only per-epoch session-key history
	// (R8-GHSA-67cm-hwjw-45mx). Resolution is a pure lookup over this slice
	// and never mutates it.
	KeyHistory    []ValidatorSessionKey `json:"key_history,omitempty"`
	MasterAddress types.Address         `json:"master_address,omitempty"`
	Revoked       bool                  `json:"revoked"`
	// RevocationEpoch is the epoch at which the validator was revoked.
	// Attestations/census entries for earlier epochs remain verifiable.
	RevocationEpoch uint64 `json:"revocation_epoch,omitempty"`
	LastOpHeight    uint64 `json:"last_op_height"`
	RotationCount   uint64 `json:"rotation_count"`
}

// normalizeKeyHistory migrates legacy SessionPubKey/PendingPubKey fields into
// KeyHistory (sorted by activation epoch, later entry wins on equal epoch) and
// deep-copies every key.
func (e *ValidatorKeyState) normalizeKeyHistory() {
	if e == nil {
		return
	}
	if len(e.KeyHistory) == 0 {
		if len(e.SessionPubKey) > 0 {
			e.KeyHistory = append(e.KeyHistory, ValidatorSessionKey{
				PubKey:          append([]byte(nil), e.SessionPubKey...),
				ActivationEpoch: e.ActivationEpoch,
			})
		}
		if len(e.PendingPubKey) > 0 {
			e.KeyHistory = append(e.KeyHistory, ValidatorSessionKey{
				PubKey:          append([]byte(nil), e.PendingPubKey...),
				ActivationEpoch: e.PendingEpoch,
			})
		}
	}
	if len(e.KeyHistory) == 0 {
		return
	}
	sort.SliceStable(e.KeyHistory, func(i, j int) bool {
		return e.KeyHistory[i].ActivationEpoch < e.KeyHistory[j].ActivationEpoch
	})
	out := make([]ValidatorSessionKey, 0, len(e.KeyHistory))
	for _, k := range e.KeyHistory {
		if len(k.PubKey) == 0 {
			continue
		}
		kc := ValidatorSessionKey{
			PubKey:          append([]byte(nil), k.PubKey...),
			ActivationEpoch: k.ActivationEpoch,
		}
		if n := len(out); n > 0 && out[n-1].ActivationEpoch == kc.ActivationEpoch {
			out[n-1] = kc
		} else {
			out = append(out, kc)
		}
	}
	e.KeyHistory = out
}

// refreshLegacyKeyView keeps the legacy SessionPubKey/ActivationEpoch snapshot
// fields aligned with the latest scheduled key; the authoritative lookup is
// KeyHistory.
func (e *ValidatorKeyState) refreshLegacyKeyView() {
	if e == nil {
		return
	}
	e.PendingPubKey = nil
	e.PendingEpoch = 0
	if e.Revoked || len(e.KeyHistory) == 0 {
		e.SessionPubKey = nil
		e.ActivationEpoch = 0
		return
	}
	last := e.KeyHistory[len(e.KeyHistory)-1]
	e.SessionPubKey = append([]byte(nil), last.PubKey...)
	e.ActivationEpoch = last.ActivationEpoch
}

func cloneValidatorKeyState(e *ValidatorKeyState) *ValidatorKeyState {
	if e == nil {
		return nil
	}
	cp := *e
	if e.SessionPubKey != nil {
		cp.SessionPubKey = append([]byte(nil), e.SessionPubKey...)
	}
	if e.PendingPubKey != nil {
		cp.PendingPubKey = append([]byte(nil), e.PendingPubKey...)
	}
	if e.KeyHistory != nil {
		cp.KeyHistory = make([]ValidatorSessionKey, len(e.KeyHistory))
		for i, k := range e.KeyHistory {
			cp.KeyHistory[i] = ValidatorSessionKey{
				PubKey:          append([]byte(nil), k.PubKey...),
				ActivationEpoch: k.ActivationEpoch,
			}
		}
	}
	return &cp
}

// vkRegistry is the in-memory session-key registry owned by QPOS.
// All access serialized via vkMu (separate from QPOS.mu to reduce contention
// in the verification hot path).
type vkRegistry struct {
	mu      sync.RWMutex
	entries map[types.Address]*ValidatorKeyState
}

func newVKRegistry() *vkRegistry {
	return &vkRegistry{entries: make(map[types.Address]*ValidatorKeyState)}
}

// ApplyValidatorKeyTx validates and applies a TxTypeValidatorKey op.
// Called by the node's post-commit sync hook for every such tx in a block.
// `from` is the (already signature-verified) tx sender; `currentEpoch` the
// epoch at the block being applied.
func (q *QPOS) ApplyValidatorKeyTx(from types.Address, data []byte, height, currentEpoch uint64) error {
	op, target, masterAddr, sessionPK, actEpoch, err := parseVKPayload(data)
	if err != nil {
		return err
	}

	if q.validators == nil || q.validators.GetValidator(target) == nil {
		return ErrVKNotValidator
	}

	reg := q.vkRegistry()
	reg.mu.Lock()
	defer reg.mu.Unlock()

	entry := reg.entries[target]
	if entry == nil {
		entry = &ValidatorKeyState{ValidatorAddress: target}
		reg.entries[target] = entry
	}
	entry.normalizeKeyHistory()
	if entry.Revoked {
		// Once revoked, nothing but a future Genesis/migration can bring the
		// validator identity back. This is deliberate: revocation is the
		// "primary compromised" nuclear option.
		return ErrVKValidatorDown
	}
	// Audit 2026-12-15: make application idempotent across replay/recovery.
	if entry.LastOpHeight != 0 && height <= entry.LastOpHeight {
		return ErrVKReplay
	}

	switch op {
	case VKOpBindMaster:
		if from != target && from != entry.MasterAddress {
			return ErrVKUnauthorized
		}
		// First bind: only the validator itself. Rebind: must come from the
		// current master (cold key) — not from the hot identity.
		if entry.MasterAddress == (types.Address{}) {
			if from != target {
				return ErrVKUnauthorized
			}
		} else if from != entry.MasterAddress {
			return ErrVKUnauthorized
		}
		entry.MasterAddress = masterAddr

	case VKOpRotateSession:
		if from != target {
			return ErrVKUnauthorized
		}
		if actEpoch <= currentEpoch {
			return ErrVKBadActivation
		}
		// R8-GHSA-67cm-hwjw-45mx: keep append-only history of keys whose activation
		// epoch is at/before the current block epoch; replace only future
		// pending rotations (later ops win, account nonce guarantees order).
		kept := entry.KeyHistory[:0]
		for _, k := range entry.KeyHistory {
			if k.ActivationEpoch <= currentEpoch {
				kept = append(kept, k)
			}
		}
		entry.KeyHistory = append(kept, ValidatorSessionKey{
			PubKey:          append([]byte(nil), sessionPK...),
			ActivationEpoch: actEpoch,
		})
		entry.normalizeKeyHistory()
		entry.refreshLegacyKeyView()
		entry.RotationCount++

	case VKOpRevoke:
		if entry.MasterAddress == (types.Address{}) {
			return ErrVKNoMaster
		}
		if from != entry.MasterAddress {
			return ErrVKUnauthorized
		}
		entry.Revoked = true
		entry.RevocationEpoch = currentEpoch
		// Keep KeyHistory for pre-revocation epochs; only the legacy snapshot
		// view is cleared.
		entry.SessionPubKey = nil
		entry.ActivationEpoch = 0
		entry.PendingPubKey = nil
		entry.PendingEpoch = 0

	default:
		return ErrVKBadPayload
	}

	entry.LastOpHeight = height
	return nil
}

// EffectiveSessionPubKey returns the active session pubkey for `addr` at
// `epoch` if one is active (and the validator is not revoked). bool=false
// means "use the base identity key".
func (q *QPOS) EffectiveSessionPubKey(addr types.Address, epoch uint64) ([]byte, bool) {
	if q == nil || q.vkReg == nil {
		return nil, false
	}
	reg := q.vkReg
	// R8-GHSA-67cm-hwjw-45mx: pure lookup. Never promote/mutate state here:
	// unauthenticated P2P verification reaches this function with peer-chosen
	// epochs and must not be able to change the registry.
	reg.mu.RLock()
	defer reg.mu.RUnlock()

	entry := reg.entries[addr]
	if entry == nil {
		return nil, false
	}
	// Revocation is epoch-bounded: historical entries before the revocation
	// epoch remain verifiable.
	if entry.Revoked && epoch >= entry.RevocationEpoch {
		return nil, false
	}
	var best *ValidatorSessionKey
	for i := range entry.KeyHistory {
		k := &entry.KeyHistory[i]
		if len(k.PubKey) == 0 {
			continue
		}
		if k.ActivationEpoch <= epoch && (best == nil || k.ActivationEpoch >= best.ActivationEpoch) {
			best = k
		}
	}
	if best != nil {
		out := make([]byte, len(best.PubKey))
		copy(out, best.PubKey)
		return out, true
	}
	// Defensive fallback for entries that were never normalized (pure read;
	// no mutation).
	if len(entry.SessionPubKey) > 0 && epoch >= entry.ActivationEpoch {
		out := make([]byte, len(entry.SessionPubKey))
		copy(out, entry.SessionPubKey)
		return out, true
	}
	if len(entry.PendingPubKey) > 0 && epoch >= entry.PendingEpoch {
		out := make([]byte, len(entry.PendingPubKey))
		copy(out, entry.PendingPubKey)
		return out, true
	}
	return nil, false
}

// IsValidatorRevokedAtEpoch reports whether the validator was revoked at or
// before the given epoch. Attestations from epochs before RevocationEpoch
// remain verifiable against the historical key history.
func (q *QPOS) IsValidatorRevokedAtEpoch(addr types.Address, epoch uint64) bool {
	if q == nil || q.vkReg == nil {
		return false
	}
	q.vkReg.mu.RLock()
	defer q.vkReg.mu.RUnlock()
	e := q.vkReg.entries[addr]
	return e != nil && e.Revoked && epoch >= e.RevocationEpoch
}

// IsValidatorRevoked reports whether the validator identity was revoked by
// its Master address.
func (q *QPOS) IsValidatorRevoked(addr types.Address) bool {
	if q == nil || q.vkReg == nil {
		return false
	}
	q.vkReg.mu.RLock()
	defer q.vkReg.mu.RUnlock()
	e := q.vkReg.entries[addr]
	return e != nil && e.Revoked
}

// ValidatorKeyStatus returns a copy of the registry entry (or nil).
func (q *QPOS) ValidatorKeyStatus(addr types.Address) *ValidatorKeyState {
	if q == nil || q.vkReg == nil {
		return nil
	}
	q.vkReg.mu.RLock()
	defer q.vkReg.mu.RUnlock()
	e := q.vkReg.entries[addr]
	if e == nil {
		return nil
	}
	return cloneValidatorKeyState(e)
}

// vkRegistrySnapshot is the JSON-persistable form (node snapshot file).
type vkRegistrySnapshot struct {
	Entries []*ValidatorKeyState `json:"entries"`
}

// MarshalVKSnapshot exports the registry for persistence.
func (q *QPOS) MarshalVKSnapshot() ([]byte, error) {
	if q.vkReg == nil {
		return []byte(`{"entries":[]}`), nil
	}
	q.vkReg.mu.RLock()
	defer q.vkReg.mu.RUnlock()
	snap := vkRegistrySnapshot{Entries: make([]*ValidatorKeyState, 0, len(q.vkReg.entries))}
	for _, e := range q.vkReg.entries {
		snap.Entries = append(snap.Entries, cloneValidatorKeyState(e))
	}
	return json.Marshal(snap)
}

// LoadVKSnapshot restores the registry from a snapshot (startup path).
func (q *QPOS) LoadVKSnapshot(data []byte) error {
	var snap vkRegistrySnapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return fmt.Errorf("validator-key snapshot: %w", err)
	}
	reg := q.vkRegistry()
	reg.mu.Lock()
	defer reg.mu.Unlock()
	for _, e := range snap.Entries {
		if e == nil {
			continue
		}
		e.normalizeKeyHistory()
		e.refreshLegacyKeyView()
		reg.entries[e.ValidatorAddress] = e
	}
	return nil
}

// ResetVKRegistry clears the in-memory session-key registry. Node startup and
// far-behind catch-up use it before replaying the canonical ValidatorKey
// transaction history from the block store, so a stale snapshot can never
// retain an orphaned key or revocation. Pure local maintenance; no consensus
// state is mutated on-chain.
func (q *QPOS) ResetVKRegistry() {
	if q == nil {
		return
	}
	reg := q.vkRegistry()
	reg.mu.Lock()
	reg.entries = make(map[types.Address]*ValidatorKeyState)
	reg.mu.Unlock()
}

// vkRegistry returns the QPOS-attached registry, lazily initialized.
func (q *QPOS) vkRegistry() *vkRegistry {
	if q.vkReg == nil {
		q.vkReg = newVKRegistry()
	}
	return q.vkReg
}

// parseVKPayload decodes the canonical ops encoding (see file header).
func parseVKPayload(data []byte) (
	op byte,
	target types.Address,
	master types.Address,
	sessionPK []byte,
	activationEpoch uint64,
	err error,
) {
	if len(data) < 4+1+types.AddressLength {
		err = ErrVKBadPayload
		return
	}
	if !bytes.Equal(data[:4], vkMagic) {
		err = ErrVKBadPayload
		return
	}
	op = data[4]
	copy(target[:], data[5:25])
	rest := data[25:]

	switch op {
	case VKOpBindMaster:
		if len(rest) != types.AddressLength {
			err = ErrVKBadPayload
			return
		}
		copy(master[:], rest)

	case VKOpRotateSession:
		if len(rest) < 10 {
			err = ErrVKBadPayload
			return
		}
		activationEpoch = binary.BigEndian.Uint64(rest[:8])
		pkLen := int(binary.BigEndian.Uint16(rest[8:10]))
		if len(rest) != 10+pkLen || pkLen == 0 {
			err = ErrVKBadPayload
			return
		}
		sessionPK = append([]byte(nil), rest[10:]...)

	case VKOpRevoke:
		if len(rest) != 0 {
			err = ErrVKBadPayload
			return
		}

	default:
		err = ErrVKBadPayload
	}
	return
}

// EncodeVKRotateSession builds the Data payload for a rotate op (used by RPC).
func EncodeVKRotateSession(target types.Address, activationEpoch uint64, sessionPK []byte) []byte {
	out := make([]byte, 0, 35+len(sessionPK))
	out = append(out, vkMagic...)
	out = append(out, VKOpRotateSession)
	out = append(out, target[:]...)
	var b8 [8]byte
	binary.BigEndian.PutUint64(b8[:], activationEpoch)
	out = append(out, b8[:]...)
	var b2 [2]byte
	binary.BigEndian.PutUint16(b2[:], uint16(len(sessionPK))) // #nosec G115 -- pk is 1952 bytes
	out = append(out, b2[:]...)
	out = append(out, sessionPK...)
	return out
}

// EncodeVKBindMaster builds the Data payload for a bind-master op.
func EncodeVKBindMaster(target, master types.Address) []byte {
	out := make([]byte, 0, 45)
	out = append(out, vkMagic...)
	out = append(out, VKOpBindMaster)
	out = append(out, target[:]...)
	out = append(out, master[:]...)
	return out
}

// EncodeVKRevoke builds the Data payload for a revoke op (signed by master).
func EncodeVKRevoke(target types.Address) []byte {
	out := make([]byte, 0, 25)
	out = append(out, vkMagic...)
	out = append(out, VKOpRevoke)
	out = append(out, target[:]...)
	return out
}

// ValidatorKeyStatusAll returns copies of all registry entries (RPC/RPC debug).
func (q *QPOS) ValidatorKeyStatusAll() []*ValidatorKeyState {
	if q == nil || q.vkReg == nil {
		return nil
	}
	q.vkReg.mu.RLock()
	defer q.vkReg.mu.RUnlock()
	out := make([]*ValidatorKeyState, 0, len(q.vkReg.entries))
	for _, e := range q.vkReg.entries {
		out = append(out, cloneValidatorKeyState(e))
	}
	return out
}
