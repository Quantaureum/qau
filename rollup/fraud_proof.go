// Quantaureum Node source, version 1.0.0.
package rollup

import (
	"crypto/sha256"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"log"
	"math/big"
	"sync"

	"github.com/quantaureum/qau/types"
)

// BatchLookup provides access to batch data for fraud proof verification.
type BatchLookup interface {
	GetBatch(index uint64) (*Batch, error)
}

// AnchorLookup provides read access to the L1 anchor commitments used by
// fraud-proof verification (GHSA-r8g5-68x8-4fgq). Every L1Anchor
// implementation satisfies it; RollupEngine.SetL1Anchor propagates the
// engine's anchor into the prover via SetAnchorLookup.
type AnchorLookup interface {
	GetAnchor(batchHash types.Hash) (*AnchorRecord, bool)
}

// SignatureVerifier verifies challenger signatures against their addresses.
// ROLLUP-001 FIX: Added to enable real cryptographic signature verification
// instead of just checking that the signature is non-empty.
//
// W-P1-1 FIX (2026-07-13): The interface now includes pubKey so the verifier
// can validate that pubKey derives to `challenger` AND that the signature
// matches. L2 challengers' pubkeys are not stored on L1, so the proof carries
// the pubkey inline (ChallengerPubKey field).
type SignatureVerifier interface {
	// VerifyFraudProofSignature verifies that the signature was produced by
	// the challenger's private key over the given message.
	VerifyFraudProofSignature(challenger types.Address, pubKey []byte, msg []byte, sig []byte) bool
}

type FraudProofType uint8

const (
	FraudProofTypeStateTransition FraudProofType = 0
	FraudProofTypeInvalidBatch    FraudProofType = 1
	FraudProofTypeDoubleSpend     FraudProofType = 2
)

type FraudProof struct {
	Type          FraudProofType
	BatchIndex    uint64
	Challenger    types.Address
	PreStateRoot  types.Hash
	PostStateRoot types.Hash
	InvalidTx     *RollupTransaction
	ProofData     []byte
	Timestamp     int64
	// ROLLUP-001 FIX: Challenger signature over the fraud proof to prevent
	// impersonation. The signature covers Type || BatchIndex || PreStateRoot ||
	// PostStateRoot || Timestamp, signed by the Challenger's Dilithium3 key.
	ChallengerSig []byte
	// W-P1-1 FIX (2026-07-13): Challenger's Dilithium3 public key (1952 bytes).
	// L2 challengers' pubkeys are not stored on L1, so the proof carries the
	// pubkey inline. The verifier checks pubkey derives to Challenger address
	// AND signature verifies. NOT included in the signed message — it is
	// verification metadata, like ChallengerSig.
	ChallengerPubKey []byte
}

type FraudProver struct {
	mu           sync.RWMutex
	config       *RollupConfig
	stateManager *StateManager
	batchLookup  BatchLookup
	// GHSA-r8g5-68x8-4fgq: read access to the L1 anchor commitments so
	// verifyInvalidBatchFraud and verifyStateTransitionFraud can bind a
	// challenged batch to its on-L1 commitment. Nil when no anchor is
	// configured (legacy wall-clock mode: both routes then fall back to
	// simulation-only).
	anchorLookup AnchorLookup
	sigVerifier  SignatureVerifier // ROLLUP-001: for challenger signature verification
	// R6-RP-002 FIX: When true, fraud proofs are rejected if no SignatureVerifier
	// is configured.
	// R3-C1 FIX (2026-07-06): Default changed to true (fail-closed).
	// Previously defaulted to false for backward compatibility with tests,
	// but this allowed unauthenticated fraud proofs in production.
	// Tests that need to bypass verification should call
	// SetRequireSignatureVerifier(false) explicitly.
	requireSigVerifier bool
	// RLLP-R5-07 (2026-07-17): Production lock. Once LockProductionMode()
	// is called, SetRequireSignatureVerifier(false) is rejected — the
	// fail-closed behavior cannot be disabled at runtime. This prevents
	// an operator or compromised code path from disabling signature
	// verification in production. Mainnet deployments MUST call
	// LockProductionMode() after initialization.
	productionLocked bool
	proofs           map[uint64]*FraudProof
	// W-P1-3 (2026-07-13): Optional persistence layer for fraud proofs.
	persistence Persistence
	// W-P3-1 (2026-07-14): Prometheus metrics for fraud proof monitoring.
	// Nil when not configured; all helper methods are nil-safe.
	metrics *RollupMetrics
}

func NewFraudProver(config *RollupConfig, stateManager *StateManager) *FraudProver {
	return &FraudProver{
		config:             config,
		stateManager:       stateManager,
		proofs:             make(map[uint64]*FraudProof),
		requireSigVerifier: true, // R3-C1 FIX: fail-closed by default
	}
}

func (fp *FraudProver) SetBatchLookup(lookup BatchLookup) {
	fp.mu.Lock()
	defer fp.mu.Unlock()
	fp.batchLookup = lookup
}

// SetAnchorLookup injects L1 anchor access for fraud-proof verification
// (GHSA-r8g5-68x8-4fgq). When set, both the invalid-batch and the
// state-transition routes verify the challenged batch against its L1 anchor
// commitment — recomputing the batch hash from the batch's own transaction
// contents — and fail closed when the commitment is missing. Every L1Anchor
// satisfies the interface.
func (fp *FraudProver) SetAnchorLookup(lookup AnchorLookup) {
	fp.mu.Lock()
	defer fp.mu.Unlock()
	fp.anchorLookup = lookup
}

// SetSignatureVerifier sets the signature verifier for challenger signature
// verification. ROLLUP-001 FIX: Required for full cryptographic verification.
func (fp *FraudProver) SetSignatureVerifier(sv SignatureVerifier) {
	fp.mu.Lock()
	defer fp.mu.Unlock()
	fp.sigVerifier = sv
}

// SetRequireSignatureVerifier enables strict mode where fraud proofs are
// rejected if no SignatureVerifier is configured. Production deployments
// should call this with true to prevent accepting unauthenticated proofs.
//
// RLLP-R5-07 (2026-07-17): Once LockProductionMode() is called, attempts to
// disable requireSigVerifier (passing false) are rejected. This prevents
// runtime downgrade of the fail-closed behavior in production.
func (fp *FraudProver) SetRequireSignatureVerifier(require bool) {
	fp.mu.Lock()
	defer fp.mu.Unlock()
	if !require && fp.productionLocked {
		log.Printf("[ERROR] rollup: RLLP-R5-07: refusing SetRequireSignatureVerifier(false) — production mode is locked, cannot disable fail-closed signature verification")
		return
	}
	fp.requireSigVerifier = require
}

// LockProductionMode enables the RLLP-R5-07 production lock. Once called:
//   - SetRequireSignatureVerifier(false) is rejected (fail-closed cannot
//     be disabled at runtime).
//
// This is a one-way operation: once locked, the FraudProver cannot be
// unlocked. Mainnet deployments MUST call this after initialization.
// Testnet/devnet may skip this to allow SetRequireSignatureVerifier(false)
// for testing.
//
// RLLP-R5-07 (2026-07-17)
func (fp *FraudProver) LockProductionMode() {
	fp.mu.Lock()
	defer fp.mu.Unlock()
	fp.productionLocked = true
	// Also force requireSigVerifier=true in case it was disabled before
	// locking. This ensures the production lock always starts from a
	// fail-closed state.
	fp.requireSigVerifier = true
}

// SetMetrics injects Prometheus metrics for fraud proof monitoring.
// W-P3-1 FIX (2026-07-14)
func (fp *FraudProver) SetMetrics(m *RollupMetrics) {
	fp.mu.Lock()
	defer fp.mu.Unlock()
	fp.metrics = m
}

func (fp *FraudProver) SubmitFraudProof(proof *FraudProof) error {
	// Audit run-2: verify WITHOUT holding fp.mu. verifyFraudProof calls
	// BatchLookup.GetBatch (bm.mu.RLock), while FinalizeBatch/ChallengeBatch
	// hold bm.mu and call HasFraudProof (fp.mu.RLock) — holding fp.mu across
	// verification created an ABBA deadlock with batch finalization.
	fp.mu.Lock()
	// W-P3-1 (2026-07-14): Count every submission attempt (before verification).
	fp.metrics.IncFraudProofSubmitted()
	if _, exists := fp.proofs[proof.BatchIndex]; exists {
		fp.mu.Unlock()
		return ErrFraudProofInvalid
	}
	fp.mu.Unlock()

	if err := fp.verifyFraudProof(proof); err != nil {
		return err
	}

	fp.mu.Lock()
	defer fp.mu.Unlock()
	if _, exists := fp.proofs[proof.BatchIndex]; exists {
		return ErrFraudProofInvalid
	}
	// W-P3-1 (2026-07-14): Count proofs that passed verification.
	fp.metrics.IncFraudProofVerified()
	fp.proofs[proof.BatchIndex] = proof

	// W-P1-3 (2026-07-13): Persist the fraud proof. Done under lock for
	// consistency; unlock before returning.
	if fp.persistence != nil {
		if err := fp.persistence.SaveFraudProof(proof); err != nil {
			log.Printf("[rollup] WARN: persist fraud proof (batch %d) failed: %v", proof.BatchIndex, err)
		}
	}
	return nil
}

// SetPersistence injects the persistence layer for fraud proofs.
// W-P1-3 FIX (2026-07-13)
func (fp *FraudProver) SetPersistence(p Persistence) {
	fp.mu.Lock()
	defer fp.mu.Unlock()
	fp.persistence = p
}

// RestoreFraudProofs loads persisted fraud proofs into memory. Called once
// on engine startup.
// W-P1-3 FIX (2026-07-13)
func (fp *FraudProver) RestoreFraudProofs(proofs []*FraudProof) {
	fp.mu.Lock()
	defer fp.mu.Unlock()
	for _, p := range proofs {
		fp.proofs[p.BatchIndex] = p
	}
}

func (fp *FraudProver) verifyFraudProof(proof *FraudProof) error {
	if proof.BatchIndex == 0 && proof.PreStateRoot == (types.Hash{}) {
		return ErrFraudProofInvalid
	}

	if proof.Challenger == (types.Address{}) {
		return ErrFraudProofInvalid
	}

	// ROLLUP-001 FIX: Verify challenger signature to prevent impersonation.
	// The signature must cover the core fraud proof fields.
	if len(proof.ChallengerSig) == 0 {
		return ErrFraudProofInvalid
	}

	// ROLLUP-001 FIX: If a SignatureVerifier is configured, perform full
	// cryptographic verification. If no verifier is configured (e.g. in
	// unit tests without a validator set), fall back to the non-empty check
	// with a warning log. This is a defense-in-depth approach: production
	// ROLLUP2-001 FIX: Warn when no SignatureVerifier is configured.
	// Production deployments MUST call SetSignatureVerifier() to enable
	// full cryptographic verification of challenger signatures.
	if fp.sigVerifier != nil {
		// W-P1-1 FIX: Require inline ChallengerPubKey for L2 fraud proofs.
		// L2 challengers' pubkeys are not stored on L1, so the verifier
		// cannot look them up by address. The proof MUST carry the pubkey.
		if len(proof.ChallengerPubKey) == 0 {
			return ErrFraudProofInvalid
		}
		msg := buildFraudProofSignMessage(proof)
		if !fp.sigVerifier.VerifyFraudProofSignature(proof.Challenger, proof.ChallengerPubKey, msg, proof.ChallengerSig) {
			return ErrFraudProofInvalid
		}
	} else if fp.requireSigVerifier {
		// R6-RP-002 FIX: In production mode, reject fraud proofs when no
		// SignatureVerifier is configured instead of silently accepting them.
		return ErrFraudProofInvalid
	} else {
		// ROLLUP2-001 FIX: Log a warning every time a proof is accepted
		// without full signature verification.
		log.Printf("[WARN] rollup: fraud proof accepted from %x without SignatureVerifier — "+
			"production deployments MUST call SetSignatureVerifier()", proof.Challenger[:8])
	}

	// R6-RP-001 FIX: Use proof.Timestamp validation without time.Now() to
	// ensure determinism across nodes. The fraud proof must have a valid
	// positive timestamp. The actual freshness check (whether the proof is
	// too far in the future) should be done by the caller using block time,
	// not wall-clock time which varies per node.
	if proof.Timestamp <= 0 {
		return ErrFraudProofInvalid
	}

	switch proof.Type {
	case FraudProofTypeStateTransition:
		return fp.verifyStateTransitionFraud(proof)
	case FraudProofTypeInvalidBatch:
		return fp.verifyInvalidBatchFraud(proof)
	case FraudProofTypeDoubleSpend:
		return fp.verifyDoubleSpendFraud(proof)
	default:
		return ErrFraudProofInvalid
	}
}

// buildFraudProofSignMessage constructs the message that the challenger must
// sign. ROLLUP-001 FIX: Used by both the verifier and the prover to ensure
// consistent message construction.
// ROLLUP3-002 FIX: Include ProofData hash in the signature message for
// complete end-to-end integrity protection.
func buildFraudProofSignMessage(proof *FraudProof) []byte {
	// Message = Type(1) || BatchIndex(8) || PreStateRoot(32) || PostStateRoot(32) || Timestamp(8) || ProofDataHash(32)
	msg := make([]byte, 1+8+types.HashLength+types.HashLength+8+types.HashLength)
	msg[0] = byte(proof.Type)
	binary.BigEndian.PutUint64(msg[1:9], proof.BatchIndex)
	copy(msg[9:9+types.HashLength], proof.PreStateRoot[:])
	copy(msg[9+types.HashLength:9+2*types.HashLength], proof.PostStateRoot[:])
	binary.BigEndian.PutUint64(msg[9+2*types.HashLength:9+2*types.HashLength+8], uint64(proof.Timestamp))
	// ROLLUP3-002 FIX: Append ProofData hash for complete integrity.
	proofDataHash := sha3.Sum256(proof.ProofData)
	copy(msg[9+2*types.HashLength+8:], proofDataHash[:])

	// Hash the message for signature verification
	h := sha3.New256()
	h.Write(msg)
	return h.Sum(nil)
}

func (fp *FraudProver) verifyStateTransitionFraud(proof *FraudProof) error {
	if proof.InvalidTx == nil {
		return ErrFraudProofInvalid
	}

	// R36-P0-03 FIX (2026-07-30): Bind the proof to the actual on-chain
	// batch. Previously proof.PreStateRoot / proof.PostStateRoot were
	// challenger-supplied and NEVER compared to the batch's recorded roots.
	// A challenger could attach a garbage PostStateRoot to an honest batch
	// and the proof would verify (expectedRoot != garbage → "fraud found"),
	// permanently blocking finalization with zero cost.
	//
	// Now we require the FraudProver to have a BatchLookup (same as
	// verifyInvalidBatchFraud) and verify:
	//   1. proof.PreStateRoot == batch.PrevStateRoot
	//   2. proof.PostStateRoot == batch.PostStateRoot
	//   3. proof.InvalidTx actually belongs to batch.Transactions
	// Only then do we SimulateBatch and check expectedRoot != batch.PostStateRoot.
	if fp.batchLookup == nil {
		return ErrFraudProofInvalid
	}
	batch, err := fp.batchLookup.GetBatch(proof.BatchIndex)
	if err != nil {
		return ErrFraudProofInvalid
	}
	if proof.PreStateRoot != batch.PrevStateRoot {
		return ErrFraudProofInvalid
	}
	if proof.PostStateRoot != batch.PostStateRoot {
		return ErrFraudProofInvalid
	}

	// GHSA-r8g5-68x8-4fgq / R1-F2 FIX: Bind the batch's LOCAL data to its L1
	// anchor commitment before trusting the stored transactions below. The
	// InvalidTx lookup that follows matches by CONTENT HASH within the local
	// stored batch, so a sequencer that tampers with a stored transaction
	// after anchoring makes the lookup miss and this route wrongly rejected
	// the challenge — letting the tampered batch finalize via the
	// StateTransition path. Mirrors the triple validation of
	// verifyInvalidBatchFraud:
	//   1. missing anchor record → fail closed (challenge accepted, the
	//      batch stays un-finalizable — nothing external vouches for it);
	//   2. batch hash recomputed from the stored tx CONTENTS diverging from
	//      the anchored BatchHash → the stored batch cannot be trusted →
	//      challenge confirmed;
	//   3. recorded PostStateRoot diverging from the anchored one →
	//      challenge confirmed.
	// With no anchor lookup wired (nil) these checks are skipped and the
	// pre-anchor behavior is preserved unchanged.
	if fp.anchorLookup != nil {
		rec, ok := fp.anchorLookup.GetAnchor(batch.BatchHash)
		if !ok {
			// Fail closed: the batch has no L1 commitment, so nothing
			// external vouches for its contents. Treat the challenge as
			// valid (the batch becomes un-finalizable) rather than
			// silently accepting a batch that was never anchored.
			log.Printf("[rollup] SECURITY GHSA-r8g5-68x8-4fgq: state-transition proof on batch %d — no L1 anchor record for hash %x; failing closed (batch treated as fraudulent)",
				proof.BatchIndex, batch.BatchHash[:8])
			return nil // fraud confirmed — batch is unusable
		}
		recomputed := recomputeBatchContentHash(batch)
		if recomputed != rec.BatchHash {
			log.Printf("[rollup] SECURITY GHSA-r8g5-68x8-4fgq: state-transition proof on batch %d — recomputed hash %x != anchored hash %x; local batch data was tampered after anchoring",
				proof.BatchIndex, recomputed[:8], rec.BatchHash[:8])
			return nil // fraud confirmed
		}
		if rec.PostStateRoot != batch.PostStateRoot {
			log.Printf("[rollup] SECURITY GHSA-r8g5-68x8-4fgq: state-transition proof on batch %d — recorded post-root %x != anchored post-root %x; local batch data was tampered after anchoring",
				proof.BatchIndex, batch.PostStateRoot[:8], rec.PostStateRoot[:8])
			return nil // fraud confirmed
		}
	}

	// Identify the offending transaction by CONTENT HASH, not by pointer
	// identity (run-4 node/rollup-fraudproof-pointer-identity, ported from
	// node 8245a07). A proof that arrives over RPC carries a freshly decoded
	// *RollupTransaction, so it can never share a pointer with the batch's
	// stored objects — the old `btx == proof.InvalidTx` check rejected every
	// honest challenge, i.e. the fraud-proof path was unusable. The hash is
	// computed from the SAME field encoding the batch manager uses to bind a
	// tx to its batch, and it is recomputed here from proof.InvalidTx's
	// fields rather than trusting a challenger-supplied Hash: altering ANY
	// hashed field (From, To, Value, Data, Nonce, GasPrice, GasLimit,
	// ChainID) yields a different hash and the proof is still rejected. On a
	// match we re-simulate with the BATCH's own object, so challenger-
	// supplied copies are never executed.
	submittedHash := ComputeTxContentHash(proof.InvalidTx)
	var batchTx *RollupTransaction
	for _, btx := range batch.Transactions {
		if ComputeTxContentHash(btx) == submittedHash {
			batchTx = btx
			break
		}
	}
	if batchTx == nil {
		return ErrFraudProofInvalid
	}

	// Audit 2026-12-15: re-simulate the ENTIRE batch, not just the offending
	// transaction. A batch can hold up to 500 txs; simulating a single tx
	// against the batch's PreStateRoot yields a root that differs from the
	// multi-tx PostStateRoot for every honest batch with >= 2 transactions,
	// so any honest batch could be falsely challenged and frozen forever.
	_ = batchTx // membership already proven by content hash above
	expectedRoot, _, err := fp.stateManager.SimulateBatch(proof.PreStateRoot, batch.Transactions)
	if err != nil {
		// Audit run-15: the proof roots and anchor are already bound to the
		// batch above, so an ErrInvalidStateTransition from executing the
		// batch's OWN transactions against its committed pre-state is
		// evidence that the batch is invalid, not that the challenge is.
		// Accept the proof as fraud confirmed in that case. An unavailable
		// pre-state snapshot is still "cannot verify here" and stays
		// rejected (fail-closed).
		if errors.Is(err, ErrInvalidStateTransition) && fp.stateManager.simulationStateAvailable(proof.PreStateRoot) {
			log.Printf("[rollup] SECURITY run-15: fraud proof on batch %d — batch transactions fail re-execution against committed pre-state; fraud confirmed",
				proof.BatchIndex)
			return nil // fraud confirmed
		}
		return ErrFraudProofInvalid
	}

	// Fraud is confirmed only when the re-simulated root differs from the
	// batch's ACTUAL recorded PostStateRoot (not the challenger's claim).
	if expectedRoot != batch.PostStateRoot {
		return nil // fraud confirmed
	}
	// expectedRoot == batch.PostStateRoot → batch is honest, proof is invalid.
	return ErrFraudProofInvalid
}

func (fp *FraudProver) verifyInvalidBatchFraud(proof *FraudProof) error {
	if fp.batchLookup == nil {
		return ErrFraudProofInvalid
	}

	batch, err := fp.batchLookup.GetBatch(proof.BatchIndex)
	if err != nil {
		return ErrFraudProofInvalid
	}

	// R36-P0-03 FIX (2026-07-30): Bind proof roots to the batch's recorded
	// roots. Previously proof.PostStateRoot was challenger-supplied and never
	// compared to batch.PostStateRoot — a challenger could set it to garbage
	// to frame an honest batch.
	if proof.PreStateRoot != batch.PrevStateRoot {
		return ErrFraudProofInvalid
	}
	if proof.PostStateRoot != batch.PostStateRoot {
		return ErrFraudProofInvalid
	}

	// GHSA-r8g5-68x8-4fgq FIX: Bind the batch's LOCAL data to its L1 anchor
	// commitment before trusting the simulation below. The simulation runs
	// against the very batch objects under challenge, so a sequencer that
	// tampers with a transaction's Value (or any other hashed field) after
	// AddTransaction/BuildBatch produces a self-consistent batch: the
	// tampered txs replay exactly to the recorded PostStateRoot and the
	// challenge is wrongly rejected, letting the tampered batch finalize.
	//
	// The anchor is the external commitment: AnchorBatch recorded the
	// BatchHash that was computed at BuildBatch time from the ORIGINAL
	// content. Recomputing per-tx content hashes (ComputeTxContentHash —
	// the same encoding AddTransaction used, ignoring the stored tx.Hash)
	// and the batch hash over them detects any post-anchoring tampering of
	// transaction content, index, prev-root or timestamp.
	if fp.anchorLookup != nil {
		rec, ok := fp.anchorLookup.GetAnchor(batch.BatchHash)
		if !ok {
			// Fail closed: the batch has no L1 commitment, so nothing
			// external vouches for its contents. Treat the challenge as
			// valid (the batch becomes un-finalizable) rather than
			// silently accepting a batch that was never anchored.
			log.Printf("[rollup] SECURITY GHSA-r8g5-68x8-4fgq: invalid-batch proof on batch %d — no L1 anchor record for hash %x; failing closed (batch treated as fraudulent)",
				proof.BatchIndex, batch.BatchHash[:8])
			return nil // fraud confirmed — batch is unusable
		}
		recomputed := recomputeBatchContentHash(batch)
		if recomputed != rec.BatchHash {
			log.Printf("[rollup] SECURITY GHSA-r8g5-68x8-4fgq: invalid-batch proof on batch %d — recomputed hash %x != anchored hash %x; local batch data was tampered after anchoring",
				proof.BatchIndex, recomputed[:8], rec.BatchHash[:8])
			return nil // fraud confirmed
		}
		if rec.PostStateRoot != batch.PostStateRoot {
			log.Printf("[rollup] SECURITY GHSA-r8g5-68x8-4fgq: invalid-batch proof on batch %d — recorded post-root %x != anchored post-root %x; local batch data was tampered after anchoring",
				proof.BatchIndex, batch.PostStateRoot[:8], rec.PostStateRoot[:8])
			return nil // fraud confirmed
		}
	}

	expectedRoot, _, err := fp.stateManager.SimulateBatch(proof.PreStateRoot, batch.Transactions)
	if err != nil {
		// Audit run-15: the proof roots and anchor are already bound to the
		// batch above, so an ErrInvalidStateTransition from executing the
		// batch's OWN transactions against its committed pre-state is
		// evidence that the batch is invalid, not that the challenge is.
		// Accept the proof as fraud confirmed in that case. An unavailable
		// pre-state snapshot is still "cannot verify here" and stays
		// rejected (fail-closed).
		if errors.Is(err, ErrInvalidStateTransition) && fp.stateManager.simulationStateAvailable(proof.PreStateRoot) {
			log.Printf("[rollup] SECURITY run-15: fraud proof on batch %d — batch transactions fail re-execution against committed pre-state; fraud confirmed",
				proof.BatchIndex)
			return nil // fraud confirmed
		}
		return ErrFraudProofInvalid
	}

	// Fraud confirmed only when re-simulation diverges from the batch's
	// ACTUAL recorded PostStateRoot.
	if expectedRoot != batch.PostStateRoot {
		return nil // fraud confirmed
	}
	return ErrFraudProofInvalid
}

// recomputeBatchContentHash recomputes the batch commitment from the batch's
// OWN transaction contents instead of the stored tx.Hash values. It mirrors
// the byte layout of BatchManager.computeBatchHash
// (Index(8) || PrevStateRoot(32) || Timestamp(8) || txHash...), substituting
// ComputeTxContentHash(tx) for each stored tx.Hash. For an untampered batch
// the result equals computeBatchHash's output, because AddTransaction sets
// tx.Hash = sha256(encodeTxForHash(tx)) from the same content. Any hashed
// field (From, To, Value, Data, Nonce, GasPrice, GasLimit, ChainID) edited
// after AddTransaction — or a directly corrupted stored tx.Hash — yields a
// different value here, which verifyInvalidBatchFraud compares against the
// L1 anchor commitment to detect value-tampered batches
// (GHSA-r8g5-68x8-4fgq).
func recomputeBatchContentHash(batch *Batch) types.Hash {
	h := sha256.New()
	buf := make([]byte, 8)
	binary.BigEndian.PutUint64(buf, batch.Index)
	h.Write(buf)
	h.Write(batch.PrevStateRoot[:])
	binary.BigEndian.PutUint64(buf, uint64(batch.Timestamp))
	h.Write(buf)
	for _, tx := range batch.Transactions {
		// Content-derived hash, ignoring the stored tx.Hash a tamperer can
		// leave stale or overwrite. ComputeTxContentHash is nil-safe.
		contentHash := ComputeTxContentHash(tx)
		h.Write(contentHash[:])
	}
	var hash types.Hash
	copy(hash[:], h.Sum(nil))
	return hash
}

func (fp *FraudProver) verifyDoubleSpendFraud(proof *FraudProof) error {
	// ROLLUP-003 FIX: Use exact length check (60 bytes needed: 8+20+4+8+20)
	// instead of < 64, which allowed 60-63 byte data with ignored bytes 28-31.
	const requiredProofDataLen = 60
	if len(proof.ProofData) < requiredProofDataLen {
		return ErrFraudProofInvalid
	}

	if fp.batchLookup == nil {
		return ErrFraudProofInvalid
	}

	nonce1 := binary.BigEndian.Uint64(proof.ProofData[0:8])
	var from1 types.Address
	copy(from1[:], proof.ProofData[8:28])

	nonce2 := binary.BigEndian.Uint64(proof.ProofData[32:40])
	var from2 types.Address
	copy(from2[:], proof.ProofData[40:60])

	if nonce1 != nonce2 || from1 != from2 {
		return ErrFraudProofInvalid
	}

	batch, err := fp.batchLookup.GetBatch(proof.BatchIndex)
	if err != nil {
		return ErrFraudProofInvalid
	}

	matchCount := 0
	for _, tx := range batch.Transactions {
		if tx.Nonce == nonce1 && tx.From == from1 {
			matchCount++
		}
	}

	if matchCount < 2 {
		return ErrFraudProofInvalid
	}

	return nil
}

func (fp *FraudProver) GetFraudProof(batchIndex uint64) (*FraudProof, bool) {
	fp.mu.RLock()
	defer fp.mu.RUnlock()
	proof, exists := fp.proofs[batchIndex]
	if !exists || proof == nil {
		return nil, false
	}
	// ROLLUP3-001 FIX: Return a deep copy to prevent callers from modifying
	// the internal proof state via the returned pointer.
	copied := &FraudProof{
		Type:             proof.Type,
		BatchIndex:       proof.BatchIndex,
		Challenger:       proof.Challenger,
		PreStateRoot:     proof.PreStateRoot,
		PostStateRoot:    proof.PostStateRoot,
		Timestamp:        proof.Timestamp,
		ChallengerSig:    append([]byte(nil), proof.ChallengerSig...),
		ChallengerPubKey: append([]byte(nil), proof.ChallengerPubKey...),
		ProofData:        append([]byte(nil), proof.ProofData...),
	}
	if proof.InvalidTx != nil {
		// R7-RP-001 FIX: Deep copy the To pointer, not just copy the pointer
		// value. The original code copied proof.InvalidTx.To directly, so the
		// caller could modify the original proof's To field through the copy.
		var toCopy *types.Address
		if proof.InvalidTx.To != nil {
			toCopy = &types.Address{}
			copy(toCopy[:], proof.InvalidTx.To[:])
		}
		var valueCopy *big.Int
		if proof.InvalidTx.Value != nil {
			valueCopy = new(big.Int).Set(proof.InvalidTx.Value)
		}
		// The copy must hash identically to the stored tx: identity is now the
		// CONTENT hash (see verifyStateTransitionFraud), so every field that
		// encodeTxForHash covers has to be preserved here — including ChainID.
		copied.InvalidTx = &RollupTransaction{
			Nonce:     proof.InvalidTx.Nonce,
			GasPrice:  proof.InvalidTx.GasPrice,
			GasLimit:  proof.InvalidTx.GasLimit,
			To:        toCopy,
			Value:     valueCopy,
			Data:      append([]byte(nil), proof.InvalidTx.Data...),
			From:      proof.InvalidTx.From,
			ChainID:   proof.InvalidTx.ChainID,
			PublicKey: append([]byte(nil), proof.InvalidTx.PublicKey...),
			Signature: append([]byte(nil), proof.InvalidTx.Signature...),
			Hash:      proof.InvalidTx.Hash,
		}
	}
	return copied, true
}

func (fp *FraudProver) HasFraudProof(batchIndex uint64) bool {
	fp.mu.RLock()
	defer fp.mu.RUnlock()
	_, exists := fp.proofs[batchIndex]
	return exists
}
