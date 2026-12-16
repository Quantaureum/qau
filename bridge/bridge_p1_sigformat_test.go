// Quantaureum Node source, version 1.0.0.
// P1 fixes for the audit-remainder follow-up (2026-12-16).
//
// P1-a: bridge message signatures must verify against ALL accepted hash
// formats — V2 (current), the intermediate V1+LP format deployed by the
// PR#48 fleet binary, and the pre-PR#48 plain-V1 format (gated to
// fully-empty bound fields). A V2-only verifier bricks every in-flight
// redemption signed by the deployed PR#48 binary.
//
// P1-b: the SPV verification path must fail closed for messages whose
// accepted signature format binds BlockHash but carry an empty one —
// reorg detection must never be silently skipped for them.
//
// All tests are hermetic: no network access, in-memory adapters only.
package bridge

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/dilithium/mode3"
	"github.com/quantaureum/qau/types"
	"golang.org/x/crypto/sha3"
)

// p1TestMessage returns the shared base message with the PR#48-era in-flight
// shape: non-empty BlockHash/TxHash (parsed from the lock event) and a
// non-zero block height.
func p1TestMessage(id string) *BridgeMessage {
	return &BridgeMessage{
		ID:            id,
		SourceChain:   "ethereum",
		TargetChain:   "quantaureum",
		SourceAddress: "0x1111111111111111111111111111111111111111",
		TargetAddress: "0x2222222222222222222222222222222222222222",
		AssetType:     AssetTypeNative,
		Amount:        "100",
		MessageType:   MessageTypeAssetTransfer,
		Nonce:         1,
		Timestamp:     1_700_000_000,
		BlockNumber:   42,
		BlockHash:     "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		TxHash:        "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
	}
}

// p1Sign returns a Dilithium3 signature over the given 32-byte message hash.
func p1Sign(t *testing.T, priv *mode3.PrivateKey, hash []byte) []byte {
	t.Helper()
	sig := make([]byte, Dilithium3SignatureSize)
	mode3.SignTo(priv, hash, sig)
	return sig
}

// p1Attach attaches the signature and signer public key to the message the
// way the relayer submission path would.
func p1Attach(msg *BridgeMessage, pub *mode3.PublicKey, sig []byte) {
	msg.QuantumSignature = sig
	msg.QuantumPublicKey = pub.Bytes()
}

// p1NewAdapter builds an ExternalChainAdapter whose trusted relayer key is
// the given public key, so signatures made by priv verify. When withSPV is
// true, a (non-strict, no-syncer) header verifier is attached so the SPV
// block in VerifyMessage is active without any network dependency.
func p1NewAdapter(t *testing.T, pub *mode3.PublicKey, withSPV bool) *ExternalChainAdapter {
	t.Helper()
	adapter := NewExternalChainAdapter("ethereum", "http://localhost:8546", "0xBridgeEth", 0, "0xInitializer").(*ExternalChainAdapter)
	if err := adapter.SetGovernanceAddress("0xGovEth", "0xInitializer"); err != nil {
		t.Fatalf("SetGovernanceAddress: %v", err)
	}
	if err := adapter.SetRelayerKeys(pub, nil, testProposalID, "0xGovEth"); err != nil {
		t.Fatalf("SetRelayerKeys: %v", err)
	}
	if withSPV {
		adapter.SetHeaderVerifier(NewBridgeHeaderVerifier())
	}
	return adapter
}

// p1VerifyErr runs VerifyMessage and returns its error (nil on success).
func p1VerifyErr(t *testing.T, adapter *ExternalChainAdapter, msg *BridgeMessage) error {
	t.Helper()
	valid, err := adapter.VerifyMessage(context.Background(), msg)
	if valid && err == nil {
		return nil
	}
	if valid {
		t.Fatalf("VerifyMessage returned valid=true with error %v", err)
	}
	if err == nil {
		t.Fatal("VerifyMessage returned valid=false without an error")
	}
	return err
}

// TestP1A_V2SignatureVerifies: a message signed under the current V2 format
// (the format SubmitMessage/SignMessage produce) verifies.
func TestP1A_V2SignatureVerifies(t *testing.T) {
	pub, priv, err := mode3.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("mode3.GenerateKey: %v", err)
	}
	msg := p1TestMessage("p1a-v2")
	sig := p1Sign(t, priv, computeMessageHash(msg))

	gotFormat, ok := verifyBridgeMessageSignature(pub, sig, msg)
	if !ok || gotFormat != hashFormatV2 {
		t.Fatalf("V2-signed message must verify as hashFormatV2, got format=%d ok=%v", gotFormat, ok)
	}

	// Adapter-level: verification passes signature stage and proceeds to the
	// (mandatory) Merkle proof stage.
	p1Attach(msg, pub, sig)
	err = p1VerifyErr(t, p1NewAdapter(t, pub, false), msg)
	if err == nil || !strings.Contains(err.Error(), "Merkle proof is required") {
		t.Fatalf("V2 signature should pass verification and fail only at the Merkle proof stage, got: %v", err)
	}
}

// TestP1A_LegacyV1SignatureVerifies: a genuine pre-PR#48 message (both bound
// fields empty) signed under the plain V1 hash still verifies. This is the
// pre-audit format compatibility the V1 fallback exists for.
func TestP1A_LegacyV1SignatureVerifies(t *testing.T) {
	pub, priv, err := mode3.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("mode3.GenerateKey: %v", err)
	}
	msg := p1TestMessage("p1a-v1")
	msg.BlockHash = ""
	msg.TxHash = ""
	msg.BlockNumber = 0
	sig := p1Sign(t, priv, computeLegacyMessageHash(msg))

	gotFormat, ok := verifyBridgeMessageSignature(pub, sig, msg)
	if !ok || gotFormat != hashFormatV1Legacy {
		t.Fatalf("plain-V1-signed (empty fields) message must verify as hashFormatV1Legacy, got format=%d ok=%v", gotFormat, ok)
	}

	// Adapter-level: the legacy message passes the signature stage (Merkle
	// proof is the next gate; no fail-closed SPV rejection applies because
	// the plain-V1 format does not bind BlockHash).
	p1Attach(msg, pub, sig)
	err = p1VerifyErr(t, p1NewAdapter(t, pub, true), msg)
	if err == nil || !strings.Contains(err.Error(), "Merkle proof is required") {
		t.Fatalf("legacy V1 message should pass signature/SPV stages and fail only at the Merkle proof stage, got: %v", err)
	}
}

// TestP1A_IntermediateV1LPSignatureVerifies is THE regression that matters
// for the in-flight brick: a message signed by the deployed PR#48 binary
// (V1 domain + BlockHash/TxHash length-prefixed binding) verifies after the
// V2 upgrade.
func TestP1A_IntermediateV1LPSignatureVerifies(t *testing.T) {
	pub, priv, err := mode3.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("mode3.GenerateKey: %v", err)
	}
	msg := p1TestMessage("p1a-v1lp")
	sig := p1Sign(t, priv, computeIntermediateMessageHash(msg))

	gotFormat, ok := verifyBridgeMessageSignature(pub, sig, msg)
	if !ok || gotFormat != hashFormatV1Bound {
		t.Fatalf("PR#48-era V1+LP signature must verify as hashFormatV1Bound (in-flight compatibility), got format=%d ok=%v", gotFormat, ok)
	}

	// Adapter-level: the in-flight claim passes the signature stage.
	p1Attach(msg, pub, sig)
	err = p1VerifyErr(t, p1NewAdapter(t, pub, false), msg)
	if err == nil || !strings.Contains(err.Error(), "Merkle proof is required") {
		t.Fatalf("intermediate-format signature should pass verification and fail only at the Merkle proof stage, got: %v", err)
	}
}

// TestP1A_StrippedIntermediateDoesNotVerifyPlainV1: an attacker who strips
// BlockHash/TxHash from an intermediate-format (V1+LP) message must NOT gain
// a verifiable plain-V1 message. The plain-V1 digest does not cover the
// bound fields, so the stripped message's V1 digest equals the original's —
// the only thing standing between the attacker and acceptance is that the
// signature was made over the V1+LP digest (a different 32-byte value). The
// empty-field gate plus the signature binding together keep the fallback
// non-replayable.
func TestP1A_StrippedIntermediateDoesNotVerifyPlainV1(t *testing.T) {
	pub, priv, err := mode3.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("mode3.GenerateKey: %v", err)
	}
	original := p1TestMessage("p1a-strip")
	sig := p1Sign(t, priv, computeIntermediateMessageHash(original))

	// Sanity: plain V1 genuinely does not distinguish the stripped message
	// from the original — which is exactly why acceptance is signature-bound.
	stripped := *original
	stripped.BlockHash = ""
	stripped.TxHash = ""
	if !equalHashes(computeLegacyMessageHash(&stripped), computeLegacyMessageHash(original)) {
		t.Fatal("precondition: plain V1 hash must ignore BlockHash/TxHash (unbound format)")
	}

	// The V1+LP signature must not verify the stripped message under ANY
	// accepted format.
	gotFormat, ok := verifyBridgeMessageSignature(pub, sig, &stripped)
	if ok {
		t.Fatalf("stripped intermediate-format message must NOT verify (attacker stripped bound fields), got format=%d", gotFormat)
	}

	// And it must not verify the ORIGINAL message under plain V1 either —
	// the signature covers the V1+LP digest, not the V1 digest.
	if _, ok := verifyBridgeMessageSignature(pub, sig, original); !ok {
		t.Fatal("precondition: the V1+LP signature verifies the original message")
	}
	// Direct cross-format assertion: a V1+LP signature fails plain-V1
	// verification even when the empty-field gate is bypassed by hand.
	if mode3.Verify(pub, computeLegacyMessageHash(original), sig) {
		t.Fatal("V1+LP signature must fail plain-V1 verification (different digest)")
	}

	// Adapter-level: the stripped message is rejected at signature
	// verification, not at a later stage.
	p1Attach(&stripped, pub, sig)
	err = p1VerifyErr(t, p1NewAdapter(t, pub, false), &stripped)
	if err == nil || !strings.Contains(err.Error(), "Dilithium3 signature verification failed") {
		t.Fatalf("stripped message must be rejected at signature verification, got: %v", err)
	}
}

// TestP1B_EmptyBlockHashFailClosed: a message whose signature verified under
// a BlockHash-BINDING format (here: the intermediate V1+LP format) but which
// carries an empty BlockHash must be REJECTED when the SPV verifier is
// configured — in non-strict mode too, where the legacy code path would
// otherwise silently skip reorg verification.
func TestP1B_EmptyBlockHashFailClosed(t *testing.T) {
	pub, priv, err := mode3.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("mode3.GenerateKey: %v", err)
	}
	// A PR#48-era message genuinely signed with an empty BlockHash: the
	// signature is valid, but there is no block hash for the SPV path to
	// verify against.
	msg := p1TestMessage("p1b-empty-blockhash")
	msg.BlockHash = ""
	sig := p1Sign(t, priv, computeIntermediateMessageHash(msg))

	if gotFormat, ok := verifyBridgeMessageSignature(pub, sig, msg); !ok || gotFormat != hashFormatV1Bound {
		t.Fatalf("precondition: message should verify as hashFormatV1Bound, got format=%d ok=%v", gotFormat, ok)
	}

	p1Attach(msg, pub, sig)
	err = p1VerifyErr(t, p1NewAdapter(t, pub, true), msg)
	if err == nil || !strings.Contains(err.Error(), "BlockHash is empty") {
		t.Fatalf("empty-BlockHash message under a BlockHash-binding format must fail closed in the SPV path, got: %v", err)
	}
	if strings.Contains(err.Error(), "Merkle proof") {
		t.Fatal("fail-closed SPV rejection must fire BEFORE the Merkle proof stage")
	}
}

// TestP1A_QuorumIntermediateFormatSurvivesUpgrade: quorum signatures
// collected under the intermediate PR#48-era V1+LP hash still satisfy the
// upgraded quorum check (hasQuorumForAnyAcceptedHash), while the
// plain-V1-hash quorum remains gated to fully-empty-bound-field messages.
func TestP1A_QuorumIntermediateFormatSurvivesUpgrade(t *testing.T) {
	mockVerifier := &mockVerifier{allowAll: true}
	sa, err := NewSignatureAggregator(2, mockVerifier, nil)
	if err != nil {
		t.Fatalf("NewSignatureAggregator: %v", err)
	}

	// In-flight PR#48-era message (non-empty bound fields).
	msg := p1TestMessage("p1a-quorum")

	// Quorum collected by the deployed PR#48 binary under the intermediate
	// V1+LP hash.
	interHash := computeIntermediateMessageHash(msg)
	if err := sa.AddSignature(msg.ID, interHash, types.Address{1}, []byte("sig1")); err != nil {
		t.Fatalf("AddSignature(intermediate): %v", err)
	}
	if err := sa.AddSignature(msg.ID, interHash, types.Address{2}, []byte("sig2")); err != nil {
		t.Fatalf("AddSignature(intermediate): %v", err)
	}

	// Upgraded quorum check: must accept the intermediate-format quorum.
	if !hasQuorumForAnyAcceptedHash(sa, msg) {
		t.Fatal("quorum collected under the intermediate V1+LP format must still validate after the V2 upgrade")
	}

	// A rogue plain-V1-hash quorum must NOT authorize a message that carries
	// block/tx context: the plain-V1 hash is only in the accepted set while
	// both bound fields are empty.
	sa2, err := NewSignatureAggregator(2, mockVerifier, nil)
	if err != nil {
		t.Fatalf("NewSignatureAggregator: %v", err)
	}
	v1Hash := computeLegacyMessageHash(msg)
	if err := sa2.AddSignature(msg.ID, v1Hash, types.Address{1}, []byte("sig1")); err != nil {
		t.Fatalf("AddSignature(v1): %v", err)
	}
	if err := sa2.AddSignature(msg.ID, v1Hash, types.Address{2}, []byte("sig2")); err != nil {
		t.Fatalf("AddSignature(v1): %v", err)
	}
	if hasQuorumForAnyAcceptedHash(sa2, msg) {
		t.Fatal("plain-V1-hash quorum must not authorize a message with non-empty bound fields")
	}

	// Control: a plain-V1-hash quorum DOES validate a genuinely legacy
	// message (both bound fields empty).
	legacy := p1TestMessage("p1a-quorum-legacy")
	legacy.BlockHash = ""
	legacy.TxHash = ""
	sa3, err := NewSignatureAggregator(2, mockVerifier, nil)
	if err != nil {
		t.Fatalf("NewSignatureAggregator: %v", err)
	}
	legacyHash := computeLegacyMessageHash(legacy)
	if err := sa3.AddSignature(legacy.ID, legacyHash, types.Address{1}, []byte("sig1")); err != nil {
		t.Fatalf("AddSignature(legacy): %v", err)
	}
	if err := sa3.AddSignature(legacy.ID, legacyHash, types.Address{2}, []byte("sig2")); err != nil {
		t.Fatalf("AddSignature(legacy): %v", err)
	}
	if !hasQuorumForAnyAcceptedHash(sa3, legacy) {
		t.Fatal("plain-V1-hash quorum must validate a genuinely legacy (both fields empty) message")
	}
}

// TestP1A_AcceptedHashSetGating pins the exact membership of
// acceptedMessageHashes: two formats for a message carrying bound fields,
// three only when both bound fields are empty.
func TestP1A_AcceptedHashSetGating(t *testing.T) {
	bound := p1TestMessage("p1a-set-bound")
	if got := len(acceptedMessageHashes(bound)); got != 2 {
		t.Fatalf("bound-field message must have exactly 2 accepted hashes (V2 + V1+LP), got %d", got)
	}

	empty := p1TestMessage("p1a-set-empty")
	empty.BlockHash = ""
	empty.TxHash = ""
	if got := len(acceptedMessageHashes(empty)); got != 3 {
		t.Fatalf("empty-field message must have exactly 3 accepted hashes (V2 + V1+LP + V1), got %d", got)
	}

	// One-sided stripping (only TxHash emptied) keeps the plain-V1 fallback
	// closed: it is not a genuine pre-PR#48 message shape.
	half := p1TestMessage("p1a-set-half")
	half.TxHash = ""
	if got := len(acceptedMessageHashes(half)); got != 2 {
		t.Fatalf("half-stripped message must have exactly 2 accepted hashes, got %d", got)
	}
}

// equalHashes is a tiny helper for byte-slice digest equality.
func equalHashes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// referencePR48MessageHash is a FROZEN copy of the PR#48-era
// computeMessageHash (bridge/ethereum_adapter.go at merge commit 84cfb19 —
// the algorithm the currently deployed fleet binary signs in-flight claims
// with: "QAU-BRIDGE-MSG-V1" domain, full field set, plus length-prefixed
// BlockHash/TxHash). It exists ONLY as an independent cross-check: its
// digest must stay byte-identical to computeIntermediateMessageHash so
// in-flight claims keep verifying across the V2 upgrade. Do NOT refactor
// or "fix" this function — it is a historical artifact by design; if the
// two drift apart, the intermediate format is broken and in-flight
// redemptions would brick.
func referencePR48MessageHash(msg *BridgeMessage) []byte {
	h := sha3.New256()

	h.Write([]byte("QAU-BRIDGE-MSG-V1"))

	writeFrozenLP := func(data []byte) {
		lenBuf := make([]byte, 4)
		binary.BigEndian.PutUint32(lenBuf, uint32(len(data)))
		h.Write(lenBuf)
		h.Write(data)
	}

	writeFrozenLP([]byte(msg.ID))
	writeFrozenLP([]byte(msg.SourceChain))
	writeFrozenLP([]byte(msg.TargetChain))
	writeFrozenLP([]byte(msg.SourceAddress))
	writeFrozenLP([]byte(msg.TargetAddress))
	writeFrozenLP([]byte(msg.AssetType))
	writeFrozenLP([]byte(msg.AssetID))
	writeFrozenLP([]byte(msg.Amount))
	writeFrozenLP([]byte(msg.TokenID))
	writeFrozenLP(msg.Data)

	nonceBuf := make([]byte, 8)
	binary.BigEndian.PutUint64(nonceBuf, msg.Nonce)
	h.Write(nonceBuf)

	timestampBuf := make([]byte, 8)
	binary.BigEndian.PutUint64(timestampBuf, uint64(msg.Timestamp))
	h.Write(timestampBuf)

	writeFrozenLP([]byte(msg.MessageType))
	writeFrozenLP([]byte(msg.MaxAmount))

	u64Buf := make([]byte, 8)
	binary.BigEndian.PutUint64(u64Buf, msg.SlippageTolerance)
	h.Write(u64Buf)
	binary.BigEndian.PutUint64(u64Buf, msg.Deadline)
	h.Write(u64Buf)
	binary.BigEndian.PutUint64(u64Buf, msg.GasLimit)
	h.Write(u64Buf)
	binary.BigEndian.PutUint64(u64Buf, uint64(msg.Expiration))
	h.Write(u64Buf)
	binary.BigEndian.PutUint64(u64Buf, msg.BlockNumber)
	h.Write(u64Buf)

	writeFrozenLP([]byte(msg.BlockHash))
	writeFrozenLP([]byte(msg.TxHash))

	return h.Sum(nil)
}

// TestP1A_IntermediateHashMatchesPR48FrozenReference closes the last
// verification gap of the P1-a review: the intermediate hash must be
// RUNTIME-identical to the algorithm the deployed PR#48 binary actually
// signs with (frozen independent copy above), and a Dilithium3 signature
// over the frozen-reference digest must verify through the multi-format
// verifier as hashFormatV1Bound. Byte-level code comparison alone cannot
// prove this — the digests must be equal at runtime.
func TestP1A_IntermediateHashMatchesPR48FrozenReference(t *testing.T) {
	pub, priv, err := mode3.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("mode3.GenerateKey: %v", err)
	}
	msg := p1TestMessage("p1a-frozen-ref")
	msg.AssetID = "0xToken"
	msg.TokenID = "0x7"
	msg.Data = []byte{0x01, 0x02}
	msg.MaxAmount = "500"
	msg.SlippageTolerance = 30
	msg.Deadline = 1_800_000_000
	msg.GasLimit = 90_000
	msg.Expiration = 1_900_000_000

	frozen := referencePR48MessageHash(msg)
	intermediate := computeIntermediateMessageHash(msg)
	if !bytes.Equal(frozen, intermediate) {
		t.Fatalf("intermediate hash drifted from the frozen PR#48 reference: frozen=%x intermediate=%x", frozen, intermediate)
	}

	sig := p1Sign(t, priv, frozen)
	gotFormat, ok := verifyBridgeMessageSignature(pub, sig, msg)
	if !ok || gotFormat != hashFormatV1Bound {
		t.Fatalf("signature over frozen PR#48 digest must verify as hashFormatV1Bound, got format=%d ok=%v", gotFormat, ok)
	}
}
