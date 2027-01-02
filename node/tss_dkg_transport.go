// Quantaureum Node source, version 1.0.0.
package node

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/quantaureum/qau/p2p"
	"github.com/quantaureum/qau/wallet/tss/protocol"
	"github.com/quantaureum/qau/wallet/tss/protocol/dilithium3v1"
	"github.com/quantaureum/qau/wallet/tss/qtd"
)

// ============================================================================
// Task 5 — node-layer distributed DKG wiring: P2PDKGTransport
//
// DKGTransport (wallet/tss/dkg_transport.go) abstracts cross-participant
// message exchange for the distributed DKG runner. The node layer provides
// this P2P implementation:
//
//   - SendCommitment broadcasts the Round1 commitment (public data, safe to
//     gossip) as a JSON qtd.Round1CommitmentMessage on
//     p2p.MsgTypeTSSDKGCommitment.
//   - SendShare delivers the Round1 open + Shamir share point-to-point to the
//     recipient participant (private material — NEVER broadcast) as a JSON
//     qtd.Round1OpenMessage on p2p.MsgTypeTSSDKGAck. Delivery resolves the
//     recipient's participant ID to a P2P peer via the injected peer resolver
//     (wired from the validator set by node.go); fail-closed when unmapped.
//   - Incoming messages are routed here from handleTSSMessage via
//     IngestCommitment / IngestShare; WaitCommitments / WaitShares block until
//     all other participants' messages arrive (or the wait timeout expires).
//
// When the TSSDistributedDKG switch is OFF (default), this transport is never
// wired and node behavior is unchanged.
// ============================================================================

// dkgDefaultWaitTimeout bounds WaitCommitments / WaitShares so a stalled
// participant cannot block the DKG driver forever.
const dkgDefaultWaitTimeout = 30 * time.Second

// dkgWaitPollInterval is how often WaitCommitments / WaitShares re-checks
// for newly ingested messages.
const dkgWaitPollInterval = 10 * time.Millisecond

// P2PDKGTransport implements wallet-layer tss.DKGTransport over the P2P
// network. It is created by DKGCoordinator and driven by the TSSManager's
// generateKeySharesDistributed path.
type P2PDKGTransport struct {
	// host is the P2P host used for message delivery. nil disables all
	// outbound sends (tests use nil hosts to verify fail-closed behavior).
	host *p2p.Host

	// participantID is this node's participant ID in the DKG round (1-based).
	participantID int
	// sessionID identifies this DKG session (validated cryptographically by
	// the runner; the transport only uses it for diagnostics/logging).
	sessionID []byte

	// resolvePeer maps a recipient participant ID to its P2P peer ID for
	// point-to-point share delivery. Wired by node.go from the validator set.
	// nil or a missing entry ⇒ fail-closed (shares are private and must
	// never be broadcast).
	resolvePeer func(participantID int) (p2p.PeerID, bool)

	mu          sync.Mutex
	digests     map[int]*qtd.Round1CommitmentMessage
	commitments map[int]*qtd.Round1CommitmentMessage
	shares      map[int]*qtd.Round1OpenMessage
	waitTimeout time.Duration
}

// NewP2PDKGTransport constructs a P2P DKG transport for the given host,
// participant ID and session. host may be nil (outbound sends then fail
// closed with a clear error — used by tests and to surface mis-wiring).
func NewP2PDKGTransport(host *p2p.Host, participantID int, sessionID []byte) *P2PDKGTransport {
	return &P2PDKGTransport{
		host:          host,
		participantID: participantID,
		sessionID:     append([]byte(nil), sessionID...),
		digests:       make(map[int]*qtd.Round1CommitmentMessage),
		commitments:   make(map[int]*qtd.Round1CommitmentMessage),
		shares:        make(map[int]*qtd.Round1OpenMessage),
		waitTimeout:   dkgDefaultWaitTimeout,
	}
}

// ParticipantID returns this participant's ID in the DKG round (1..total).
func (t *P2PDKGTransport) ParticipantID() int { return t.participantID }

// SessionID returns the DKG session ID this transport is bound to. Used by the
// node handlers (TSS-R7-11) to reject inbound DKG messages stamped with a
// different session (i.e. from another round window), preventing cross-round
// contamination of the commitment/share buffers.
func (t *P2PDKGTransport) SessionID() []byte { return t.sessionID }

// SetPeerResolver installs the participantID → P2P PeerID resolver used for
// point-to-point share delivery. Wired by the node layer from the validator
// set (validator index +1 = participant ID). Without it, SendShare fails
// closed rather than leaking private shares over broadcast.
func (t *P2PDKGTransport) SetPeerResolver(resolve func(participantID int) (p2p.PeerID, bool)) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.resolvePeer = resolve
}

// SetWaitTimeout overrides the per-round wait bound used by WaitCommitments /
// WaitShares. The node layer sizes it from the round window so slow
// post-quantum verification on a loaded validator does not abandon a round
// that is still converging.
func (t *P2PDKGTransport) SetWaitTimeout(d time.Duration) {
	if d <= 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.waitTimeout = d
}

func (t *P2PDKGTransport) currentWaitTimeout() time.Duration {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.waitTimeout
}

// errTDilithium3DKGForeignSession marks an envelope whose session digest,
// generation, or committee version does not match the installed inbox's
// session. During committee transitions members run attempts at different
// wall-clock offsets, so foreign-session traffic is routine (and heavily
// re-broadcast under WAN-loss hardening); callers should log it at debug
// level, not info.
var errTDilithium3DKGForeignSession = errors.New("Dilithium3 DKG envelope belongs to another session")

func validateTDilithium3DKGInbound(messageType uint8, encoded []byte, session dilithium3v1.DKGSession, recipientPosition *uint8, verifier dilithium3v1.DKGIdentityVerifier) (protocol.ThresholdEnvelope, error) {
	if messageType == p2p.MsgTypeTDilithium3DKGActivation || verifier == nil {
		return protocol.ThresholdEnvelope{}, fmt.Errorf("Dilithium3 DKG inbound requires an identity verifier")
	}
	envelope, err := validateTDilithium3DKGStructure(messageType, encoded, session, recipientPosition)
	if err != nil {
		return protocol.ThresholdEnvelope{}, err
	}
	if len(envelope.IdentitySignature) != protocol.Dilithium3V1Profile().Algorithm.SignatureSize() {
		return protocol.ThresholdEnvelope{}, fmt.Errorf("Dilithium3 DKG identity signature has invalid size")
	}
	signingBytes, err := envelope.IdentitySigningBytes()
	if err != nil || !verifier(envelope.SenderID, signingBytes, envelope.IdentitySignature) {
		return protocol.ThresholdEnvelope{}, fmt.Errorf("Dilithium3 DKG sender identity verification failed")
	}
	return envelope, nil
}

func validateTDilithium3DKGStructure(messageType uint8, encoded []byte, session dilithium3v1.DKGSession, recipientPosition *uint8) (protocol.ThresholdEnvelope, error) {
	if err := session.Validate(); err != nil {
		return protocol.ThresholdEnvelope{}, err
	}
	if err := p2p.ValidateTDilithium3DKGEnvelope(messageType, encoded); err != nil {
		return protocol.ThresholdEnvelope{}, err
	}
	envelope, err := protocol.DecodeEnvelope(encoded)
	if err != nil {
		return protocol.ThresholdEnvelope{}, err
	}
	sessionDigest, err := session.Digest()
	if err != nil {
		return protocol.ThresholdEnvelope{}, err
	}
	committeeDigest, err := session.Committee.CanonicalDigest()
	if err != nil {
		return protocol.ThresholdEnvelope{}, err
	}
	if envelope.SessionID != sessionDigest || envelope.KeyGeneration != session.KeyGeneration || envelope.CommitteeVersion != session.Committee.Version {
		return protocol.ThresholdEnvelope{}, errTDilithium3DKGForeignSession
	}
	senderPosition, ok := tdilithium3DKGCommitteePosition(session.Committee, envelope.SenderID)
	if !ok {
		return protocol.ThresholdEnvelope{}, fmt.Errorf("Dilithium3 DKG sender is outside committee")
	}
	switch messageType {
	case p2p.MsgTypeTDilithium3DKGRandomness, p2p.MsgTypeTDilithium3DKGRandomnessCommitment:
		if recipientPosition != nil {
			return protocol.ThresholdEnvelope{}, fmt.Errorf("public Dilithium3 DKG message has private recipient context")
		}
	case p2p.MsgTypeTDilithium3DKGGroupSeed:
		message, err := dilithium3v1.UnmarshalGroupSeedMessage(envelope.Payload)
		if err != nil {
			return protocol.ThresholdEnvelope{}, err
		}
		if message.CommitteeDigest != committeeDigest || senderPosition != message.LeaderPosition || recipientPosition == nil || *recipientPosition >= uint8(len(session.Committee.Participants)) || message.RecipientPosition != *recipientPosition {
			return protocol.ThresholdEnvelope{}, fmt.Errorf("Dilithium3 DKG private seed identity mismatch")
		}
	case p2p.MsgTypeTDilithium3DKGAcknowledgement:
		acknowledgement, err := dilithium3v1.UnmarshalContributionAcknowledgement(envelope.Payload)
		if err != nil {
			return protocol.ThresholdEnvelope{}, err
		}
		if acknowledgement.CommitteeDigest != committeeDigest || senderPosition != acknowledgement.ParticipantPosition || recipientPosition != nil {
			return protocol.ThresholdEnvelope{}, fmt.Errorf("Dilithium3 DKG acknowledgement identity mismatch")
		}
	case p2p.MsgTypeTDilithium3DKGComplaint:
		complaint, err := dilithium3v1.UnmarshalComplaint(envelope.Payload)
		if err != nil {
			return protocol.ThresholdEnvelope{}, err
		}
		if complaint.CommitteeDigest != committeeDigest || senderPosition != complaint.ComplainantPosition || recipientPosition != nil {
			return protocol.ThresholdEnvelope{}, fmt.Errorf("Dilithium3 DKG complaint identity mismatch")
		}
	case p2p.MsgTypeTDilithium3DKGContribution:
		contribution, err := dilithium3v1.UnmarshalPublicContribution(envelope.Payload)
		if err != nil {
			return protocol.ThresholdEnvelope{}, err
		}
		if senderPosition != contribution.DealerPosition || recipientPosition != nil {
			return protocol.ThresholdEnvelope{}, fmt.Errorf("Dilithium3 DKG contribution identity mismatch")
		}
	case p2p.MsgTypeTDilithium3DKGActivation:
		if recipientPosition != nil {
			return protocol.ThresholdEnvelope{}, fmt.Errorf("Dilithium3 DKG activation cannot have a private recipient")
		}
	case p2p.MsgTypeTDilithium3ReshareDelta:
		message, err := dilithium3v1.UnmarshalReshareDeltaWire(envelope.Payload)
		if err != nil {
			return protocol.ThresholdEnvelope{}, err
		}
		if message.CommitteeDigest != committeeDigest || senderPosition != message.AnchorPosition ||
			recipientPosition == nil || *recipientPosition >= uint8(len(session.Committee.Participants)) ||
			message.RecipientPosition != *recipientPosition {
			localRecipient := uint8(255)
			if recipientPosition != nil {
				localRecipient = *recipientPosition
			}
			return protocol.ThresholdEnvelope{}, fmt.Errorf("Dilithium3 v1 reshare delta identity mismatch (digestEq=%v senderPos=%d anchorPos=%d wireRecipient=%d localRecipient=%d)",
				message.CommitteeDigest == committeeDigest, senderPosition, message.AnchorPosition, message.RecipientPosition, localRecipient)
		}
	default:
		return protocol.ThresholdEnvelope{}, fmt.Errorf("unsupported Dilithium3 DKG message type %d", messageType)
	}
	return envelope, nil
}

func tdilithium3DKGCommitteePosition(committee protocol.CommitteeID, participantID uint32) (uint8, bool) {
	for position, candidate := range committee.Participants {
		if candidate == participantID {
			return uint8(position), true
		}
	}
	return 0, false
}

// SendCommitment broadcasts the Round1 commitment to all participants.
// Commitments are public (lattice-hard to invert), so gossip is safe and
// avoids needing a full peer map for every participant.
func (t *P2PDKGTransport) SendCommitment(peerID int, msg *qtd.Round1CommitmentMessage) error {
	if t.host == nil {
		return fmt.Errorf("p2p dkg transport: no P2P host wired; cannot send commitment to participant %d", peerID)
	}
	data, err := marshalDKGEnvelope(t.sessionID, msg)
	if err != nil {
		return fmt.Errorf("p2p dkg transport: marshal commitment: %w", err)
	}
	if err := t.host.BroadcastTSS(p2p.MsgTypeTSSDKGCommitment, data); err != nil {
		return fmt.Errorf("p2p dkg transport: broadcast commitment: %w", err)
	}
	return nil
}

// SendCommitDigest broadcasts the commit-phase digest over the same DKG
// commitment message type; the payload carries DigestOnly=true so the
// receiver routes it into the digest buffer instead of the commitment buffer.
func (t *P2PDKGTransport) SendCommitDigest(peerID int, msg *qtd.Round1CommitmentMessage) error {
	if t.host == nil {
		return fmt.Errorf("p2p dkg transport: no P2P host wired; cannot send commit digest to participant %d", peerID)
	}
	data, err := marshalDKGEnvelope(t.sessionID, msg)
	if err != nil {
		return fmt.Errorf("p2p dkg transport: marshal commit digest: %w", err)
	}
	if err := t.host.BroadcastTSS(p2p.MsgTypeTSSDKGCommitment, data); err != nil {
		return fmt.Errorf("p2p dkg transport: broadcast commit digest: %w", err)
	}
	return nil
}

// SendShare delivers the Round1 open + Shamir share point-to-point to the
// recipient participant. Shares are private key material — they MUST NOT be
// broadcast. The recipient is resolved to a P2P peer via SetPeerResolver and
// delivered with SendTSSToPeer (encrypted transport).
func (t *P2PDKGTransport) SendShare(peerID int, msg *qtd.Round1OpenMessage) error {
	if t.host == nil {
		return fmt.Errorf("p2p dkg transport: no P2P host wired; cannot send share to participant %d", peerID)
	}
	t.mu.Lock()
	resolve := t.resolvePeer
	t.mu.Unlock()
	if resolve == nil {
		return fmt.Errorf("p2p dkg transport: no peer resolver wired; refusing to deliver private share for participant %d", peerID)
	}
	peer, ok := resolve(peerID)
	if !ok {
		return fmt.Errorf("p2p dkg transport: no P2P peer mapping for participant %d; refusing to deliver private share", peerID)
	}
	data, err := marshalDKGEnvelope(t.sessionID, msg)
	if err != nil {
		return fmt.Errorf("p2p dkg transport: marshal share: %w", err)
	}
	if err := t.host.SendTSSToPeer(peer, p2p.MsgTypeTSSDKGAck, data); err != nil {
		return fmt.Errorf("p2p dkg transport: send share to participant %d: %w", peerID, err)
	}
	return nil
}

// IngestCommitment records an incoming Round1 commitment from another
// participant. Called by the node's handleTSSMessage routing path.
func (t *P2PDKGTransport) IngestCommitment(msg *qtd.Round1CommitmentMessage) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if msg == nil || msg.ParticipantID <= 0 {
		return
	}
	if msg.DigestOnly {
		t.digests[msg.ParticipantID] = msg
		return
	}
	t.commitments[msg.ParticipantID] = msg
}

// IngestShare records an incoming Round1 open + share from another
// participant. Called by the node's handleTSSMessage routing path.
func (t *P2PDKGTransport) IngestShare(msg *qtd.Round1OpenMessage) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if msg == nil || msg.ParticipantID <= 0 {
		return
	}
	t.shares[msg.ParticipantID] = msg
}

// WaitCommitments blocks until the total-1 commitments from the other
// participants have been ingested (excluding this participant's own ID), until
// the wait timeout expires, or until ctx is canceled. Returns a map keyed by
// participant ID.
func (t *P2PDKGTransport) WaitCommitments(ctx context.Context, total int) (map[int]*qtd.Round1CommitmentMessage, error) {
	return t.waitCommitments(ctx, total, t.currentWaitTimeout())
}

// WaitShares blocks until the total-1 open+share messages from the other
// participants have been ingested (excluding this participant's own ID), until
// the wait timeout expires, or until ctx is canceled. Returns a map keyed by
// participant ID.
func (t *P2PDKGTransport) WaitShares(ctx context.Context, total int) (map[int]*qtd.Round1OpenMessage, error) {
	return t.waitShares(ctx, total, t.currentWaitTimeout())
}

// WaitCommitDigests blocks until the total-1 commit digests from other
// participants arrive, the wait timeout expires, or ctx is canceled.
func (t *P2PDKGTransport) WaitCommitDigests(ctx context.Context, total int) (map[int]*qtd.Round1CommitmentMessage, error) {
	timeout := t.currentWaitTimeout()
	deadline := time.Now().Add(timeout)
	for {
		t.mu.Lock()
		others := 0
		for pid := range t.digests {
			if pid != t.participantID {
				others++
			}
		}
		if others >= total-1 {
			out := make(map[int]*qtd.Round1CommitmentMessage, total-1)
			for pid, m := range t.digests {
				if pid != t.participantID {
					out[pid] = m
				}
			}
			t.mu.Unlock()
			return out, nil
		}
		t.mu.Unlock()
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("p2p dkg transport: commit digest wait canceled (have %d/%d): %w", others, total-1, err)
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("p2p dkg transport: timed out waiting for %d commit digests (have %d)", total-1, others)
		}
		select {
		case <-ctx.Done():
		case <-time.After(dkgWaitPollInterval):
		}
	}
}

func (t *P2PDKGTransport) waitCommitments(ctx context.Context, total int, timeout time.Duration) (map[int]*qtd.Round1CommitmentMessage, error) {
	deadline := time.Now().Add(timeout)
	for {
		t.mu.Lock()
		others := 0
		for pid := range t.commitments {
			if pid != t.participantID {
				others++
			}
		}
		if others >= total-1 {
			out := make(map[int]*qtd.Round1CommitmentMessage, total-1)
			for pid, m := range t.commitments {
				if pid != t.participantID {
					out[pid] = m
				}
			}
			t.mu.Unlock()
			return out, nil
		}
		t.mu.Unlock()
		// TSS-R7-12: honor ctx cancellation (per-attempt round-window deadline)
		// so an abandoned round unwinds promptly and releases the manager lock.
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("p2p dkg transport: commitments wait canceled (have %d/%d): %w", others, total-1, err)
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("p2p dkg transport: timed out waiting for %d commitments (have %d)", total-1, others)
		}
		select {
		case <-ctx.Done():
		case <-time.After(dkgWaitPollInterval):
		}
	}
}

func (t *P2PDKGTransport) waitShares(ctx context.Context, total int, timeout time.Duration) (map[int]*qtd.Round1OpenMessage, error) {
	deadline := time.Now().Add(timeout)
	for {
		t.mu.Lock()
		others := 0
		for pid := range t.shares {
			if pid != t.participantID {
				others++
			}
		}
		if others >= total-1 {
			out := make(map[int]*qtd.Round1OpenMessage, total-1)
			for pid, m := range t.shares {
				if pid != t.participantID {
					out[pid] = m
				}
			}
			t.mu.Unlock()
			return out, nil
		}
		t.mu.Unlock()
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("p2p dkg transport: shares wait canceled (have %d/%d): %w", others, total-1, err)
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("p2p dkg transport: timed out waiting for %d shares (have %d)", total-1, others)
		}
		select {
		case <-ctx.Done():
		case <-time.After(dkgWaitPollInterval):
		}
	}
}

// dkgWireEnvelope wraps a DKG round message with the sessionID it belongs to.
// TSS-R7-11 (2026-09): the raw qtd Round1 structs carry only a ParticipantID,
// no round/session binding. When a node retries in a later round window, a
// commitment/share from a DIFFERENT attempt (same ParticipantID) would be
// ingested and fail VSS ("share does not match commitment set"), or a stale
// message would poison a fresh coordinator. Stamping the sessionID on the wire
// and rejecting mismatches at ingest makes each round window self-contained.
type dkgWireEnvelope struct {
	SessionID []byte          `json:"s"`
	Payload   json.RawMessage `json:"p"`
}

// marshalDKGEnvelope wraps a marshaled DKG message with its sessionID.
func marshalDKGEnvelope(sessionID []byte, msg any) ([]byte, error) {
	inner, err := json.Marshal(msg)
	if err != nil {
		return nil, err
	}
	return json.Marshal(dkgWireEnvelope{SessionID: sessionID, Payload: inner})
}

// decodeDKGCommitmentPayload parses a qtd.Round1CommitmentMessage from a
// received p2p.MsgTypeTSSDKGCommitment payload. It also returns the sessionID
// stamped on the wire envelope (TSS-R7-11) so the handler can reject messages
// from a different DKG round window.
func decodeDKGCommitmentPayload(payload []byte) (*qtd.Round1CommitmentMessage, []byte, error) {
	if len(payload) == 0 {
		return nil, nil, errors.New("empty DKG commitment payload")
	}
	var env dkgWireEnvelope
	if err := json.Unmarshal(payload, &env); err != nil {
		return nil, nil, fmt.Errorf("decode DKG commitment envelope: %w", err)
	}
	var msg qtd.Round1CommitmentMessage
	if err := json.Unmarshal(env.Payload, &msg); err != nil {
		return nil, nil, fmt.Errorf("decode DKG commitment: %w", err)
	}
	return &msg, env.SessionID, nil
}

// decodeDKGSharePayload parses a qtd.Round1OpenMessage from a received
// p2p.MsgTypeTSSDKGAck payload. It also returns the sessionID stamped on the
// wire envelope (TSS-R7-11).
func decodeDKGSharePayload(payload []byte) (*qtd.Round1OpenMessage, []byte, error) {
	if len(payload) == 0 {
		return nil, nil, errors.New("empty DKG share payload")
	}
	var env dkgWireEnvelope
	if err := json.Unmarshal(payload, &env); err != nil {
		return nil, nil, fmt.Errorf("decode DKG share envelope: %w", err)
	}
	var msg qtd.Round1OpenMessage
	if err := json.Unmarshal(env.Payload, &msg); err != nil {
		return nil, nil, fmt.Errorf("decode DKG share: %w", err)
	}
	return &msg, env.SessionID, nil
}
