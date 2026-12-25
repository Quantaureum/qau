// Quantaureum Node source, version 1.0.0.
package node

// R77 ceremony: the same-key remove rotation for the Dilithium3 v1 CNF-RSS
// committee (design 2026-10-02, sections 4 and 6). When the epoch roster's
// committee equals the active share's committee minus one member, this path
// rotates the local share in place: no group rounds, only the fold deltas
// the anchor owes the other members of each target group, then the
// acknowledgement-based activation exchange. Any failure fails closed to
// the caller, which runs the ordinary fresh-key ceremony instead.

import (
	"context"
	"crypto/sha3"
	"errors"
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/quantaureum/qau/consensus"
	"github.com/quantaureum/qau/p2p"
	"github.com/quantaureum/qau/types"
	"github.com/quantaureum/qau/wallet/tss"
	"github.com/quantaureum/qau/wallet/tss/protocol"
	"github.com/quantaureum/qau/wallet/tss/protocol/dilithium3v1"
)

// tdilithium3ReshareRoundTimeout bounds the delta-delivery window. It is a
// single bounded round matching the DKG group-round timeout, env-tunable
// (QAU_RESHARE_ROUND_TIMEOUT_MS) so WAN-condition testing can scale it
// without a rebuild.
var tdilithium3ReshareRoundTimeout = 30 * time.Second

func init() {
	if v := os.Getenv("QAU_RESHARE_ROUND_TIMEOUT_MS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			tdilithium3ReshareRoundTimeout = time.Duration(n) * time.Millisecond
		}
	}
}

var (
	// errTDilithium3ReshareNotApplicable marks committee pairs that are not a
	// valid one-member remove rotation; the caller runs the ordinary
	// fresh-key ceremony instead.
	errTDilithium3ReshareNotApplicable = errors.New("Dilithium3 v1 reshare rotation not applicable")
	// errTDilithium3ReshareTimeout is returned when fold deltas do not all
	// arrive inside the delivery window.
	errTDilithium3ReshareTimeout = errors.New("Dilithium3 v1 reshare rotation timed out waiting for fold deltas")
)

// reshare-delta retention holds inbound delta envelopes that arrive while no
// ceremony inbox is installed (committee members enter the rotation at
// different block heights). The envelope's own signed session digest keys
// retention, so a stale session can never satisfy a future inbox.

// retainTDilithium3ReshareDelta stores one inbound reshare delta that no
// admissible inbox consumed, keyed by the envelope's payload digest.
func (n *Node) retainTDilithium3ReshareDelta(msg p2p.PeerMessage) {
	if n == nil {
		return
	}
	n.tdilithium3ResharePendingMu.Lock()
	defer n.tdilithium3ResharePendingMu.Unlock()
	if n.tdilithium3ResharePending == nil {
		n.tdilithium3ResharePending = make(map[[32]byte]p2p.PeerMessage)
	}
	key := sha3.Sum256(append([]byte{msg.Type}, msg.Payload...))
	if _, exists := n.tdilithium3ResharePending[key]; exists {
		return
	}
	nodeLog.Warn("Dilithium3 v1 reshare delta retained (no admissible inbox), peer=%s: %s",
		msg.From, pendingTDilithium3ReshareDeltaDiag(msg.Payload))
	if len(n.tdilithium3ResharePending) >= 256 {
		nodeLog.Warn("Dilithium3 v1 reshare delta retention full; dropping the oldest delta is not safe, refusing new delta")
		return
	}
	n.tdilithium3ResharePending[key] = p2p.PeerMessage{From: msg.From, Type: msg.Type, Payload: append([]byte(nil), msg.Payload...)}
}

// pendingTDilithium3ReshareSessions returns the retained envelope session
// digest of a raw payload, or false if the packet does not parse.
func pendingTDilithium3ReshareSession(payload []byte) ([32]byte, bool) {
	envelope, err := protocol.DecodeEnvelope(payload)
	if err != nil {
		return [32]byte{}, false
	}
	wire, err := dilithium3v1.UnmarshalReshareDeltaWire(envelope.Payload)
	if err != nil {
		return [32]byte{}, false
	}
	return wire.SessionDigest, true
}

// pendingTDilithium3ReshareDeltaDiag renders one retained envelope as a short
// diagnostic string for retention logging. Best effort: unparsable payloads
// are reported as such rather than failing the retain.
func pendingTDilithium3ReshareDeltaDiag(payload []byte) string {
	envelope, err := protocol.DecodeEnvelope(payload)
	if err != nil {
		return "unparsable envelope: " + err.Error()
	}
	wire, err := dilithium3v1.UnmarshalReshareDeltaWire(envelope.Payload)
	if err != nil {
		return "unparsable delta wire: " + err.Error()
	}
	return fmt.Sprintf("session=%x anchor=%d recipient=%d target=%06b kind=%d",
		wire.SessionDigest[:4], wire.AnchorPosition, wire.RecipientPosition,
		uint16(wire.TargetGroup), wire.Kind)
}

// replayTDilithium3ReshareDeltas feeds every retained reshare delta matching
// the session digest back through the installed inbox (identity checks and
// replay dedup run inside accept).
func (inbox *tdilithium3DKGInbox) replayTDilithium3ReshareDeltas(n *Node, sessionDigest [32]byte) {
	if inbox == nil || n == nil {
		return
	}
	n.tdilithium3ResharePendingMu.Lock()
	msgs := make([]p2p.PeerMessage, 0, len(n.tdilithium3ResharePending))
	for key, msg := range n.tdilithium3ResharePending {
		if digest, ok := pendingTDilithium3ReshareSession(msg.Payload); ok && digest == sessionDigest {
			msgs = append(msgs, msg)
			delete(n.tdilithium3ResharePending, key)
		}
	}
	n.tdilithium3ResharePendingMu.Unlock()
	if len(msgs) > 0 {
		nodeLog.Info("Dilithium3 v1 reshare rotation: replaying %d retained fold delta(s) into session %x", len(msgs), sessionDigest[:8])
	}
	for _, msg := range msgs {
		if err := inbox.accept(msg); err != nil {
			nodeLog.Debug("reshare fold delta replay rejected: %v", err)
		}
	}
}

// tdilithium3ReshareRemoveConfig carries the ceremony's explicit inputs so
// the in-process choreography tests drive exactly the production path.
type tdilithium3ReshareRemoveConfig struct {
	Session          dilithium3v1.DKGSession           // reshare-shaped; NEW committee
	Position         uint8                             // this node's position in the NEW committee
	RosterEpoch      uint64                            // roster epoch the session is anchored on
	OldShare         *dilithium3v1.LocalShare          // active share of the previous committee
	Plan             *dilithium3v1.ReshareRotationPlan // address-derived plan from the probe; nil recomputes by committees
	Store            *thresholdShareStore              // candidate + activation persistence
	Password         []byte                            // share-store password
	PeerForValidator func(types.Address) (p2p.PeerID, bool)
	Sign             func(message []byte) ([]byte, error)
	Broadcast        func(messageType uint8, payload []byte) error
	SendPrivate      func(messageType uint8, recipient uint8, encoded []byte) error
}

// tdilithium3ReshareDeltaEnvelope is one signed fold delta and the only
// new-committee position it may be sent to.
type tdilithium3ReshareDeltaEnvelope struct {
	Recipient uint8
	Target    dilithium3v1.RSSGroupMask
	Encoded   []byte
}

// encodeTDilithium3ReshareDeltas signs every fold delta this member anchors.
// The anchor coordinate on the wire is the sender's new-committee position,
// which the inbox checks against the envelope's committee position.
func encodeTDilithium3ReshareDeltas(
	session dilithium3v1.DKGSession,
	sessionDigest, committeeDigest [32]byte,
	anchorPosition uint8,
	deliveries []tdilithium3ReshareDeltaDelivery,
	sign func([]byte) ([]byte, error),
) ([]tdilithium3ReshareDeltaEnvelope, error) {
	envelopes := make([]tdilithium3ReshareDeltaEnvelope, 0, len(deliveries))
	for _, delivery := range deliveries {
		wire := dilithium3v1.ReshareDeltaWire{
			SessionDigest:     sessionDigest,
			CommitteeDigest:   committeeDigest,
			Kind:              dilithium3v1.ReshareDeltaKindFold,
			SourceGroup:       delivery.Delta.Source,
			TargetGroup:       delivery.Delta.Target,
			AnchorPosition:    anchorPosition,
			RecipientPosition: delivery.RecipientPosition,
			Component:         delivery.Delta.Component,
		}
		payload, err := wire.MarshalBinary()
		if err != nil {
			return nil, err
		}
		encoded, err := encodeTDilithium3DKGSignedEnvelope(session, p2p.MsgTypeTDilithium3ReshareDelta,
			anchorPosition, 1, payload, sign)
		tss.SecureZero(payload)
		if err != nil {
			return nil, err
		}
		envelopes = append(envelopes, tdilithium3ReshareDeltaEnvelope{
			Recipient: delivery.RecipientPosition, Target: delivery.Delta.Target, Encoded: encoded,
		})
	}
	return envelopes, nil
}

// sendTDilithium3ReshareDeltas hands every delta to its recipient alone, over
// that peer's encrypted link, exactly like a DKG private group seed. A fold
// delta carries a complete secret component: broadcast to every connected
// peer, it would let any three members of the new committee rebuild the whole
// key from their own shares plus the leaked components.
//
// Every envelope is attempted: a recipient that cannot be reached right now (a
// dropped link, a full send queue) must not hold back the others, and the
// caller's re-send cadence retries it. The error joins every failed send.
func sendTDilithium3ReshareDeltas(
	envelopes []tdilithium3ReshareDeltaEnvelope,
	sendPrivate func(messageType uint8, recipient uint8, encoded []byte) error,
) error {
	var failures []error
	for _, envelope := range envelopes {
		if err := sendPrivate(p2p.MsgTypeTDilithium3ReshareDelta, envelope.Recipient, envelope.Encoded); err != nil {
			failures = append(failures, fmt.Errorf("reshare delta send to position %d: %w", envelope.Recipient, err))
		}
	}
	return errors.Join(failures...)
}

// tdilithium3ReshareTranscriptDigest binds the old share's transcript to the
// reshare session so two different rotation artifacts never share a store row.
func tdilithium3ReshareTranscriptDigest(session dilithium3v1.DKGSession, oldTranscript [32]byte) ([32]byte, error) {
	sessionDigest, err := session.Digest()
	if err != nil {
		return [32]byte{}, err
	}
	return sha3.Sum256(append(
		[]byte("QAU-TDILITHIUM3-V1-RESHARE-TRANSCRIPT"),
		append(sessionDigest[:], oldTranscript[:]...)...,
	)), nil
}

// runTDilithium3ReshareRemoveCeremony produces the same-key rotated share
// and drives the activation exchange. The caller owns the ceremony mutex.
// Returns the (unchanged) group public key on success.
func (n *Node) runTDilithium3ReshareRemoveCeremony(
	ctx context.Context,
	config tdilithium3ReshareRemoveConfig,
) ([1952]byte, error) {
	var publicKey [1952]byte
	if n == nil || n.config == nil || !experimentalTDilithium3V1EnabledForNetwork(n.config.NetworkID) {
		return publicKey, errTDilithium3ReshareNotApplicable
	}
	if config.OldShare == nil || config.Store == nil || len(config.Password) == 0 ||
		config.Sign == nil || config.Broadcast == nil || config.SendPrivate == nil || config.PeerForValidator == nil {
		return publicKey, fmt.Errorf("%w: malformed rotation config", errTDilithium3ReshareNotApplicable)
	}
	if err := config.Session.Validate(); err != nil {
		return publicKey, err
	}
	// The caller (tryTDilithium3ReshareRemoveRotation) derives the plan by
	// address intersection of the old and new rosters and passes it through:
	// participant ids are renumbered by committee, so committee-based plan
	// reconstruction can disagree across nodes.
	plan := config.Plan
	if plan == nil {
		var planErr error
		plan, planErr = tdilithium3ReshareRotationFor(config.OldShare.Committee, config.Session.Committee)
		if planErr != nil {
			return publicKey, planErr
		}
	}
	if plan == nil || !plan.HasLeaver {
		return publicKey, fmt.Errorf("%w: committee pair is not a remove rotation", errTDilithium3ReshareNotApplicable)
	}
	if config.Position >= uint8(len(config.Session.Committee.Participants)) {
		return publicKey, fmt.Errorf("%w: position %d outside the new committee", errTDilithium3ReshareNotApplicable, config.Position)
	}
	transcriptDigest, err := tdilithium3ReshareTranscriptDigest(config.Session, config.OldShare.TranscriptDigest)
	if err != nil {
		return publicKey, err
	}
	sessionDigest, err := config.Session.Digest()
	if err != nil {
		return publicKey, err
	}
	committeeDigest, err := config.Session.Committee.CanonicalDigest()
	if err != nil {
		return publicKey, err
	}

	// Delivery-window lattice (WAN-chaos hardening): attempts that restart
	// immediately after a failed window drift tens of seconds apart across
	// members, so live delta exchange only lands when the drift happens to
	// overlap. Pin attempt starts to a deterministic lattice derived from
	// chain constants — activation epoch E's attempt k starts at
	// epochStart(E) + k*(window+guard) — so every member's delivery window
	// coincides. Deltas that arrive before the local window opens are caught
	// by the retention path and replayed at inbox install (the wait below runs
	// BEFORE installation on purpose, to keep those arrivals on it).
	if n.genesisBlock != nil && tdilithium3ReshareRoundTimeout > 0 {
		epochStart := time.Unix(n.genesisBlock.Header.Timestamp, 0).Add(
			time.Duration(config.Session.ActivationEpoch) * consensus.EpochDuration)
		step := tdilithium3ReshareRoundTimeout + 30*time.Second
		if now := time.Now(); now.After(epochStart) {
			nextTick := epochStart.Add((now.Sub(epochStart)/step + 1) * step)
			if wait := time.Until(nextTick); wait > 0 {
				nodeLog.Info("Dilithium3 v1 reshare rotation: aligning to delivery lattice (activation epoch %d, wait %s)",
					config.Session.ActivationEpoch, wait.Round(time.Second))
				timer := time.NewTimer(wait)
				select {
				case <-ctx.Done():
					timer.Stop()
					return publicKey, ctx.Err()
				case <-timer.C:
				}
			}
		}
	}

	// The reshare flow reuses the same inbox slot as the fresh-key ceremony:
	// only one ceremony is active at a time behind the caller's mutex.
	inbox, err := n.newTDilithium3DKGInboxFromCapturedEpochRoster(
		config.Session, config.Position, config.RosterEpoch, config.PeerForValidator,
	)
	if err != nil {
		return publicKey, fmt.Errorf("Dilithium3 v1 reshare inbox: %w", err)
	}
	n.installTDilithium3DKGInbox(inbox)
	defer n.installTDilithium3DKGInbox(nil)
	inbox.replayTDilithium3ReshareDeltas(n, sessionDigest)

	runner, err := newTDilithium3ReshareRemoveRunner(plan, config.OldShare, config.Session.Committee, transcriptDigest)
	if err != nil {
		return publicKey, fmt.Errorf("Dilithium3 v1 reshare runner: %w", err)
	}

	// Publish every fold delta this member anchors. The anchor coordinate on
	// the wire is the SENDER's new-committee position (the delivery list
	// contains only this member's own anchor duties), which the inbox checks
	// against the envelope's committee position.
	published, err := encodeTDilithium3ReshareDeltas(
		config.Session, sessionDigest, committeeDigest, config.Position, runner.OutgoingDeltas(), config.Sign,
	)
	if err != nil {
		return publicKey, err
	}
	if err := sendTDilithium3ReshareDeltas(published, config.SendPrivate); err != nil {
		// Not fatal: the re-send cadence below retries every delta, so an
		// unreachable recipient only delays its own delivery.
		nodeLog.Warn("Dilithium3 v1 reshare rotation: initial delta send incomplete, re-sending every second: %v", err)
	}
	for _, envelope := range published {
		nodeLog.Info("reshare delta published: recipient=%d target=%06b", envelope.Recipient, uint16(envelope.Target))
	}
	sent := len(published)
	// Loss hardening (R77 acceptance, WAN-chaos pass): re-send every
	// anchored delta to its recipient on a 1s cadence for the whole delivery window. Members
	// enter their rotation windows at slightly different block heights, so a
	// single-shot publication can land before a peer's window opens (or be
	// lost in transit); receivers dedup identical envelopes idempotently, so
	// the re-sends only ever RESCUE a delta, never double-apply one.
	republishDone := make(chan struct{})
	defer close(republishDone)
	if len(published) > 0 {
		go func() {
			ticker := time.NewTicker(time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-republishDone:
					return
				case <-ctx.Done():
					return
				case <-ticker.C:
					if err := sendTDilithium3ReshareDeltas(published, config.SendPrivate); err != nil {
						nodeLog.Debug("reshare delta re-send failed: %v", err)
					}
				}
			}
		}()
	}
	nodeLog.Info("Dilithium3 v1 reshare rotation: published %d fold delta(s), awaiting %d more (activation epoch %d, session %x, missing: %s)",
		sent, runner.Pending(), config.Session.ActivationEpoch, sessionDigest[:8], runner.PendingDetail())

	// Collect addressed deltas until the runner is complete.
	deadline := time.NewTimer(tdilithium3ReshareRoundTimeout)
	defer deadline.Stop()
	for !runner.Ready() {
		var message tdilithium3DKGVerifiedMessage
		select {
		case <-deadline.C:
			nodeLog.Warn("Dilithium3 v1 reshare rotation: delivery window elapsed, missing deltas (session %x, activation epoch %d): %s",
				sessionDigest[:8], config.Session.ActivationEpoch, runner.PendingDetail())
			return publicKey, errTDilithium3ReshareTimeout
		case <-ctx.Done():
			return publicKey, ctx.Err()
		case next, open := <-inbox.messages:
			if !open {
				return publicKey, fmt.Errorf("reshare inbox closed while deltas are outstanding")
			}
			message = next
		}
		if message.Type != p2p.MsgTypeTDilithium3ReshareDelta {
			continue
		}
		wire, err := dilithium3v1.UnmarshalReshareDeltaWire(message.Payload)
		if err != nil || wire.Kind != dilithium3v1.ReshareDeltaKindFold {
			continue
		}
		if err := runner.Receive(tdilithium3ReshareDeltaDelivery{
			RecipientPosition: wire.RecipientPosition,
			AnchorPosition:    wire.AnchorPosition,
			Delta: dilithium3v1.ReshareFoldDelta{
				Source:    wire.SourceGroup,
				Target:    wire.TargetGroup,
				Component: wire.Component,
			},
		}); err != nil {
			nodeLog.Debug("reshare fold delta rejected: %v", err)
		} else {
			nodeLog.Info("reshare fold delta accepted (target %06b, pending %d, session %x)",
				uint16(wire.TargetGroup), runner.Pending(), sessionDigest[:8])
		}
	}

	rotatedShare, err := runner.Assemble()
	if err != nil {
		return publicKey, err
	}
	defer rotatedShare.Zeroize()
	// Align the rotated share's identity fields with the rotation session:
	// the store's candidate/ledger invariants and the activation exchange's
	// share-vs-session check all require generation, activation epoch, and
	// committee version to equal the session's values.
	//
	// The session id (Committee canonical digest) is part of the share's
	// canonical encoding, so every aligned field is re-encoded BEFORE the
	// share is verified and stored: re-encode, re-validate, store.
	rotatedShare.Key.Generation = config.Session.KeyGeneration
	rotatedShare.ActivationEpoch = config.Session.ActivationEpoch
	rotatedShare.Committee.Version = config.Session.Committee.Version
	encodedShare, err := rotatedShare.MarshalBinary()
	if err != nil {
		return publicKey, fmt.Errorf("reshare rotation share encoding: %w", err)
	}
	canonical, err := dilithium3v1.UnmarshalLocalShare(encodedShare)
	if err != nil {
		return publicKey, fmt.Errorf("reshare rotation share decode: %w", err)
	}
	if err := canonical.Validate(); err != nil {
		return publicKey, fmt.Errorf("reshare rotation share validation: %w", err)
	}
	*rotatedShare = *canonical
	if err := config.Store.Store(rotatedShare, config.Password); err != nil {
		return publicKey, err
	}
	copy(publicKey[:], rotatedShare.Key.PublicKey)

	// Adoption short-circuit: a faster peer's exchange may have gossiped the
	// activation certificate already; the share store is the source of truth.
	if activeEpoch, activeKey, activeThreshold, activeErr := config.Store.ActiveSharePublicIdentity(config.Password); activeErr == nil && activeEpoch == config.Session.ActivationEpoch {
		nodeLog.Info("Dilithium3 v1 reshare rotation: active share already adopted for epoch %d (group key prefix %x); skipping activation exchange",
			config.Session.ActivationEpoch, activeKey[:4])
		if err := n.registerTDilithium3SigningFinalitySigner(config.Session.ActivationEpoch, activeKey, int(activeThreshold)); err != nil {
			nodeLog.Warn("Dilithium3 v1 reshare finality surface registration deferred (adopted path): %v", err)
		}
		copy(publicKey[:], activeKey)
		nodeLog.Info("Dilithium3 v1 reshare rotation completed (activation epoch %d, session digest %x, transcript %x, group key prefix %x, committee size %d)",
			config.Session.ActivationEpoch, sessionDigest[:8], transcriptDigest[:8], publicKey[:4], len(config.Session.Committee.Participants))
		return publicKey, nil
	}

	// Activation exchange identical to the fresh-key ceremony's: unanimous
	// signed acknowledgements, certificate assembly, adopt-and-gossip.
	// Rotation members start their ceremonies at staggered times (their
	// per-slot produce loops retry independently), so the exchange gets a
	// wider window than the fresh-key ceremony's single round.
	activationContext, cancelActivation := context.WithTimeout(ctx, 4*tdilithium3DKGActivationExchangeTimeout)
	exchangeErr := n.runTDilithium3ActivationExchange(
		activationContext, config.Session, rotatedShare, config.Store, config.Password,
		inbox.verifyIdentity, inbox.IdentityBindings(), config.Sign, config.Broadcast,
	)
	cancelActivation()
	if exchangeErr != nil {
		// Deferred commit (TSS-R3-B-1 lag fix): an early-beat rotation that
		// converged before the chain reached its activation epoch parks its
		// certificate; the produce loop's tick commits it at the boundary.
		// The rotation is armed, not failed — the rotated key is unchanged
		// by definition (same-key remove rotation).
		if errors.Is(exchangeErr, errTDilithium3ActivationDeferred) {
			nodeLog.Info("Dilithium3 v1 reshare rotation armed for epoch %d (activation deferred to the epoch boundary)",
				config.Session.ActivationEpoch)
			return publicKey, nil
		}
		return publicKey, fmt.Errorf("Dilithium3 v1 reshare activation exchange: %w", exchangeErr)
	}
	if err := n.registerTDilithium3SigningFinalitySigner(
		config.Session.ActivationEpoch, publicKey[:], int(config.Session.Committee.Threshold),
	); err != nil {
		nodeLog.Warn("Dilithium3 v1 reshare finality surface registration deferred: %v", err)
	}
	nodeLog.Info("Dilithium3 v1 reshare rotation completed (activation epoch %d, session digest %x, transcript %x, group key prefix %x, committee size %d)",
		config.Session.ActivationEpoch, sessionDigest[:8], transcriptDigest[:8], publicKey[:4], len(config.Session.Committee.Participants))
	return publicKey, nil
}
