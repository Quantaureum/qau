// Quantaureum Node source, version 1.0.0.
package node

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/quantaureum/qau/p2p"
	"github.com/quantaureum/qau/types"
	"github.com/quantaureum/qau/wallet/tss/protocol"
	"github.com/quantaureum/qau/wallet/tss/protocol/dilithium3v1"
)

// Production ceremony orchestrator for the Dilithium3 v1 CNF-RSS DKG
// (session-derivation design, sections 4 and 5).
//
// It is the only production caller of the v1 round machinery: it derives the
// session, installs the authenticated inbox, runs the public-randomness round,
// drives the twenty canonical RSS groups in order and finalizes the local share.
// Everything is gated: the ceremony refuses to start unless both experimental
// gates are open and the network is not mainnet, so a production node that has
// not opted in never touches this path.

// Ceremony timeouts: env-tunable (QAU_DKG_CEREMONY_TIMEOUT_MS /
// QAU_DKG_ROUND_TIMEOUT_MS) so WAN-condition testing can scale them without a
// rebuild; the defaults target loopback-class latency.
var (
	tdilithium3DKGCeremonyTimeout      = 180 * time.Second
	tdilithium3DKGCeremonyRoundTimeout = 30 * time.Second
)

func init() {
	if v := os.Getenv("QAU_DKG_CEREMONY_TIMEOUT_MS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			tdilithium3DKGCeremonyTimeout = time.Duration(n) * time.Millisecond
		}
	}
	if v := os.Getenv("QAU_DKG_ROUND_TIMEOUT_MS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			tdilithium3DKGCeremonyRoundTimeout = time.Duration(n) * time.Millisecond
		}
	}
}

var (
	// errTDilithium3DKGCeremonyDisabled is returned when the ceremony is asked
	// to run with the experimental gates closed or on mainnet.
	errTDilithium3DKGCeremonyDisabled = errors.New("Dilithium3 v1 DKG ceremony is disabled")
	// errTDilithium3DKGCeremonyActive is returned when a ceremony is already
	// running on this node. Two overlapping ceremonies would fight over the
	// single inbox field, so the second one is refused instead.
	errTDilithium3DKGCeremonyActive = errors.New("Dilithium3 v1 DKG ceremony is already running")
	// errTDilithium3DKGIdentityKeyMismatch is returned when the local validator
	// key is not the identity key the epoch roster attributes to this node.
	// Every peer would reject this node's envelopes, so the ceremony refuses to
	// start rather than fail one round later.
	errTDilithium3DKGIdentityKeyMismatch = errors.New("local validator key does not match the epoch roster identity")
)

// tdilithium3V1OwnsExecutiveActivation reports whether the Dilithium3 v1
// ceremony -- and not the legacy TSS group key -- must activate the executive
// chamber for an epoch. True only when both experimental gates are open on a
// non-mainnet network: the same predicate nodeConsensusDKGRunner uses to select
// the v1 branch, so the two decisions stay in step.
//
// While this is true the epoch transition must not activate the chamber with the
// legacy group key. That activation sets the chamber active, and
// CompleteDKGViaDistributedRunner then returns early on its IsActive() check
// (consensus/provinces.go), which makes the v1 ceremony unreachable on any chain
// that reaches an epoch boundary with the legacy key already established. The
// design's D8 rule is no legacy fallback, so the transition leaves the chamber
// in DKGRunning with its members selected instead.
func (n *Node) tdilithium3V1OwnsExecutiveActivation() bool {
	return n != nil && n.config != nil &&
		experimentalTDilithium3V1EnabledForNetwork(n.config.NetworkID)
}

// runTDilithium3DKGCeremony runs one full Dilithium3 v1 DKG ceremony for an
// activation epoch and returns the assembled 1952-byte mode3 group public key.
//
// The caller is the Three Chambers epoch transition, through
// nodeConsensusDKGRunner.RunDistributedDKG. A failure is returned as-is and is
// never converted into a legacy group key: activating the chamber with a key the
// v1 committee holds no shares for would be worse than failing (design, D8).
func (n *Node) runTDilithium3DKGCeremony(ctx context.Context, activationEpoch uint64) ([1952]byte, error) {
	var publicKey [1952]byte
	if n == nil || n.config == nil {
		return publicKey, fmt.Errorf("%w: node is not configured", errTDilithium3DKGSessionUnavailable)
	}
	if !experimentalTDilithium3V1EnabledForNetwork(n.config.NetworkID) {
		return publicKey, fmt.Errorf("%w: experimental gates are closed or the network is mainnet without the explicit mainnet acknowledgement", errTDilithium3DKGCeremonyDisabled)
	}
	if n.blockProducer == nil {
		return publicKey, fmt.Errorf("%w: local validator identity is not available", errTDilithium3DKGSessionUnavailable)
	}
	if n.p2pHost == nil {
		return publicKey, fmt.Errorf("%w: P2P host is not available", errTDilithium3DKGSessionUnavailable)
	}
	if n.config.DataDir == "" || n.config.ValidatorKeyPassword == "" {
		return publicKey, fmt.Errorf("%w: share storage is not configured", errTDilithium3DKGSessionUnavailable)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if n.ctx != nil {
		// Follow the node's lifetime: a shutdown cancels the ceremony.
		base := n.ctx
		ceremony, cancel := context.WithTimeout(base, tdilithium3DKGCeremonyTimeout)
		defer cancel()
		ctx = ceremony
	} else {
		ceremony, cancel := context.WithTimeout(ctx, tdilithium3DKGCeremonyTimeout)
		defer cancel()
		ctx = ceremony
	}

	n.tdilithium3DKGCeremonyMu.Lock()
	if n.tdilithium3DKGCeremonyRunning {
		n.tdilithium3DKGCeremonyMu.Unlock()
		return publicKey, errTDilithium3DKGCeremonyActive
	}
	n.tdilithium3DKGCeremonyRunning = true
	n.tdilithium3DKGCeremonyMu.Unlock()
	defer func() {
		n.tdilithium3DKGCeremonyMu.Lock()
		n.tdilithium3DKGCeremonyRunning = false
		n.tdilithium3DKGCeremonyMu.Unlock()
	}()

	// Adoption short-circuit, hoisted ahead of every protocol round
	// (TSS-R3-B-1 lag fix): when the share store already holds the ACTIVE
	// share for this activation epoch — the previous epoch's early-beat
	// ceremony committed it at the boundary, a prior attempt completed, or
	// gossip adoption landed — the rounds below would only reproduce it. The
	// store is the source of truth (the same trust the late short-circuit
	// always applied), so register the finality surface and return the stored
	// key in milliseconds instead of re-running the 20-40 second ceremony on
	// every chamber retry tick after the boundary.
	if store := newThresholdShareStore(n.config.DataDir); store != nil {
		activeEpoch, activeKey, activeThreshold, activeErr := store.ActiveSharePublicIdentity([]byte(n.config.ValidatorKeyPassword))
		if activeErr == nil && activeEpoch == activationEpoch {
			nodeLog.Info("Dilithium3 v1 DKG ceremony: active share already adopted for epoch %d (group key prefix %x); skipping protocol rounds",
				activationEpoch, activeKey[:4])
			if err := n.registerTDilithium3SigningFinalitySigner(activationEpoch, activeKey, int(activeThreshold)); err != nil {
				nodeLog.Warn("Dilithium3 v1 DKG finality surface registration deferred (adopted path): %v", err)
			}
			copy(publicKey[:], activeKey)
			return publicKey, nil
		}
	}

	rosterEpoch, err := tdilithium3DKGSessionRosterEpoch(activationEpoch)
	if err != nil {
		return publicKey, err
	}
	roster, err := n.capturedEpochValidatorRoster(rosterEpoch)
	if err != nil {
		return publicKey, err
	}
	session, err := n.deriveTDilithium3DKGSession(activationEpoch)
	if err != nil {
		return publicKey, err
	}
	committee, position, err := n.tdilithium3DKGCommitteeForRoster(roster)
	if err != nil {
		return publicKey, err
	}
	// D6: the identity key that signs every envelope must be the key the roster
	// publishes for this node (see tdilithium3DKGVerifyLocalIdentity).
	if err := n.tdilithium3DKGVerifyLocalIdentity(roster, position); err != nil {
		return publicKey, err
	}
	localKey := n.blockProducer.ValidatorKey()

	bindings, err := tdilithium3DKGRosterBindings(roster, committee)
	if err != nil {
		return publicKey, err
	}
	// The host's validator->peer registry is populated only from signature-verified
	// STATUS messages received from REMOTE peers, so a node never has a binding for
	// its own validator address. Both consumers of peerForValidator -- the private
	// send targets below and the inbox identity snapshot (which requires the whole
	// committee) -- demand a binding for every committee member, including self, so
	// bind self explicitly to the host's own peer ID. The runner never addresses a
	// private message to itself (outboundSeedLocked skips the leader), so this entry
	// is never used as a send target; it only completes the roster.
	ownAddress := roster.Entries[position].Address
	ownPeer := n.p2pHost.ID()
	peerForValidator := func(address types.Address) (p2p.PeerID, bool) {
		if address == ownAddress {
			return ownPeer, ownPeer != ""
		}
		return n.p2pHost.GetPeerIDForValidator(address)
	}
	// Resolve the private-send targets from the same bindings the inbox commits
	// to, so a private seed can never be addressed to a peer outside the roster.
	peerByPosition := make(map[uint8]p2p.PeerID, len(bindings))
	for _, binding := range bindings {
		if binding.ParticipantID == 0 {
			return publicKey, fmt.Errorf("%w: roster position %d has no participant ID", errTDilithium3DKGSessionUnavailable, binding.ParticipantID)
		}
		peer, found := peerForValidator(types.Address(binding.ValidatorAddress))
		if !found || peer == "" {
			return publicKey, fmt.Errorf("%w: committee member %s has no peer binding", errTDilithium3DKGSessionUnavailable, types.Address(binding.ValidatorAddress).String())
		}
		peerByPosition[uint8(binding.ParticipantID-1)] = peer
	}

	sign := func(message []byte) ([]byte, error) {
		return localKey.Sign(message)
	}
	// Loss hardening (R77 acceptance, WAN-chaos pass): every round message is
	// re-sent on a 500ms cadence for ~5s. Receivers dedup identical payloads
	// idempotently (the inbox seen-map returns nil on an exact replay), so the
	// re-sends can only RESCUE a message lost in transit — they never double-
	// deliver. Without this, a single lost round message deadlocks the group
	// until the whole ceremony attempt times out.
	retrySend := func(send func() error) {
		go func() {
			for attempt := 0; attempt < 10; attempt++ {
				time.Sleep(500 * time.Millisecond)
				if err := send(); err != nil {
					return
				}
			}
		}()
	}
	broadcast := func(messageType uint8, payload []byte) error {
		if err := n.p2pHost.BroadcastTSS(messageType, payload); err != nil {
			return err
		}
		retrySend(func() error { return n.p2pHost.BroadcastTSS(messageType, payload) })
		return nil
	}
	sendPrivate := func(messageType uint8, recipientPosition uint8, payload []byte) error {
		peer, found := peerByPosition[recipientPosition]
		if !found {
			return fmt.Errorf("Dilithium3 v1 DKG private send to unknown position %d", recipientPosition)
		}
		if err := n.p2pHost.SendTSSToPeer(peer, messageType, payload); err != nil {
			return err
		}
		retrySend(func() error { return n.p2pHost.SendTSSToPeer(peer, messageType, payload) })
		return nil
	}

	// GHSA-g4gm-xw89-x8gf (Root A): a revocation epoch (the active committee
	// minus exactly one member) used to be served by the R77 same-key remove
	// rotation, which folds the leaver's component groups into the survivors
	// while preserving the family-wide key sum invariant — the group public
	// key stayed UNCHANGED, so the departed member's old share together with
	// t-1 other pre-rotation shares remained a live t-of-n signing capability
	// against every later epoch's seals. A revocation must mint a FRESH group
	// secret instead: every roster shape, including the single-member removal,
	// now falls through to the fresh-key ceremony below. The fresh session
	// binds the new roster digest, the old shares fail the signing engine's
	// request-key and rho gates against the new key, and the new key becomes
	// effective through the existing epoch key registration path. The same-key
	// fold (tryTDilithium3ReshareRemoveRotation) is retired from the epoch
	// path; see its doc comment before ever re-wiring it.
	//
	// Delivery precision (audit H8 P3-1): the forgery capability this fix
	// removes converges at the re-key registration point. Until the fresh key
	// is registered for the activation epoch, the previous epoch's key is
	// still the registered epoch key and the pre-rotation shares remain a
	// live capability — that pre-registration window is equivalent to the
	// pre-fix behavior and introduces no new attack surface.

	// The runner owns the encrypted journal. Its session digest keys the journal
	// directory, so a crash mid-ceremony resumes the same session with the same
	// recorded randomness instead of starting a conflicting one (design, D3).
	runner, err := newTDilithium3DKGRunner(tdilithium3DKGRunnerConfig{
		Session:             session,
		ParticipantPosition: position,
		BasePath:            n.config.DataDir,
		Password:            []byte(n.config.ValidatorKeyPassword),
		Entropy:             rand.Reader,
	})
	if err != nil {
		return publicKey, fmt.Errorf("Dilithium3 v1 DKG runner: %w", err)
	}

	inbox, err := n.newTDilithium3DKGInboxFromCapturedEpochRoster(session, position, rosterEpoch, peerForValidator)
	if err != nil {
		return publicKey, err
	}
	n.installTDilithium3DKGInbox(inbox)
	defer n.installTDilithium3DKGInbox(nil)

	diff, err := session.Digest()
	if err != nil {
		return publicKey, err
	}
	nodeLog.Info("Dilithium3 v1 DKG ceremony starting (activation epoch %d, roster epoch %d, session %x, position %d, committee size %d)",
		activationEpoch, rosterEpoch, diff[:8], position, len(committee.Participants))

	// One exchange for the whole ceremony: a message for a group the local node
	// has not reached yet is retained instead of being lost, and early group
	// traffic that arrives during the randomness round is retained too.
	exchange := newTDilithium3DKGGroupExchange()

	randomnessContext, cancelRandomness := context.WithTimeout(ctx, tdilithium3DKGCeremonyRoundTimeout)
	err = n.runTDilithium3DKGRandomness(randomnessContext, runner, exchange, sign, broadcast)
	cancelRandomness()
	if err != nil {
		return publicKey, fmt.Errorf("Dilithium3 v1 DKG randomness round: %w", err)
	}

	// R76b: the group round list comes from the session's own committee size,
	// not the legacy six-member constant (which C != 6 rosters never persist).
	groups, err := dilithium3v1.CanonicalRSSGroupsFor(len(runner.session.Committee.Participants))
	if err != nil {
		return publicKey, fmt.Errorf("Dilithium3 v1 DKG ceremony: %w", err)
	}
	for _, group := range groups {
		if err := ctx.Err(); err != nil {
			return publicKey, fmt.Errorf("Dilithium3 v1 DKG ceremony: %w", err)
		}
		groupContext, cancelGroup := context.WithTimeout(ctx, tdilithium3DKGCeremonyRoundTimeout)
		err := n.runTDilithium3DKGGroup(groupContext, runner, group, exchange, sign, broadcast, sendPrivate)
		cancelGroup()
		if err != nil {
			return publicKey, fmt.Errorf("Dilithium3 v1 DKG group %06b: %w", uint(group), err)
		}
	}

	result, err := tdilithium3DKGFinalize(runner)
	if err != nil {
		return publicKey, fmt.Errorf("Dilithium3 v1 DKG finalize: %w", err)
	}

	// Activation exchange: the finalized share is only a candidate until all
	// six committee members sign it. The ceremony drives the exchange inline:
	// every participant broadcasts its signed acknowledgement, everyone
	// collects the six receipts, assembles the activation certificate, and
	// promotes the candidate to the active share. A failure here fails the
	// ceremony closed; the candidate on disk is replay-safe and the next
	// epoch's ceremony supersedes it.
	//
	// The adoption short-circuit for an already-active share is hoisted to the
	// top of the ceremony (see the comment there): with the early-beat trigger
	// the share is committed before the chain reaches the activation epoch, so
	// the chamber-path re-entry at the boundary must not re-run the rounds.
	activationContext, cancelActivation := context.WithTimeout(ctx, tdilithium3DKGCeremonyRoundTimeout)
	err = n.runTDilithium3DKGActivationExchange(activationContext, session, runner, result, inbox.verifyIdentity, inbox.IdentityBindings(), sign, broadcast)
	cancelActivation()
	if err != nil {
		// Deferred commit (TSS-R3-B-1 lag fix): the early-beat ceremony
		// converged and parked its certificate because the chain has not
		// reached the activation epoch yet. That is a SUCCESS — the produce
		// loop's tick commits the park at the boundary, and the finality
		// registration moves there with it.
		if errors.Is(err, errTDilithium3ActivationDeferred) {
			nodeLog.Info("Dilithium3 v1 DKG ceremony armed for epoch %d (activation deferred to the epoch boundary, session %x, transcript %x, group key prefix %x, committee size %d)",
				activationEpoch, diff[:8], result.TranscriptDigest[:8], result.PublicKey[:4], len(committee.Participants))
			return result.PublicKey, nil
		}
		return publicKey, fmt.Errorf("Dilithium3 v1 DKG activation exchange: %w", err)
	}
	if err := n.registerTDilithium3SigningFinalitySigner(activationEpoch, result.PublicKey[:], int(runner.session.Committee.Threshold)); err != nil {
		// The active share is already persisted, so the startup refresh or the
		// next share-bound call rebinds the surface; the ceremony still
		// succeeded.
		nodeLog.Warn("Dilithium3 v1 DKG finality surface registration deferred: %v", err)
	}
	nodeLog.Info("Dilithium3 v1 DKG ceremony completed (activation epoch %d, session %x, transcript %x, group key prefix %x, committee size %d)",
		activationEpoch, diff[:8], result.TranscriptDigest[:8], result.PublicKey[:4], len(committee.Participants))
	return result.PublicKey, nil
}

// tryTDilithium3ReshareRemoveRotation decides whether epoch activationEpoch
// is served by the same-key remove rotation (R77): the epoch committee must
// equal the active share's committee minus exactly one member. All indecisive
// probes (no active share, no roster history, another committee shape) return
// (false, nil key, nil error) so the caller runs the fresh-key ceremony; a
// rotation whose plan matches runs fully here and any rotation-internal
// failure is returned as an error because burning a same-key epoch silently
// into a fresh key would split the finality surface.
//
// RETIRED from the epoch path since GHSA-g4gm-xw89-x8gf: the same-key fold
// preserves the group public key, so a removed member's old share stayed a
// live t-of-n signing capability against the rotated epoch's seals. A
// revocation epoch must mint a fresh group secret via the fresh-key ceremony
// instead, and runTDilithium3DKGCeremony no longer calls this probe. The
// function is kept only as the driver of the fold machinery exercised by the
// reshare tests; do NOT re-wire it for member revocation without re-reading
// that advisory.
func (n *Node) tryTDilithium3ReshareRemoveRotation(
	ctx context.Context,
	activationEpoch uint64,
	rosterEpoch uint64,
	committee protocol.CommitteeID,
	position uint8,
	peerForValidator func(types.Address) (p2p.PeerID, bool),
	sign func(message []byte) ([]byte, error),
	broadcast func(messageType uint8, payload []byte) error,
	sendPrivate func(messageType uint8, recipientPosition uint8, payload []byte) error,
) (bool, [1952]byte, error) {
	var publicKey [1952]byte
	password := []byte(n.config.ValidatorKeyPassword)
	store := newThresholdShareStore(n.config.DataDir)
	activeEpoch, activeKey, _, activeErr := store.ActiveSharePublicIdentity(password)
	if activeErr != nil || activeEpoch == 0 {
		// No active v1 share: the epoch transition is a bootstrap.
		nodeLog.Info("Dilithium3 v1 reshare rotation probe skipped (activation epoch %d): %v", activationEpoch, activeErr)
		return false, publicKey, nil
	}
	oldRosterEpoch, err := tdilithium3DKGSessionRosterEpoch(activeEpoch)
	if err != nil {
		nodeLog.Info("Dilithium3 v1 reshare rotation probe skipped (activation epoch %d): %v", activationEpoch, err)
		return false, publicKey, nil
	}
	oldRoster, err := n.capturedEpochValidatorRoster(oldRosterEpoch)
	if err != nil {
		nodeLog.Info("Dilithium3 v1 reshare rotation probe skipped (activation epoch %d, roster epoch %d): %v", activationEpoch, oldRosterEpoch, err)
		return false, publicKey, nil
	}
	oldCommittee, _, err := n.tdilithium3DKGCommitteeForRoster(oldRoster)
	if err != nil {
		nodeLog.Info("Dilithium3 v1 reshare rotation probe skipped (activation epoch %d): %v", activationEpoch, err)
		return false, publicKey, nil
	}
	oldBindings, err := tdilithium3DKGRosterBindings(oldRoster, oldCommittee)
	if err != nil {
		nodeLog.Info("Dilithium3 v1 reshare rotation probe skipped (activation epoch %d): %v", activationEpoch, err)
		return false, publicKey, nil
	}
	oldVerifier, err := tdilithium3SigningShareVerifier(oldBindings)
	if err != nil {
		nodeLog.Info("Dilithium3 v1 reshare rotation probe skipped (activation epoch %d): %v", activationEpoch, err)
		return false, publicKey, nil
	}
	oldShare, err := store.LoadActiveAtEpoch(activationEpoch, oldVerifier, password)
	if err != nil {
		nodeLog.Info("Dilithium3 v1 reshare rotation probe skipped (activation epoch %d): %v", activationEpoch, err)
		return false, publicKey, nil
	}
	defer oldShare.Zeroize()

	// Plan by identity, not by managed participant ids: committee bindings
	// place participants at (roster order index + 1) per committee, so the
	// numeric id of a surviving address shifts after a removal of a lower-
	// ordered member (which is exactly the family this rotation exists for).
	// PlanReshareRotationForCommittees can therefore mislabel the leaver when
	// the survivor numbering changes; derive the leaver's position by address
	// intersection of the OLD and NEW rosters instead.
	newRoster, err := n.capturedEpochValidatorRoster(rosterEpoch)
	if err != nil {
		nodeLog.Info("Dilithium3 v1 reshare rotation probe skipped (activation epoch %d, roster epoch %d): %v", activationEpoch, rosterEpoch, err)
		return false, publicKey, nil
	}
	oldSet := make(map[types.Address]int, len(oldRoster.Entries))
	for index, entry := range oldRoster.Entries {
		oldSet[entry.Address] = index
	}
	var leaverPosition int
	leavers := 0
	for oldAddress, oldIndex := range oldSet {
		present := false
		for _, entry := range newRoster.Entries {
			if entry.Address == oldAddress {
				present = true
				break
			}
		}
		if !present {
			leavers++
			leaverPosition = oldIndex
		}
	}
	if leavers != 1 || len(newRoster.Entries) != len(oldRoster.Entries)-1 {
		// Growth or multi-position churn: the fresh-key ceremony handles it.
		return false, publicKey, nil
	}
	plan, err := dilithium3v1.PlanReshareRotation(len(oldRoster.Entries), len(newRoster.Entries), uint8(leaverPosition))
	if err != nil {
		return false, publicKey, fmt.Errorf("Dilithium3 v1 reshare rotation plan: %w", err)
	}
	if plan.HasWeaver {
		// The add shape signs only after R77c; remove-only here.
		return false, publicKey, nil
	}
	// Survivor check by identity, not by position: the canonical resharing
	// re-numbers participants of the reduced committee (positions above the
	// leaver shift down), so comparing the OLD share's numeric ParticipantID
	// against the NEW committee's numbering would wrongly skip every node
	// whose position shifted. A node is a survivor exactly when its validator
	// address is bound in the OLD committee AND the stored share's participant
	// identity matches that binding.
	localKey := n.blockProducer.ValidatorKey()
	if localKey == nil {
		nodeLog.Info("Dilithium3 v1 reshare rotation probe skipped (activation epoch %d): no local validator key", activationEpoch)
		return false, publicKey, nil
	}
	var localAddress types.Address
	if pub := localKey.PublicKey(); pub != nil {
		localAddress = pub.Address()
	}
	var oldParticipantID uint32
	survivor := false
	for _, binding := range oldBindings {
		if binding.ValidatorAddress == localAddress {
			survivor = true
			oldParticipantID = binding.ParticipantID
			break
		}
	}
	if !survivor {
		// This node is the leaver: it carries no reshared share.
		return false, publicKey, nil
	}
	if oldShare.ParticipantID != oldParticipantID {
		nodeLog.Warn("Dilithium3 v1 reshare rotation probe %d: stored share participant %d does not match the old committee binding %d", activationEpoch, oldShare.ParticipantID, oldParticipantID)
		return false, publicKey, nil
	}

	genesis, err := n.tdilithium3DKGChainGenesisHash()
	if err != nil {
		return false, publicKey, nil
	}
	// The rotated committee preserves the survivors' participant identities:
	// reshare rotation folds components of THEIR shares, so positions carry
	// the old ids with the leaver dropped and everyone above renumbered down.
	// The roster-derived committee would renumber every member to 1..N and
	// ResharedShare would refuse ("participant lost its position").
	rotatedCommittee := oldShare.Committee.Clone()
	rotatedCommittee.Participants = make([]uint32, 0, len(oldCommittee.Participants)-1)
	for index, participant := range oldCommittee.Participants {
		if uint8(index) == plan.Leaver {
			continue
		}
		rotatedCommittee.Participants = append(rotatedCommittee.Participants, participant)
	}
	rotatedCommittee.Threshold = committee.Threshold
	// The committee version steps forward so the rotated share does not
	// collide with the survivor's old share in the threshold share store
	// (same generation, same participant id, different rotated share bytes).
	rotatedCommittee.Version = oldShare.Committee.Version + 1
	// The identity roster digest must be recomputed against the ROTATED
	// committee (survivor ids preserved): the inbox rebuilds it from the
	// session committee and this roster, and rejects on mismatch.
	rotatedBindings, err := tdilithium3DKGRosterBindings(newRoster, rotatedCommittee)
	if err != nil {
		return false, publicKey, fmt.Errorf("Dilithium3 v1 reshare rotation bindings: %w", err)
	}
	rotatedDigest, err := dilithium3v1.DKGIdentityRosterDigest(rotatedCommittee, rotatedBindings)
	if err != nil {
		return false, publicKey, fmt.Errorf("Dilithium3 v1 reshare rotation roster digest: %w", err)
	}
	session, err := tdilithium3ReshareSessionFor(
		n.config.NetworkID, genesis, activationEpoch,
		oldShare.Committee, activeKey, rotatedCommittee, rotatedDigest,
	)
	if err != nil {
		return false, publicKey, fmt.Errorf("Dilithium3 v1 reshare session: %w", err)
	}
	nodeLog.Info("Dilithium3 v1 reshare rotation: epoch committee is the active committee minus position %d; running same-key ceremony (activation epoch %d, position %d)",
		plan.Leaver, activationEpoch, position)

	rotatedKey, err := n.runTDilithium3ReshareRemoveCeremony(ctx, tdilithium3ReshareRemoveConfig{
		Session:          session,
		Position:         position,
		RosterEpoch:      rosterEpoch,
		OldShare:         oldShare,
		Plan:             plan,
		Store:            store,
		Password:         password,
		PeerForValidator: peerForValidator,
		Sign:             sign,
		Broadcast:        broadcast,
		SendPrivate:      sendPrivate,
	})
	if err != nil {
		return true, publicKey, fmt.Errorf("Dilithium3 v1 reshare rotation failed: %w", err)
	}
	if !bytes.Equal(rotatedKey[:], activeKey) {
		return true, publicKey, fmt.Errorf("Dilithium3 v1 reshare rotation produced a divergent group key")
	}
	return true, rotatedKey, nil
}
