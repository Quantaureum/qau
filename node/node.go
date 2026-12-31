// Quantaureum Node source, version 1.0.0.
// Package node provides the main node implementation for Quantaureum.
package node

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	ha "github.com/quantaureum/qau/availability"
	"github.com/quantaureum/qau/bridge"
	"github.com/quantaureum/qau/consensus"
	"github.com/quantaureum/qau/core"
	"github.com/quantaureum/qau/crypto"
	"github.com/quantaureum/qau/economics"
	"github.com/quantaureum/qau/encoding"
	"github.com/quantaureum/qau/event"
	"github.com/quantaureum/qau/graphql"
	"github.com/quantaureum/qau/lightclient"
	"github.com/quantaureum/qau/metrics"
	"github.com/quantaureum/qau/p2p"
	"github.com/quantaureum/qau/params"
	"github.com/quantaureum/qau/privacy"
	"github.com/quantaureum/qau/qaudb/block"
	"github.com/quantaureum/qau/qaudb/cache"
	"github.com/quantaureum/qau/qaudb/db"
	"github.com/quantaureum/qau/qaudb/state"
	"github.com/quantaureum/qau/qrng"
	"github.com/quantaureum/qau/quantum"
	"github.com/quantaureum/qau/qvm"
	"github.com/quantaureum/qau/qvm/parallel"
	"github.com/quantaureum/qau/qvm/precompiled"
	"github.com/quantaureum/qau/qvm/qvmasync"
	"github.com/quantaureum/qau/rollup"
	"github.com/quantaureum/qau/rpc"
	"github.com/quantaureum/qau/security/alerting"
	"github.com/quantaureum/qau/txpool"
	"github.com/quantaureum/qau/types"
	"github.com/quantaureum/qau/upgrade"
	"github.com/quantaureum/qau/wallet/multisig"
	"github.com/quantaureum/qau/wallet/tss"
	"github.com/quantaureum/qau/wallet/tss/protocol/dilithium3v1"
)

// audit-fix R2-L3: debug logging is gated behind this flag.
// Set to true only when DEBUG_TXPOOL environment variable is set.
var enableDebugLog = os.Getenv("DEBUG_TXPOOL") == "1"

// debugLogMu protects concurrent access to txpool_debug.log truncation.
// audit-fix M-2: prevents race condition when multiple goroutines check size and truncate.
var debugLogMu sync.Mutex

// nodeDebugLog writes a debug message to txpool_debug.log with proper error handling.
// audit-fix R2-L3: only runs when DEBUG_TXPOOL=1, preventing unwanted disk I/O and data leaks.
// audit-fix R5-M2: reuse maxDebugLogSize from block_producer.go to cap file growth.
func nodeDebugLog(format string, args ...any) {
	if !enableDebugLog {
		return
	}
	// audit-fix M-2: serialize file size check + truncate + write to prevent race
	debugLogMu.Lock()
	defer debugLogMu.Unlock()

	if info, err := os.Stat("txpool_debug.log"); err == nil && info.Size() > maxDebugLogSize {
		if err := os.Truncate("txpool_debug.log", 0); err != nil {
			nodeLog.Warn("failed to truncate txpool_debug.log: %v", err)
		}
	}
	f, err := os.OpenFile("txpool_debug.log", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	msg := fmt.Sprintf("[%s] ", time.Now().Format("15:04:05")) + fmt.Sprintf(format, args...)
	if _, err := f.WriteString(msg); err != nil {
		return
	}
}

// isNonLoopbackAddr returns true if addr binds to a non-loopback interface.
// Addresses that bind to all interfaces (e.g., ":8545", "0.0.0.0:8545",
// "[::]:8545") are considered non-loopback because they accept connections
// from any network interface.
// AUDIT (2026) R4-API-02: The "force authentication" security net
// previously only inspected RPCAddr with a hardcoded string comparison,
// ignoring WSAddr and the GraphQL address. This helper provides a robust
// loopback check that handles host:port, bare host, ":port", IPv4, IPv6,
// and hostname forms consistently.
func isNonLoopbackAddr(addr string) bool {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return false
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		// No port — the entire string is the host (or invalid).
		host = addr
	}
	host = strings.TrimSpace(host)
	if host == "" {
		// ":8545" form — binds to all interfaces (0.0.0.0).
		return true
	}
	// Literal hostnames that are always loopback.
	lower := strings.ToLower(host)
	if lower == "localhost" || lower == "127.0.0.1" || lower == "::1" {
		return false
	}
	// Parse as IP and check the loopback property. This handles the full
	// IPv4/IPv6 loopback ranges (127.0.0.0/8, ::1) rather than just the
	// single most-common address.
	if ip := net.ParseIP(host); ip != nil {
		return !ip.IsLoopback()
	}
	// Non-IP hostname (e.g., "rpc.example.com") — assume remote, since
	// DNS could resolve to any address and the operator chose a non-localhost name.
	return true
}

// Node errors
var (
	ErrNodeAlreadyRunning       = errors.New("node is already running")
	ErrNodeNotRunning           = errors.New("node is not running")
	ErrGenesisNotLoaded         = errors.New("genesis block not loaded")
	ErrInvalidGenesis           = errors.New("invalid genesis configuration")
	ErrDatabaseCorrupted        = errors.New("database corrupted")
	ErrDevModeSecurityViolation = errors.New("devMode enabled with security-critical settings")
)

// Node event types published to the event bus for real-time subscribers
// (e.g., GraphQL resolver, WebSocket notifications). Subscribers call
// node.EventBus().Subscribe(NewBlockEvent{}) to receive these events.

// NewBlockEvent is published when a new block is committed to the chain.
type NewBlockEvent struct {
	Block *encoding.Block
}

// NewTxEvent is published when a new transaction is accepted into the pool.
type NewTxEvent struct {
	Tx *encoding.Transaction
}

// NewAttestationEvent is published when a new attestation is processed.
type NewAttestationEvent struct {
	Attestation *consensus.Attestation
}

// validateProductionConfig ensures DevMode is not enabled when running with security-critical settings.
// CRITICAL: DevMode bypasses PoW verification (p2p/host.go:1039-1043, 1073), which is a critical
// Sybil resistance mechanism. This function provides a fail-safe to prevent production deployments
// from operating in an insecure state.
//
// DevMode bypasses:
//   - PoW verification in verifyPeerProofOfWork() - allows fake peers without real PoW
//   - PoW generation in generatePoWNonce() - uses trivial nonce of 42 instead of real computation
//
// This check is defense-in-depth. The config validation (config.go:344) also blocks DevMode on
// Mainnet, but this function provides an additional hard stop at runtime.
//
// Returns error if DevMode is enabled AND NetworkID is MainnetNetworkID.
// For non-mainnet networks (testnet, devnet), DevMode may be intentionally used for testing
// but operators should be aware they are operating without PoW protection.
func (n *Node) validateProductionConfig() error {
	// DevMode bypasses PoW - this is only safe for isolated local development
	if n.config.DevMode && params.IsProduction(n.config.NetworkID) {
		return fmt.Errorf("DevMode is enabled on mainnet (networkId=%d): "+
			"DevMode bypasses PoW verification which is a critical Sybil resistance mechanism. "+
			"This configuration is unsafe for production use. "+
			"PoW bypass reference: p2p/host.go:1039-1043, 1073", n.config.NetworkID)
	}
	return nil
}

// Node represents a Quantaureum blockchain node
type Node struct {
	config *Config
	// audit-fix M6-3: config hot-reload support.
	configPath string     // file path the config was loaded from ("" if default/in-memory)
	reloadMu   sync.Mutex // serializes concurrent reload attempts (SIGHUP + file watcher)

	// Core components
	blockStore *block.BlockStore
	// R118-ETH-LIVENESS: evidence resolver for the proposer-liveness gate
	// (attestation_liveness.go). Stored atomically because the fork-rollback
	// callback registered in NewNode reads it while the block producer may
	// still be initializing it.
	livenessResolver      atomic.Pointer[proposerLivenessResolver]
	stateDB               *state.StateDB
	stateAlreadyPersisted bool
	// R10-01 (2026-10-21 tenth-round audit): set by replayBlocksToRestoreState
	// only when the replay covered every height in [1, tip] AND the committed root
	// equals the tip header's StateRoot. Until then nothing distinguished a
	// head-matching state from one that had skipped an unreadable block, because
	// the same "State restored" line was printed either way.
	stateRestoreVerified       bool
	stateRestoreVerifiedHeight uint64
	txPool                     *txpool.TxPool
	commitRevealManager        *txpool.CommitRevealManager
	bundler                    *txpool.Bundler
	blockValidator             *core.BlockValidator
	validatorManager           *consensus.ValidatorManager
	stakingManager             *economics.StakingManager
	defiManager                *economics.DeFiManager
	governanceManager          *economics.GovernanceManager

	// Economics components (inflation, gas fees, fee distribution, rewards, DeFi incentives, liquid staking)
	inflationModel       *economics.InflationModel
	gasFeeCollector      *economics.GasFeeCollector
	feeDistributor       *economics.FeeDistributor
	rewardCalculator     *economics.RewardCalculator
	rewardDistributor    *economics.RewardDistributor
	defiIncentiveManager *economics.DeFiIncentiveManager
	liquidStakingManager *economics.LiquidStakingManager
	// FIX: EconomicsManager ties all sub-components together and provides
	// ProcessBlock() for per-block fee distribution. Without this, the FeeDistributor
	// integration () is dead code — fees are never collected or distributed.
	economicsManager *economics.EconomicsManager

	// Optimization components
	parallelQVM *parallel.ParallelQVM
	multiCache  *cache.MultiLevelCache
	snapSyncer  *SnapSyncManager
	// ETHEREUM-PARITY SYNC (2026-08-13): serving side of the extended sync
	// protocol (snap accounts/storage/bytecode, header-first, receipts).
	snapServer     *SnapServer
	historyExpirer *HistoryExpirer

	// MultiSig
	multisigStore *multisig.MultisigStateStore

	// TSS (Threshold Signature Scheme) — QTD-based quantum-safe threshold signing
	tssManager        *tss.TSSManager
	distributedSigner *tss.DistributedSigner          // P2P-based distributed TSS coordinator (nil when TSSDistributedMode=false)
	keyExchange       *consensus.ValidatorKeyExchange // Kyber768 encrypted P2P for ScShare transport (nil when TSSDistributedMode=false)
	// Task 5 (TSSDistributedDKG): distributed DKG coordinator (nil unless the
	// TSSDistributedDKG switch is enabled on a non-mainnet network). When
	// non-nil, it owns the P2P DKGTransport that handleTSSMessage feeds.
	dkgCoordinator *DKGCoordinator
	// tdilithium3DKGInbox is the authenticated inbox of the running Dilithium3
	// v1 DKG ceremony. The ceremony goroutine installs and clears it while the
	// TSS processing loop reads it, so every access goes through
	// tdilithium3DKGInboxSnapshot / installTDilithium3DKGInbox.
	tdilithium3DKGInbox   *tdilithium3DKGInbox
	tdilithium3DKGInboxMu sync.RWMutex
	// tdilithium3ResharePending keeps inbound R77 reshare deltas that arrive
	// while no ceremony inbox is installed; each rotation attempt replays the
	// ones matching its session digest.
	tdilithium3ResharePending   map[[32]byte]p2p.PeerMessage
	tdilithium3ResharePendingMu sync.Mutex
	// tdilithium3SigningInboxes holds the authenticated inboxes of every signing
	// executor session currently running on this node, keyed by session id. The
	// seal executor drives its candidate sessions concurrently (the protocol's
	// parallel candidate slots), each with its own session id, so a single
	// installed inbox would drop every message destined for a sibling session.
	// The slot owners register and unregister their inbox while the TSS
	// processing loop routes each inbound message to the matching session, so
	// every access goes through the register / unregister / lookup helpers.
	tdilithium3SigningInboxes map[[32]byte]*tdilithium3SigningInbox
	tdilithium3SigningInboxMu sync.RWMutex
	// tdilithium3SealSigningMu/tdilithium3SealSigningSessions hold the node's
	// seal signing executor sessions keyed by slot: at most one running attempt
	// per slot and the highest announced ordinal. The seal flow and the seal
	// request notification handler are the only writers.
	// tdilithium3SealSigningRunning bounds how many slots' sessions run at once;
	// distinct slots seal concurrently because the inbox is keyed by session id.
	tdilithium3SealSigningMu       sync.Mutex
	tdilithium3SealSigningSessions map[uint64]*tdilithium3SealSigningSession
	tdilithium3SealSigningRunning  chan struct{}
	// tdilithium3SealSigningOrdinals is the highest attempt ordinal admitted
	// per slot (guarded by tdilithium3SealSigningMu); it outlives the run so a
	// member that sat out an attempt still advances one ordinal at a time.
	tdilithium3SealSigningOrdinals map[uint64]uint64
	// tdilithium3ProposalSigningRunning bounds how many Dilithium3 v1 proposal
	// signing sessions run at once on this node (TSS-R3-B-1 P1). This is the
	// proposal path's OWN budget, never shared with the seal executor's
	// permits. The proposal session runs synchronously in the producer
	// goroutine, so under normal cadence at most one is live; the permit is
	// structural headroom mirroring the seal cap's shape. Lazily initialized
	// under tdilithium3ProposalSigningMu.
	tdilithium3ProposalSigningMu      sync.Mutex
	tdilithium3ProposalSigningRunning chan struct{}
	// TSS-R3-B-1 P2 trigger channel state, all guarded by
	// tdilithium3ProposalSigningMu (sessions and ordinals) or
	// tdilithium3ProposalTriggerRateMu (rate limit), all lazily initialized:
	// tdilithium3ProposalTriggerSessions holds the running triggered attempt
	// per slot (a higher announced ordinal replaces a lower running one);
	// tdilithium3ProposalTriggerOrdinals is the highest admitted ordinal per
	// slot; tdilithium3ProposalTriggerRate is the per-peer sliding-window
	// rate limit of inbound triggers.
	tdilithium3ProposalTriggerSessions map[uint64]*tdilithium3ProposalTriggerSession
	tdilithium3ProposalTriggerOrdinals map[uint64]uint64
	tdilithium3ProposalTriggerRate     map[p2p.PeerID]*tdilithium3ProposalTriggerRateInfo
	tdilithium3ProposalTriggerRateMu   sync.Mutex
	// tdilithium3SigningJournals caches the per-key signing journal handles.
	// Each is a bbolt database that takes an exclusive file lock, so a fresh
	// handle per session (the old single-session path opened one per attempt)
	// collides once distinct slots seal concurrently -- the second open blocks
	// on the file lock and times out. One shared handle per path, internally
	// mutex-guarded, is reused across every concurrent session and closed at
	// node shutdown.
	tdilithium3SigningJournals   map[string]*dilithium3v1.SigningJournal
	tdilithium3SigningJournalsMu sync.Mutex
	// tdilithium3DKGCeremonyMu/tdilithium3DKGCeremonyRunning make the ceremony
	// single-flight. Two overlapping ceremonies would fight over the single
	// inbox field, so the second caller is refused instead of interleaving.
	tdilithium3DKGCeremonyMu      sync.Mutex
	tdilithium3DKGCeremonyRunning bool
	// tdilithium3DKGActivationMu/tdilithium3DKGActivationSink deliver inbound
	// activation acknowledgements to the running ceremony's activation
	// exchange. The authenticated DKG inbox deliberately refuses activation
	// envelopes (they carry the candidate-bound activation transcript, not the
	// per-message identity domain), so the certificate assembler verifies them
	// as a set instead; the sink is only installed while a ceremony is
	// collecting receipts and every delivered packet is re-verified there.
	tdilithium3DKGActivationMu   sync.Mutex
	tdilithium3DKGActivationSink chan []byte
	// tdilithium3DKGActivationPending retains inbound activation
	// acknowledgements that arrive while no exchange has its sink installed
	// (members start staggered; mirrors tdilithium3ResharePending on the
	// reshare path). Drained by installTDilithium3DKGActivationSink.
	tdilithium3DKGActivationPending [][]byte
	// tdilithium3DKGAdoptedCerts deduplicates gossip-delivered activation
	// certificates by content digest (guarded by tdilithium3DKGActivationMu).
	tdilithium3DKGAdoptedCerts map[[32]byte]struct{}
	// offlineTDilithium3AdoptionMu/offlineTDilithium3AdoptionEpoch serialize
	// the offline-ceremony adoption exchange: the epoch-transition callback
	// must never run the 60-second exchange inline (it would stall block
	// production), so the callback only starts/reports a background adoption.
	offlineTDilithium3AdoptionMu    sync.Mutex
	offlineTDilithium3AdoptionEpoch uint64
	// tdilithium3SealDeferredMu/tdilithium3SealDeferred hold the per-slot
	// deferred seal-start latches: a proposer's attempt announcement can
	// outrun the local block approval that creates the pending seal, and a
	// refused start used to strand the slot's whole signing session.
	tdilithium3SealDeferredMu sync.Mutex
	tdilithium3SealDeferred   map[uint64]tdilithium3SealDeferredStart
	// tdilithium3ShareCacheMu/tdilithium3ShareCache memoize the active v1
	// share: the seal executor's per-slot attempts each re-read and
	// re-verify the share store, and Windows bbolt file locks are
	// per-HANDLE — concurrent opens by one process stall, so bursts of
	// attempts starve themselves against the store. The cache is valid for
	// cachedShareTTL per read and is dropped eagerly by the activation
	// paths (the only writers of the active share).
	tdilithium3ShareCacheMu    sync.Mutex
	tdilithium3ShareCache      *dilithium3v1.LocalShare
	tdilithium3ShareCacheEpoch uint64
	tdilithium3ShareCacheAt    time.Time
	// tdilithium3EarlyCeremonyMu guards the early-ceremony beat state
	// (TSS-R3-B-1 lag fix, see tdilithium3_v1_early_ceremony.go):
	// tdilithium3EarlyCeremonyPending parks one activation certificate whose
	// ceremony completed before the chain reached its activation epoch, and
	// tdilithium3EarlyCeremonyAttemptEpoch records the last activation epoch
	// the early beat already attempted, so a failed attempt is not re-launched
	// on every slot tick.
	tdilithium3EarlyCeremonyMu           sync.Mutex
	tdilithium3EarlyCeremonyPending      *tdilithium3PendingActivation
	tdilithium3EarlyCeremonyAttemptEpoch uint64
	// tdilithium3AnchorMu/tdilithium3AnchorObserved hold the canonical-block
	// anchor observation of the fresh-sync bootstrap (TSS-R3-B-1 R-1 fix, see
	// tdilithium3_v1_anchor_bootstrap.go): the last anchor a canonical import
	// ADOPTED, used to keep group-signed headers off the wire while the active
	// ceremony key is not yet on the chain. Lazily allocated, so an unconfigured
	// node allocates nothing.
	tdilithium3AnchorMu       sync.Mutex
	tdilithium3AnchorObserved *tdilithium3CanonicalAnchorState
	// tdilithium3DKGEpochRosterStore is the lazily created finalized-epoch
	// validator roster sidecar (Dilithium3 v1 CNF-RSS "Finalized-Epoch
	// Validator Snapshot", option 2). It is nil until an epoch-boundary capture
	// or a roster lookup runs with the experimental gates open, so a production
	// node never creates or reads the file.
	tdilithium3DKGEpochRosterStore   *tdilithium3DKGEpochRosterStore
	tdilithium3DKGEpochRosterStoreMu sync.Mutex
	// reshareTransport is installed only for the current epoch-bound share
	// rotation and is separate from the initial-DKG transport.
	reshareTransport    *P2PReshareTransport
	resharePending      map[string][]*reshareWireMessage
	resharePendingBytes int
	reshareMu           sync.Mutex
	reshareRunMu        sync.Mutex
	tssPersistMu        sync.Mutex
	tssStateLoadErr     error
	// TSS-R7-08 (2026-09): when TSSDistributedDKG is enabled, distributed DKG
	// is NOT run synchronously in initRPC (which executes before startServices
	// creates the blockProducer and before the P2P mesh forms — that caused
	// participant-ID collisions and Round1 timeouts). Instead initRPC sets
	// dkgPending=true and skips the synchronous DKG; runDistributedDKGBackground
	// (launched after startServices) waits for peer connectivity + a resolvable
	// participant ID, then runs DKG with retries. The RPC-M1 fail-closed guard
	// treats dkgPending as a non-fatal "not ready yet" state.
	dkgPending bool
	// AUDIT (2026) TSS B-4: Track the current aggregator session to
	// prevent share misdelivery across sessions. Only the aggregator sets
	// this; participants accept shares only for this session.
	currentAggregatorSession []byte
	aggregatorSessionMu      sync.Mutex
	tssSessionRoutes         map[[32]byte]tssSessionRoute

	// AUDIT (2026) TSS- Per-(session, participant) last-seen
	// timestamp for Round2 private messages. The aggregator enforces strict
	// monotonic increase to reject intra-session replays (B-3/B-4 only
	// prevent cross-session/cross-participant misdelivery, not identical
	// ciphertext replay within the same session). Key layout:
	//   [0:32]   = sessionID
	//   [32:40]  = participantID (big-endian uint64)
	// Value = highest timestamp accepted so far. Cleared in cleanAggregatorSession.
	round2PrivateLastTS map[[40]byte]int64
	round2PrivateTSMu   sync.Mutex

	// Checkpoint manager for long-range attack protection
	checkpointManager *consensus.CheckpointManager

	// P1-1 (2026-07-14): Danksharding / DA committee engine.
	// nil when DA is disabled (config.Danksharding.Enabled=false).
	// Initialized in initDanksharding() after P2P host is available.
	danksharding *core.DankshardingEngine

	// Network
	p2pHost *p2p.Host

	// RPC
	rpcServer   *rpc.Server
	rateLimiter *rpc.RateLimiter // audit-fix M6-3: tracked for runtime rate-limit hot-reload
	wsServer    *rpc.WebSocketServer
	authManager *rpc.AuthManager // audit-fix INFO-3: tracked for lifecycle management
	api         *rpc.API         // tracked for late-injected ConsensusStakeUpdater
	// authReplayStore persists signatures already accepted by the
	// state-mutating RPC APIs so a restart cannot reopen a replay window.
	authReplayStore *rpc.AuthReplayStore

	// Metrics
	metricsServer *metrics.Server
	nodeMetrics   *metrics.NodeMetrics // Prometheus native metrics
	// R7-OBS-2 (2026-07-18): Pending DKG observation captured in initRPC
	// (which runs BEFORE initMetrics) and replayed into nodeMetrics once
	// initMetrics creates the Prometheus collectors. Using a deferred-
	// observation pattern instead of lazy-init avoids "duplicate metrics
	// collector registration" panics when initRPC is invoked from tests
	// that share the global Prometheus registry with prior test cases.
	pendingDKGObservation func(*metrics.NodeMetrics)

	// Genesis
	genesis      *Genesis
	genesisBlock *encoding.Block

	// Chain state
	currentBlock *encoding.Block
	chainID      uint64

	// Synchronization
	syncer        *Syncer
	privacyStore  *privacy.PrivacyStore // AUDIT (2026) R4-ZK-03: shared persistent nullifier store
	syncQueue     chan *encoding.Block
	syncBuf       []*encoding.Block
	syncBufMu     sync.Mutex
	syncBufSignal chan struct{}
	startTime     time.Time
	// R87-STATE-TRUST (2026-08-29): tracks whether this node's local state can
	// still be trusted to DERIVE blocks. Broken by a failed fork rollback or by
	// a long run of state-root mismatches; while broken the node keeps following
	// the network but refuses to produce. See node/state_trust.go.
	stateTrust *stateTrust
	// R60-SYNC (2026-08-18): timestamp of the last successful block insert
	// in blockInsertLoop. takeNextBlock uses this to distinguish "syncBuf is
	// full of blocks whose parents simply haven't arrived yet" (healthy, keep
	// them) from "the node has genuinely stalled" (clear + re-request).
	lastBlockInsert time.Time

	// R115-SYNCBUF-BOUND (2026-10-19): full-sync memory root cause. During
	// full-mode catch-up, multiple peers deliver overlapping 500-block
	// batches while blockInsertLoop re-executes blocks at only ~30-80/s.
	// blockProcessingLoop accepted every in-window block with NO dedup and NO
	// byte cap: a production sealer was measured holding 26,223 decoded blocks
	// (~1MB each after decode) => >10GB anonymous heap on a 24GB host that also
	// runs a 2.2GB anti-reclaim keepalive, wedging the whole OS twice. r113
	// capped the SENDING side (per-peer sendq bytes); this closes the RECEIVING
	// side with the same 256MB budget, enforced on the decoded block size so the
	// bound covers real heap cost, not message framing.
	//
	// syncBufSet makes in-window delivery idempotent: each block hash enters
	// the set at append time and leaves when the block leaves the buffer
	// (inserted, evicted or cleared), so the set can never outlive its block
	// and duplicate deliveries from overlapping peer batches cost O(1) map
	// lookups instead of O(buffer) memory.
	//
	// maxSyncBufBytes is the hard cap. On breach the oldest blocks are
	// dropped first (they are the least likely to still be processable once
	// the buffer has drifted that far ahead); checkSync re-requests whatever
	// was dropped, same as the existing stall-clear path.
	syncBufSet      map[string]struct{}
	syncBufBytes    int64
	maxSyncBufBytes int64
	// R116-SYNCBUF-HEIGHT-INDEX: height -> indices of buffered blocks at that
	// height. takeNextBlock previously scanned the WHOLE buffer calling
	// HasBlock per candidate — O(N) DB point-reads per insert, O(N^2) per
	// drain. With 300-400 buffered blocks during catch-up that dominated
	// insert throughput (~30 blocks/min at high occupancy vs 65/s when the
	// buffer stayed small). The index hands the hot path (currentH+1) in
	// O(1); the full scan stays as fallback for genesis-height blocks and
	// the no-parent debug path.
	syncBufByHeight map[uint64][]int

	// High Availability
	shutdownHandler *ha.ShutdownHandler
	healthServer    *ha.HealthServer
	recoveryManager *ha.RecoveryManager

	// Block production (dev mode)
	blockProducer *BlockProducer

	// Receipt cache: txHash → GasUsed (for accurate receipt queries).
	// Bounded by maxReceiptCacheEntries (FIFO eviction via receiptCacheOrder):
	// the authoritative receipts are durable in the block store (R35-P0-09),
	// so evicting old entries loses nothing.
	receiptCache      map[types.Hash]uint64
	receiptCacheOrder []types.Hash
	receiptCacheMu    sync.RWMutex

	// Frontend HTTP server
	frontendServer *http.Server

	// GraphQL HTTP server (separate port, configurable via QAU_GRAPHQL_ADDR env var)
	graphqlServer *http.Server

	// Light client components (optional, enabled via config.LightClientEnabled)
	headerSyncer   *lightclient.HeaderSyncer
	spvProver      *lightclient.SPVProver
	lightClientAPI *lightclient.LightClientAPI

	// Event bus for real-time event publishing (new block, new tx, new attestation)
	eventBus *event.TypeMux

	// Security Alerting
	alertManager *alerting.AlertManager

	// P3: Cross-chain Bridge (disabled by default, enable via QAU_ENABLE_BRIDGE=1)
	bridge        bridge.Bridge
	bridgeConfig  *bridge.BridgeConfig
	bridgeRelayer *bridge.MessageRelayer
	// P0-6 FIX (2026-07-13): persistent message store backed by bbolt.
	// Closed in Stop() to flush pending writes before process exit.
	bridgeStore *bridge.BoltMessageStore
	// P1-1/P1-2: Asset lock manager and HTTP API for bridge operations.
	assetLockManager *bridge.AssetLockManager
	bridgeAPI        *bridge.BridgeAPI
	// P1-5: SPV header verifier for cross-chain reorg detection.
	// bridgeSyncCommittee is the external-chain sync committee verifier
	// (QAU format, Dilithium3), stored on the Node so an external-chain
	// committee feed can update it. It is not populated by this node: the
	// local QAU committee is not the external chain's committee (R2-15).
	bridgeHeaderVerifier *bridge.BridgeHeaderVerifier
	bridgeSyncCommittee  *lightclient.SyncCommitteeVerifier

	// P3: L2 Rollup (disabled by default, enable via QAU_ENABLE_ROLLUP=1)
	rollupEngine *rollup.RollupEngine

	// P3: Sharding (disabled by default, enable via QAU_ENABLE_SHARDING=1)
	// P1-5 (2026-07-14): wires ShardManager into the node startup path.
	// shardStateStore and shardElectionVerifier are stored on the Node so
	// that P1-2 (block production loop) can inject them into newly-created
	// ShardChains via SetStateStore / SetElectionVerifier after CreateShard.
	shardManager          *consensus.ShardManager
	shardStateStore       *consensus.ShardStateStore
	shardElectionVerifier *consensus.ShardQPOSAdapter

	// proposerElectionVerifier is the R61/R88 producer-consumed election
	// verifier (nil in devMode). R88-E: BlockProducer.isProposerForSlot reads
	// IsEpochHealed from it to stand down from proposing on a diverged
	// schedule after the validator-side heal fired.
	proposerElectionVerifier *core.QPOSElectionVerifier
	// P1-2 (2026-07-14): ShardBlockProducer runs the shard block production
	// loop, attestation collection, and cross-shard message relay.
	shardProducer *ShardBlockProducer
	// P3-1 (2026-07-15): ShardMetrics exposes 8 Prometheus metrics for the
	// shard subsystem (qau_shard_* namespace). Held on Node so it can be
	// injected into new ShardChains created after startup.
	shardMetrics *consensus.ShardMetrics

	// P1-T1 (2026-07-14): MinistryRegistry singleton. Created once after QPOS
	// and ThreeChambersCoordinator are initialized. Held on Node so all
	// subsystems (RPC, BlockProducer, SlashingManager) share the same instance
	// instead of creating disposable copies on every call.
	ministryRegistry *consensus.MinistryRegistry

	// P1-T8 (2026-07-14): MinistryStateStore for persisting six ministry
	// state (personnel reputations, defense blacklist, revenue records,
	// justice cases, rites proposals, works shards/bridges) across restarts.
	// Created from BlockStore's DB after MinistryRegistry initialization.
	ministryStateStore *consensus.MinistryStateStore

	// NODE- Fork scheduling + data migration managers.
	// Initialized in initUpgrade() when config.Upgrade.Enabled=true.
	// nil when upgrade subsystem is disabled.
	forkManager      *upgrade.ForkManager
	migrationManager *upgrade.MigrationManager

	// P3: Quantum crypto modules (each independently disabled by default)
	mpcManager     *quantum.MPCManager
	zkVerifier     *quantum.ZKVerifier
	keyRotationMgr *quantum.KeyRotationManager
	qrng           *qrng.QRNG

	// NODE-R12-H01 (2026-07-20) FIX: QTD seal concurrency DoS protection.
	//
	// Audit finding: BroadcastQTDSealRequest / MsgTypeQTDPartialSeal had no
	// concurrency or per-peer rate limiting. Dilithium3 aggregate signing is
	// expensive (~50-200ms per attempt), so:
	//   (a) On the OUTBOUND side: requestQTDSeal spawns a goroutine per call
	//       (computeAndCompleteQTDSeal). Without a bound, a burst of slots
	//       could spawn unbounded goroutines and exhaust CPU.
	//   (b) On the INBOUND side: a malicious peer could spam
	//       MsgTypeQTDSealRequest / MsgTypeQTDPartialSeal messages, each
	//       triggering expensive Dilithium3 verification in
	//       qfs.SubmitPartialSeal.
	//
	// qtdSealSem is a counting semaphore (cap=MaxConcurrentQTDSeals).
	// Acquired in computeAndCompleteQTDSeal before doing aggregate work;
	// released on exit. Goroutines that cannot acquire within
	// qtdSealAcquireTimeout exit early (the slot tick will retry).
	//
	// qtdPeerRate is a per-peer sliding-window rate limiter for inbound
	// QTD seal messages. Peers exceeding qtdSealPerPeerMax within
	// qtdSealPerPeerWindow are rejected until the window resets. This is
	// defense-in-depth on top of the existing B-3/B-5 sender authentication
	// — even authenticated peers can be misconfigured or compromised to
	// flood the network.
	//
	// Both fields are lazily initialized (see ensureQTDSealLimiter) so that
	// tests that construct &Node{} directly without NewNode still work.
	qtdSealSem      chan struct{}
	qtdPeerRate     map[p2p.PeerID]*qtdPeerRateInfo
	qtdPeerRtMu     sync.Mutex
	qtdSealInFlight map[uint64]struct{}

	// R39-P3-03 (2026-08-02) FIX: panic-counter for blockInsertLoop's
	// per-iteration recover. The audit finding observes that the
	// existing recover continues the loop indefinitely — a malicious
	// peer can repeatedly inject blocks that panic ProcessBlock and
	// hold the node in a chronic drop-and-continue state, never making
	// forward progress. We track an atomic counter; once it crosses
	// panicRestartThreshold we log.Fatalf to let systemd / watchdog
	// restart the process from a clean state — occasionally prior
	// in-memory state may be subtly corrupt (e.g., a panic mid-SSTORE
	// could leave the StateDB with a half-mutated account) and a clean
	// restart via RecoverConsistency is safer than continuing.
	//
	// The threshold is configurable via QAU_PANIC_RESTART_THRESHOLD env
	// var (default panicRestartDefault=50). The counter is reset to 0
	// on every successful block insert via resetPanicCounterOnProgress
	// so a single slow patch of bad blocks doesn't accumulate toward
	// restart during otherwise-healthy operation.
	blockInsertPanicCount atomic.Uint64
	panicRestartThreshold int

	// R62×R38-SNAP-PIVOT-MARKER: set by reconcileSnapPivotState (initState)
	// when the durable state failed verification against the snap pivot
	// marker and was wiped for a from-genesis full replay. Forces full sync
	// mode at syncer construction so the re-applied genesis replays every
	// block instead of re-entering snap.
	forceFullSyncAfterStateReset bool

	// VOXY-R2-LENIENT-BOOT: counts boot-time provenance reconciliation
	// drifts (persisted root != anchor header root at the committed height)
	// that were tolerated because StateRootLenient is on. The runtime
	// analog is the syncer's stateRootMismatches counter (R97g lenient
	// posture). A nonzero value means this node booted on a state root the
	// canonical chain never carried — observable via StateProvenanceDriftTotal.
	stateProvenanceDriftTotal atomic.Uint64

	// R79-STAKING-RESYNC (2026-08-28): blockInsertLoop skips the per-block
	// staking sync while the syncer is active (see the `!IsSyncing()` guard),
	// but nothing ever replayed those skipped blocks, so a stake/unstake tx
	// applied during a sync window was lost from stakingManager AND from the
	// QPOS validator set on that node forever (syncStakingFromChain only ran
	// once, at startup). Nodes then held DIFFERENT validator sets, elected
	// different proposers for the same slot, and the chain forked at every
	// slot. stakingResyncPending records "a staking tx was skipped"; the next
	// block processed with the syncer idle triggers exactly one full
	// syncStakingFromChain rescan (guarded by stakingResyncRunning).
	stakingResyncPending atomic.Bool
	stakingResyncRunning atomic.Bool
	// R131-BLOCK-SIG: set when a block carrying a ValidatorKey op was committed
	// while far behind (the live hook is skipped in that window). A full
	// registry replay from the block store runs once the node catches up.
	validatorKeysResyncPending   atomic.Bool
	validatorKeysResyncRunning   atomic.Bool
	validatorKeysResyncLastCheck atomic.Int64
	// vkMu serializes live ValidatorKey op application with a full registry
	// replay so a far-behind resync cannot drop a concurrent rotation/revoke.
	vkMu sync.Mutex
	// GHSA-j5w9: unix timestamp of the last rescan attempt. A node whose
	// receipt frontier is still behind re-queues the rescan on every block;
	// the truncated scan is cheap but must not run per-block.
	stakingResyncLastAttempt atomic.Int64

	// R81-STAKING-DEDUPE (2026-08-28): block hashes whose staking side effects
	// were already applied. syncStakingFromBlock is reachable from three call
	// sites (block producer postCommit, blockInsertLoop, and the sync insert
	// path) and StakingManager.AddStakeFromTx adds to the existing stake, a
	// block delivered twice double-counts its stake. That can leave one node
	// retaining a validator after its peers have removed it, causing the
	// validator sets to diverge.
	appliedStakingBlocks   map[types.Hash]struct{}
	appliedStakingOrder    []types.Hash
	appliedStakingBlocksMu sync.Mutex

	// R86-STAKING-SCAN-CHECKPOINT: serializes the cold-start staking scan and
	// the periodic checkpoint advance, both of which read the block store and
	// rewrite the scan checkpoint file. Held across the whole scan so the
	// periodic advancer (TryLock) skips ticks while a full scan is running.
	stakingScanMu sync.Mutex
	// stakingScanBlocksRead counts every block body the staking scan has read
	// since the Node was created; restarts diff it to prove the incremental
	// resume only touched the blocks above the checkpoint.
	stakingScanBlocksRead atomic.Uint64

	// R80-COLDSTART-DEADLOCK (2026-08-28): epoch of block 1, cached. Used to
	// decide whether the epoch-2 VRF accumulator the QPOS proposer schedule
	// needs could possibly exist on this chain yet. A chain whose genesis
	// timestamp lies in the past starts at a high epoch, so right after a
	// reset no node can be schedule-ready and the cold-start guard would
	// deadlock block production.
	firstBlockEpoch      atomic.Uint64
	firstBlockEpochKnown atomic.Bool

	// Lifecycle
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu      sync.RWMutex
	running bool
}

// NewNode creates a new Quantaureum node
func NewNode(cfg *Config) (*Node, error) {
	if cfg == nil {
		cfg = DefaultConfig()
	}

	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}

	// MEMORY-BUDGET FIX: honor the operator's Go soft memory limit before
	// any heavy allocation (state recovery and the sync replay allocate
	// hundreds of MB early). Opt-in via QAU_GOMEMLIMIT_MB; no-op when unset.
	applyGOMELimitFromEnv()

	ctx, cancel := context.WithCancel(context.Background())

	// M4-F4: pin the epoch-reward index ordering for this process. The switch
	// is process-wide because both the producing path (block_producer) and the
	// verifying path (syncer) must translate census indices identically. A
	// value of 0 keeps the legacy live-order translation.
	SetEpochRewardsCanonicalOrderActivation(cfg.EpochRewardsCanonicalOrderActivationEpoch)
	state.SetTxScopedOriginalStorageEnabled(cfg.TxScopedOriginalStorageEnabled)
	precompiled.SetMultisigV2GasPricingEnabled(cfg.MultisigV2GasPricingEnabled)
	consensus.SetProposerFallbackV2Enabled(cfg.ProposerFallbackV2Enabled)

	// M4-F4 fork guard: chain history produced before this epoch was settled
	// under the legacy live-order index domain. Replaying it with the value
	// armed derives a different state root at the first non-zero epoch-boundary
	// reward and forks from the canonical chain (v0.2.0 fleet incident,
	// 2026-12-19). Arming therefore requires a fully coordinated network-wide
	// activation; warn loudly so a stale or divergent value cannot slip in.
	if cfg.EpochRewardsCanonicalOrderActivationEpoch != 0 {
		nodeLog.Warn("epochRewardsCanonicalOrderActivationEpoch is armed (%d): "+
			"epochs at or after it derive epoch rewards in the canonical "+
			"address-sorted index domain, while all chain history before it was "+
			"settled under the legacy live-order domain. Replaying history with "+
			"this value enabled diverges from the canonical chain at the first "+
			"non-zero epoch-boundary reward. This value must be armed on every "+
			"node of the network in the same coordinated activation, or set to 0.",
			cfg.EpochRewardsCanonicalOrderActivationEpoch)
	}

	// CENSUS-PROP-STRICT: gate the strict census-proposer semantics behind a
	// network-coordinated activation epoch. The switch is process-wide for
	// the same reason: replay, sync verification, and production must derive
	// epoch-boundary rewards identically. 0 keeps the legacy lenient
	// semantics for every epoch, which is what from-zero replay of chain
	// history requires until the network arms the strict semantics.
	consensus.SetEpochRewardsCensusPropStrictActivation(cfg.EpochRewardsCensusPropStrictActivationEpoch)

	// CENSUS-SIGNING-INDEX: v2 census wire format (magic + per-attestation
	// signing index) is gated behind a coordinated activation epoch. 0 keeps
	// legacy v1 bytes so mixed old/new fleets do not fork at a boundary block.
	consensus.SetEpochRewardsCensusSigningIndexActivation(cfg.EpochRewardsCensusSigningIndexActivationEpoch)

	// R123-GHSA-x52v: bind the QTD sealer list into the signed seal message
	// from the configured epoch onward. Process-wide so producing, validating
	// and replay paths verify the same message format. 0 keeps the legacy
	// unbound message.
	consensus.SetQTDSealerBindingActivation(cfg.QTDSealerBindingActivationEpoch)

	// R8-GHSA-gqc7-vg24-fxj6: unique VRF output derivation from the configured
	// epoch onward; process-wide so producer, validation and replay agree.
	consensus.SetVRFUniqueOutputActivation(cfg.VRFUniqueOutputActivationEpoch)

	// R8-GHSA-mf75-3m76-43c8: strict epoch-boundary census presence/settlement
	// and stake-backed inactivity penalties; process-wide for determinism.
	consensus.SetEpochRewardsCensusPresenceActivation(cfg.EpochRewardsCensusPresenceActivationEpoch)

	// R9-GHSA-cgm6-j7c3-fvjc: strict header finality checkpoint bounds and
	// no unverified header-finality adoption from the configured epoch.
	consensus.SetFinalityHeaderEvidenceActivation(cfg.FinalityHeaderEvidenceActivationEpoch)

	// CENSUS-VERIFY (GHSA-vgrq-2x72-7m5h): gate fail-closed census signature
	// verification behind a network-coordinated activation epoch, same
	// rationale as CENSUS-PROP-STRICT above: replay, sync verification, and
	// production must reach identical settlement verdicts. 0 keeps the legacy
	// unverified settlement for every epoch, which is what from-zero replay
	// of chain history requires until the network arms the verification.
	consensus.SetEpochRewardsCensusVerifyActivation(cfg.EpochRewardsCensusVerifyActivationEpoch)

	// CENSUS-PROPOSER-VERIFY: bind census proposer-table entries to the
	// deterministic elected proposer per slot from the configured epoch
	// onward. 0 keeps the legacy range-only check for historical replay.
	consensus.SetEpochRewardsCensusProposerVerifyActivation(cfg.EpochRewardsCensusProposerVerifyActivationEpoch)

	// R131-BLOCK-SIG: enforce epoch-bounded session-key and revocation
	// resolution on block proposal signatures from the configured epoch
	// onward. 0 preserves the legacy base-key path for historical replay.
	consensus.SetBlockSessionKeyEnforcementActivation(cfg.BlockSessionKeyEnforcementActivationEpoch)

	// EPOCH-PENALTY-ATOMICITY: record strict epoch stake debits in state
	// storage and apply them to QPOS only after block acceptance. 0 preserves
	// legacy immediate behavior for historical replay.
	consensus.SetEpochPenaltyStateAtomicityActivation(cfg.EpochPenaltyStateAtomicityActivationEpoch)

	// R136-PROPOSER-ROOT-SELF-CHECK: gate the producer's empty-block root
	// self-check behind a network-coordinated activation epoch. 0 keeps the
	// legacy stamp-and-sign behavior for every epoch. See
	// node/proposer_root_selfcheck.go.
	SetProposerRootSelfCheckActivation(cfg.ProposerRootSelfCheckActivationEpoch)

	// Initialize shutdown handler
	shutdownTimeout := time.Duration(cfg.ShutdownTimeout) * time.Second
	if shutdownTimeout == 0 {
		shutdownTimeout = 30 * time.Second
	}
	shutdownHandler := ha.NewShutdownHandler(&ha.ShutdownConfig{
		Timeout: shutdownTimeout,
	})

	// Initialize recovery manager
	recoveryManager := ha.NewRecoveryManager(&ha.RecoveryManagerConfig{
		CheckInterval: 10 * time.Second,
		MaxRetries:    3,
		RetryInterval: 5 * time.Second,
	})

	node := &Node{
		config:          cfg,
		configPath:      cfg.sourcePath, // audit-fix M6-3: enable config hot-reload from the source file
		ctx:             ctx,
		cancel:          cancel,
		shutdownHandler: shutdownHandler,
		recoveryManager: recoveryManager,
		receiptCache:    make(map[types.Hash]uint64),
		eventBus:        event.NewTypeMux(),
		// TSS- per-(session, participant) Round2 private replay defense.
		// Lazily populated on first use; entries cleared when a session is cleaned.
		round2PrivateLastTS: make(map[[40]byte]int64),
		// NODE-R12-H01: QTD seal concurrency + per-peer rate limit.
		// Initialized eagerly here so the hot path never has to check nil;
		// tests that construct &Node{} directly use ensureQTDSealLimiter
		// for lazy init.
		qtdSealSem:  make(chan struct{}, MaxConcurrentQTDSeals),
		qtdPeerRate: make(map[p2p.PeerID]*qtdPeerRateInfo),

		// R87-STATE-TRUST (2026-08-29): starts trusted; broken only by a failed
		// fork rollback or a sustained state-root mismatch streak.
		stateTrust: newStateTrust(),

		// R39-P3-03 (2026-08-02) FIX: blockInsertLoop panic-counter threshold.
		// Default 50 — a malicious peer that can panic the block-processing
		// path 50 times without an intervening successful insert will
		// trigger a process restart. Operators can tune via
		// QAU_PANIC_RESTART_THRESHOLD env var (integer >= 1); invalid /
		// unparseable values fall back to the default.
		panicRestartThreshold: parsePanicRestartThreshold(50),
		// R60-SYNC (2026-08-18): seed lastBlockInsert at startup so the
		// stall gate in takeNextBlock starts counting from node boot rather
		// than from the zero value (which would read as "stalled" instantly).
		lastBlockInsert: time.Now(),
	}

	// Initialize health server if enabled
	if cfg.HealthEnabled {
		node.healthServer = ha.NewHealthServer(&ha.HealthServerConfig{
			Addr:            cfg.HealthAddr,
			Version:         "1.0.0",
			ShutdownHandler: shutdownHandler,
		})
	}

	return node, nil
}

// parsePanicRestartThreshold reads QAU_PANIC_RESTART_THRESHOLD from the
// environment, parses it as an integer, and returns it. The defaultValue
// is returned when:
//   - the env var is unset;
//   - the parsed integer < 1 (a zero or negative threshold would disable
//     the safety entirely).
//
// R39-P3-03 (2026-08-02): the threshold caps how many consecutive panic-
// recovered block inserts can occur before the node process restarts via
// log.Fatalf (which calls os.Exit(1) — systemd / watchdog recovers).
//
// We deliberately do NOT support a "disable" setting — the audit's
// finding is that the bare-recover-then-continue pattern leaves the
// node vulnerable to chronic-injection DoS; an operator who genuinely
// wants to disable the restart needs to set a very high threshold
// (e.g., math.MaxInt32), not 0.
func parsePanicRestartThreshold(defaultValue int) int {
	v := os.Getenv("QAU_PANIC_RESTART_THRESHOLD")
	if v == "" {
		return defaultValue
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 {
		return defaultValue
	}
	return n
}

// shouldRestartAfterPanic decides whether the blockInsertLoop panic-counter
// has crossed the threshold and the node SHOULD restart the process. The
// helper is extracted from the per-iteration recover block so the threshold
// decision is unit-testable WITHOUT triggering the production os.Exit(3)
// (the test would otherwise kill the test process).
//
// R39-P3-03 (2026-08-02) audit finding: the bare-recover-then-continue
// pattern leaves the node vulnerable to chronic-injection DoS — a
// malicious peer can repeatedly inject blocks that panic ProcessBlock
// and hold the node in a drop-and-continue state. The threshold caps
// how many CONSECUTIVE panic-recovered block inserts can occur before
// the node restarts; the counter is reset to 0 on every successful
// insert (see the Store(0) at the bottom of the per-iteration func
// body in blockInsertLoop), so the threshold is a "consecutive-panic
// budget", not a "lifetime crash budget".
//
// Returns true when:
//   - threshold <= 0 (defensive: a future refactor that drops the NewNode
//     initialization would otherwise disable the safety; we fall back to
//     the documented default of 50) AND count >= 50; OR
//   - threshold > 0 AND count >= threshold.
//
// Returns false otherwise (panic count is below threshold; keep going).
func shouldRestartAfterPanic(count uint64, threshold int) bool {
	// Defensive threshold fallback — see comment.
	effectiveThreshold := threshold
	if effectiveThreshold <= 0 {
		effectiveThreshold = 50
	}
	return int(count) >= effectiveThreshold
}

// Start starts the node and all its components
func (n *Node) Start() error {
	n.mu.Lock()
	defer n.mu.Unlock()

	if n.running {
		return ErrNodeAlreadyRunning
	}

	// FIX: If Start() fails midway, already-initialized components
	// (database, P2P, consensus, etc.) must be cleaned up to prevent
	// resource leaks. Stop() cannot be used because it checks n.running
	// (still false during Start). This defer calls cleanupPartialInit on
	// any error return, which performs the same nil-checked teardown as
	// Stop() but without the running guard.
	startFailed := true
	defer func() {
		if startFailed {
			nodeLog.Warn("Start() failed, cleaning up partially initialized components")
			n.cleanupPartialInit()
		}
	}()

	// audit-fix R3-Info-3: configure structured logging from node config
	InitLogging(n.config.LogLevel, n.config.LogFormat)

	// CRITICAL SECURITY FIX: DevMode bypasses PoW verification (p2p/host.go:1039-1043, 1073).
	// PoW is a critical Sybil resistance mechanism. When DevMode is enabled:
	//   - verifyPeerProofOfWork() skips PoW verification entirely (line 1039-1043)
	//   - generatePoWNonce() returns a trivial nonce of 42 (line 1073)
	// This is a CRITICAL security vulnerability if ever used in production, as it would
	// allow an attacker to create arbitrary fake peers without computing real PoW.
	//
	// DevMode should ONLY be used in isolated local development environments with NO
	// network exposure. This check ensures the node fails FAST at startup rather than
	// operating in an insecure state.
	//
	// Reference: p2p/host.go:1039-1043, 1073
	if err := n.validateProductionConfig(); err != nil {
		// P2-14 FIX: Use Error logging instead of Fatal to allow graceful shutdown.
		// Fatal calls os.Exit(1) immediately, skipping defers and connection cleanup.
		// The error is returned so the caller can initiate a proper shutdown.
		nodeLog.Error("SECURITY VALIDATION FAILED: %v", err)
		nodeLog.Error("The node cannot start when DevMode bypasses security controls.")
		nodeLog.Error("If you are running a production node, this is a configuration error.")
		nodeLog.Error("If you are developing locally, ensure DevMode is only used in isolated environments.")
		return fmt.Errorf("production config validation failed: %w", err)
	}

	// Initialize data directory
	if err := n.initDataDir(); err != nil {
		return fmt.Errorf("failed to initialize data directory: %w", err)
	}

	// AUDIT (2026) R4-ZK-03: Initialize the shared persistent privacy store
	// early so all executor call sites (replay, sync, block production) can
	// share a single BoltDB file handle. Opening multiple handles to the same
	// BoltDB file causes lock errors.
	ps, psErr := privacy.NewPrivacyStore(n.config.DataDir)
	if psErr != nil {
		nodeLog.Warn("failed to open privacy store (non-fatal, using in-memory nullifiers): %v", psErr)
	} else {
		n.privacyStore = ps
	}

	// Initialize database
	if err := n.initDatabase(); err != nil {
		return fmt.Errorf("failed to initialize database: %w", err)
	}

	// Load genesis
	if err := n.loadGenesis(); err != nil {
		return fmt.Errorf("failed to load genesis: %w", err)
	}

	// Configure consensus globals derived from config/genesis.
	// audit-fix C-1: set genesis time from genesis config so all nodes compute identical slots.
	if n.genesis != nil {
		consensus.SetGenesisTime(int64(n.genesis.Timestamp))
	}
	// audit-fix C-2: set attestation network ID to prevent cross-chain attestation replay.
	if n.config.NetworkID == 0 {
		return fmt.Errorf("networkID must be configured")
	}
	consensus.SetAttestationNetworkID(n.config.NetworkID)

	// audit-fix C-2: freeze consensus parameters after configuration is finalized
	// to prevent runtime tampering.
	consensus.FreezeGenesisTime()
	consensus.FreezeAttestationNetworkID()

	// audit-fix C-1: Validate genesis time for production.
	// In non-dev mode, ensure genesis time was explicitly configured.
	if !n.config.DevMode {
		if err := consensus.ValidateGenesisTimeForProduction(); err != nil {
			if n.config.NetworkID == MainnetNetworkID {
				return fmt.Errorf("genesis time validation failed on mainnet: %w", err)
			}
			// Non-mainnet: warn but continue (testnets may be reset often).
			nodeLog.Warn("Genesis time validation: %v", err)
		}
	}

	// NODE-FIX: Wire upgrade/fork scheduling + migrations.
	// Must run after initDatabase (needs db handle) and after loadGenesis
	// (needs n.chainID for ChainID cross-check). Runs before initConsensus
	// so consensus/validation code can consult fork rules via ForkManager().
	if err := n.initUpgrade(); err != nil {
		return fmt.Errorf("failed to initialize upgrade subsystem: %w", err)
	}

	// R10-03: PruningConfig.Enabled is true in DefaultConfig and --prune defaults to
	// true, yet no pruner is constructed anywhere in this build. The fact belongs in
	// the log as well as the banner — an operator whose disk is filling up needs it
	// recorded where the growth is observable, not only on the terminal at startup.
	if n.config.PruningConfig.Enabled && !PruningImplemented {
		nodeLog.Warn("%s", PruningStatusLine(n.config.PruningConfig))
	}

	// Initialize state
	if err := n.initState(); err != nil {
		return fmt.Errorf("failed to initialize state: %w", err)
	}

	// Verify genesis StateRoot matches (computed in loadGenesis already)
	if n.genesisBlock != nil && n.stateDB != nil && !n.stateAlreadyPersisted {
		stateRoot := n.stateDB.Root()
		nodeLog.Info("Genesis StateRoot verification: computed=%x genesis=%x match=%v",
			stateRoot[:16], n.genesisBlock.Header.StateRoot[:16], stateRoot == n.genesisBlock.Header.StateRoot)
		if stateRoot != (types.Hash{}) && n.genesisBlock.Header.StateRoot != stateRoot {
			nodeLog.Warn("Genesis StateRoot MISMATCH after initState! computed=%x genesis=%x — this should not happen",
				stateRoot[:8], n.genesisBlock.Header.StateRoot[:8])
		}
	}

	// Replay historical blocks to restore state ONLY if state was not persisted.
	// With BoltDB persistence, state survives restarts — replaying would double-apply transactions.
	if !n.stateAlreadyPersisted {
		if err := n.replayBlocksToRestoreState(); err != nil {
			// R10-01: this used to be a Warn the rest of the boot path then forgot.
			// The replay is the only thing that can prove the restored state matches
			// the head, so a failure here means the node is carrying state nobody has
			// verified. Boot still proceeds, on the same recovery contract as the
			// persisted-state anchor in R45-STATE-PERSIST-FIX: state stays unverified,
			// IsStateReady() keeps the producer from building, and the syncer's
			// rebuildState owns the repair. But the outcome is now logged as the error
			// it is instead of being filed under "failed to replay blocks".
			nodeLog.Error("R10-01: startup state restoration did NOT yield a head-verified state: %v — state stays unverified; the producer will not build until IsStateReady() passes and the syncer's rebuild owns recovery", err)
		}
	} else {
		nodeLog.Info("State loaded from persistent storage, skipping block replay")
	}

	// Initialize transaction pool
	if err := n.initTxPool(); err != nil {
		return fmt.Errorf("failed to initialize transaction pool: %w", err)
	}

	// Initialize consensus
	if err := n.initConsensus(); err != nil {
		return fmt.Errorf("failed to initialize consensus: %w", err)
	}

	// Sync staking data from chain
	nodeLog.Info("About to sync staking data, blockStore=%v, stakingManager=%v", n.blockStore != nil, n.stakingManager != nil)
	if err := n.syncStakingFromChain(); err != nil {
		if errors.Is(err, errStakingReceiptsPending) {
			// GHSA-j5w9: the scan stopped at the receipt frontier (blocks
			// staged by fast sync but not yet re-executed locally). Coverage
			// up to the frontier is applied; queue the R79 rescan so the tail
			// completes once the state rebuild has persisted the receipts.
			n.stakingResyncPending.Store(true)
			nodeLog.Info("staking rescan deferred at boot: execution receipts pending (R79 rescan will complete it)")
		} else {
			nodeLog.Warn("failed to sync staking data: %v", err)
			// Continue anyway, staking will be empty but node can still run
		}
	}

	// Load staking data from file backup (for qau_stake RPC-based staking that
	// doesn't create on-chain transactions). Chain data takes priority.
	stakingFile := filepath.Join(n.config.DataDir, "staking.json")
	n.stakingManager.SetPersistencePath(stakingFile)
	if err := n.stakingManager.LoadFromFile(stakingFile); err != nil {
		nodeLog.Warn("failed to load staking data from file: %v", err)
	}

	// Start periodic staking data persistence (every 30s)
	n.startStakingPersistence(stakingFile)

	// R86: keep the staking scan checkpoint near the chain tip so later
	// restarts resume incrementally instead of rescanning from genesis.
	n.startStakingScanCheckpointing()

	// R4-RES: push the node height to the governance manager so that the
	// cleanupLoop's auto-expire branch (R14-LOW) actually runs. Without
	// this, GetCurrentHeight stays at 0 and active proposals that passed
	// EndHeight are never marked Expired.
	n.startGovernanceHeightSync()

	// Initialize optimization modules
	if err := n.initOptimizations(); err != nil {
		return fmt.Errorf("failed to initialize optimizations: %w", err)
	}

	// Initialize P2P network
	if err := n.initP2P(); err != nil {
		return fmt.Errorf("failed to initialize P2P network: %w", err)
	}

	// P1-1 (2026-07-14): Initialize danksharding / DA committee engine.
	// Must run after initP2P (needs P2P host for cross-node DAS sampling)
	// and before initRPC (so DA RPC handlers can be registered if added).
	// Non-fatal: when DA is disabled, this is a no-op.
	if err := n.initDanksharding(); err != nil {
		nodeLog.Warn("Danksharding initialization warning: %v", err)
	}

	// Initialize light client (optional, enabled via config.LightClientEnabled).
	// Must run before initRPC so handlers can be registered with the RPC server.
	n.initLightClient()

	// Initialize P3 features (bridge, rollup, quantum crypto).
	// All are disabled by default; enable via environment variables.
	// Failures are non-fatal except for an explicitly enabled rollup, which
	// fails fast (R2-08).
	if err := n.initP3Features(); err != nil {
		return fmt.Errorf("P3 features initialization: %w", err)
	}

	// Initialize RPC server
	if err := n.initRPC(); err != nil {
		return fmt.Errorf("failed to initialize RPC server: %w", err)
	}

	// Start syncer
	if err := n.initSyncer(); err != nil {
		return fmt.Errorf("failed to initialize syncer: %w", err)
	}

	// Initialize history expirer. Block-history pruning is unsupported in this
	// release (R30 F4): deleting blocks below the tip breaks store continuity
	// (FindContinuousTip scans upward from height 1 and stops at the first gap,
	// so the next restart truncates the chain) and leaves a restored finality
	// checkpoint without the blocks it is anchored to. Start() therefore refuses
	// while it is enabled; the QAU_HISTORY_EXPIRY gate is kept so an operator who
	// opts in gets an explicit error instead of silence.
	histCfg := DefaultHistoryExpirationConfig()
	histCfg.Enabled = os.Getenv("QAU_HISTORY_EXPIRY") == "1"
	n.historyExpirer = NewHistoryExpirer(histCfg, &blockStoreReaderAdapter{blockStore: n.blockStore})
	if err := n.historyExpirer.Start(); err != nil && !errors.Is(err, ErrHistoryExpirationDisabled) {
		nodeLog.Error("History expirer not started: %v", err)
	}

	// Initialize high availability components
	if err := n.initHA(); err != nil {
		return fmt.Errorf("failed to initialize HA components: %w", err)
	}

	// Initialize metrics server
	if err := n.initMetrics(); err != nil {
		return fmt.Errorf("failed to initialize metrics server: %w", err)
	}

	// Initialize security alerting system
	if err := n.initAlerting(); err != nil {
		return fmt.Errorf("failed to initialize alerting system: %w", err)
	}

	// Start background services
	// BRDG-FIX (2026-07-16): propagates startup errors from
	// startServices (e.g., header verifier misconfiguration on mainnet)
	// to abort node startup with a clear error.
	if err := n.startServices(); err != nil {
		return fmt.Errorf("failed to start services: %w", err)
	}

	// TSS-R7-09 (2026-09): wire the syncer's validator address + SIGNING key
	// NOW, after startServices has created the blockProducer. initSyncer runs
	// at line ~848 (before startServices), where n.blockProducer is still nil,
	// so the setter block there is a no-op — the validator↔PeerID mapping was
	// never populated, which silently broke TSS/DKG sender validation. Re-wire
	// here with the now-ready blockProducer so status broadcasts are signed and
	// peers register the mapping. No-op for non-validators.
	if n.syncer != nil && n.blockProducer != nil {
		n.syncer.SetValidatorAddress(n.blockProducer.ValidatorAddr())
		if vk := n.blockProducer.ValidatorKey(); vk != nil {
			if pub, perr := vk.PublicKeySafe(); perr == nil && pub != nil {
				n.syncer.SetValidatorSigner(vk, pub.Bytes())
				nodeLog.Info("TSS-R7-09: syncer validator signer wired (addr=%x) — status broadcasts now signed for validator↔peer discovery",
					n.blockProducer.ValidatorAddr().Bytes()[:6])
			}
		}
	}

	// TSS-R7-08 (2026-09): launch the deferred distributed-DKG task now that
	// startServices has created the blockProducer (needed to resolve this
	// node's participant ID) and the P2P host is accepting peers. The task
	// waits for peer connectivity + a resolvable participant ID, then runs
	// the multi-round DKG with retries. Non-blocking: node startup completes
	// while DKG converges in the background (liveness continues; finality
	// waits for the group key). No-op unless TSSDistributedDKG is enabled.
	if n.dkgPending {
		go n.runDistributedDKGBackground()
	}

	// P2P-R12-CRIT-001 (2026-07-20) FIX: wire up the Dilithium3 payload
	// signature verifier for both direct-P2P and GossipSub paths. MUST run
	// after startServices() because vote/attestation verification requires
	// blockProducer.QPOS() to be initialized. Safe to call when P2P is
	// disabled (the method no-ops if p2pHost is nil).
	n.initP2PSignatureVerifier()

	// P2P-R13-CRIT-004 (2026-07-21) FIX: Start the P2P host AFTER the
	// signature verifier is wired. Previously initP2P() called Start()
	// immediately, opening a multi-second TOCTOU window where the host
	// accepted connections but payloadVerifier was nil → signature
	// verification was silently skipped (fail-open). Now Start() happens
	// only after the verifier is in place, so every incoming message from
	// the very first connection is signature-checked.
	if err := n.startP2P(); err != nil {
		return fmt.Errorf("failed to start P2P host after verifier wiring: %w", err)
	}

	// Mark node as ready for health checks
	if n.healthServer != nil {
		n.healthServer.SetReady(true)
	}

	startFailed = false //  clear flag so defer does not clean up
	n.running = true

	// audit-fix M6-3: start config hot-reload (file watcher + SIGHUP handler).
	// No-op when the node was started without a config file (default/in-memory).
	n.startConfigHotReload()

	// R33 (2026-11-01): whole-chain parent-linkage verification in the
	// background. The startup scan verifies only the recent window (R32c);
	// this one-shot pass covers every height without blocking boot and
	// without holding the store lock. Detection fails closed
	// (markStateTrustBroken) — deep damage is never auto-repaired while
	// running.
	n.startDeepIntegrityCheck()

	return nil
}

// Stop stops the node gracefully
// getTSSPassword returns the password used for TSS key share encryption.
// SECURITY (audit-fix): Removed hardcoded default password. If no password
// is configured, returns an error —TSS encryption is mandatory.
// A public default password makes the encryption completely ineffective.
func (n *Node) getTSSPassword() ([]byte, error) {
	if n.config.ValidatorKeyPassword != "" {
		return []byte(n.config.ValidatorKeyPassword), nil
	}
	// Check environment variable
	if envPwd := os.Getenv("QAU_VALIDATOR_KEY_PASSWORD"); envPwd != "" {
		// AUDIT (2026) L-04: environment variables are readable via
		// process tables/core dumps on most platforms. Warn operators toward
		// the password-file path (which has strict 0600 semantics).
		nodeLog.Warn("SECURITY: TSS/validator password supplied via QAU_VALIDATOR_KEY_PASSWORD environment variable — prefer ValidatorPasswordFile (env values can leak through process listings or crash dumps)")
		return []byte(envPwd), nil
	}
	// Check password file
	if n.config.ValidatorPasswordFile != "" {
		if data, err := os.ReadFile(n.config.ValidatorPasswordFile); err == nil {
			pwd := strings.TrimSpace(string(data))
			if pwd != "" {
				return []byte(pwd), nil
			}
		}
	}
	return nil, fmt.Errorf("TSS encryption password not configured —set QAU_VALIDATOR_KEY_PASSWORD env var or ValidatorPasswordFile in config (audit-fix)")
}

// closeAuthReplayStore releases the persistent RPC replay cache. Safe to call
// multiple times and before the store was ever opened.
func (n *Node) closeAuthReplayStore() {
	if n.authReplayStore == nil {
		return
	}
	if err := n.authReplayStore.Close(); err != nil {
		nodeLog.Error("Failed to close auth replay store: %v", err)
	}
	n.authReplayStore = nil
}

func (n *Node) Stop() error {
	n.mu.Lock()
	if !n.running {
		n.mu.Unlock()
		return ErrNodeNotRunning
	}
	n.running = false
	n.mu.Unlock()

	if n.healthServer != nil {
		n.healthServer.SetReady(false)
	}

	// R40-P1-07 / R40-P2-06 (2026-08-03): cancel any in-flight post-sync
	// re-verification sweep goroutine BEFORE we cancel the node context / tear
	// down consensus state. Without this the sweep would keep touching the
	// electionVerifier / QPOS snapshot after they are released on shutdown.
	if n.blockValidator != nil {
		n.blockValidator.Stop()
	}

	n.cancel()

	// Close the cached Dilithium3 signing journals after the node context is
	// canceled, so every seal session has stopped touching them first.
	n.closeTDilithium3SigningJournals()

	// SECURITY (audit-fix): Persist TSS key shares on graceful
	// shutdown with AES-256-GCM encryption. No hardcoded password.
	if n.tssManager != nil && n.config.TSSKeyShareFile != "" {
		if err := n.persistTSSKeyState(); err != nil {
			nodeLog.Error("Failed to persist encrypted TSS state: %v", err)
		}
	}

	if n.shutdownHandler != nil {
		n.shutdownHandler.Shutdown()
	}

	if n.healthServer != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		n.healthServer.Stop(ctx)
		cancel()
	}

	if n.recoveryManager != nil {
		n.recoveryManager.Stop()
	}

	if n.metricsServer != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		n.metricsServer.Stop(ctx)
		cancel()
	}

	if n.rpcServer != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		n.rpcServer.Stop(ctx)
		cancel()
	}

	if n.wsServer != nil {
		n.wsServer.Stop()
	}

	// R4-05: the replay store backs every signed RPC namespace, and the
	// WebSocket transport dispatches the same handlers as HTTP. It has to be
	// released after BOTH transports stopped serving, otherwise a request still
	// in flight would use a closed store (Reserve now fails closed with
	// ErrAuthReplayStoreClosed rather than dereferencing the released handle).
	n.closeAuthReplayStore()

	// R14-MED (2026-07-21): P2P host shutdown was previously here (before
	// blockProducer/QPOS). This caused a window where blockProducer/QPOS
	// could still attempt to broadcast blocks/votes/attestations via the
	// now-stopped P2P host, potentially causing panics or error-log spam
	// during shutdown. P2P stop is now moved to AFTER blockProducer/QPOS
	// stop (see below). syncer/snapSyncer/historyExpirer/bundler/governance
	// can still be stopped in their current order — they do not broadcast
	// via P2P during shutdown.

	if n.syncer != nil {
		n.syncer.Stop()
	}

	// Stop snap sync manager
	if n.snapSyncer != nil {
		n.snapSyncer.CancelSnapSync()
	}

	// ETHEREUM-PARITY SYNC (2026-08-13): stop the sync protocol server.
	if n.snapServer != nil {
		n.snapServer.Stop()
	}

	// Stop history expirer
	if n.historyExpirer != nil {
		n.historyExpirer.Stop()
	}

	// Stop AA bundler (txpool.Stop does not cascade to the bundler)
	if n.bundler != nil {
		n.bundler.Stop()
	}

	// Close governance manager (stops cleanup goroutine)
	if n.governanceManager != nil {
		if err := n.governanceManager.Save(); err != nil {
			nodeLog.Warn("Failed to save governance state on shutdown: %v", err)
		}
		n.governanceManager.Close()
	}

	// P1-2 (2026-07-14): Stop ShardBlockProducer before block producer and
	// P2P host (it depends on both).
	if n.shardProducer != nil {
		n.shardProducer.Stop()
	}

	if n.blockProducer != nil {
		n.blockProducer.Stop()
		// CONS-FIX: stop QPOS background goroutines (evidence drainer
		// + SlashingManager pending-slashes sync loop) so we don't leak them
		// on shutdown. QPOS.Stop() is idempotent.
		if qpos := n.blockProducer.QPOS(); qpos != nil {
			qpos.Stop()
		}
	}

	// R14-MED (2026-07-21): P2P host shutdown moved here (was previously
	// before blockProducer/QPOS). Producers/consensus depend on P2P for
	// broadcasting blocks/votes/attestations; stopping them first ensures
	// they don't attempt to use a stopped P2P host during their shutdown.
	// Now that blockProducer/QPOS/shardProducer are all stopped, it is
	// safe to tear down the P2P transport.
	if n.p2pHost != nil {
		n.p2pHost.Stop()
	}

	// Stop transaction pool (after block producer which uses it for pending txs)
	if n.txPool != nil {
		n.txPool.Stop()
	}

	if n.frontendServer != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		n.frontendServer.Shutdown(ctx)
		cancel()
	}

	// Graceful shutdown of GraphQL HTTP server
	if n.graphqlServer != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		n.graphqlServer.Shutdown(ctx)
		cancel()
		nodeLog.Info("GraphQL server stopped")
	}

	// Stop event bus (unblocks all subscribers)
	if n.eventBus != nil {
		n.eventBus.Stop()
	}

	if n.alertManager != nil {
		n.alertManager.Stop()
	}

	if n.authManager != nil {
		n.authManager.Stop()
	}

	// Stop P3 features (bridge, rollup, quantum crypto)
	// P1-1 FIX (2026-07-13): Stop BridgeAPI BEFORE the bridge itself, since
	// the HTTP server handles requests that reference bridge state.
	if n.bridgeAPI != nil {
		if err := n.bridgeAPI.Stop(); err != nil {
			nodeLog.Warn("bridgeAPI stop failed: %v", err)
		}
		n.bridgeAPI = nil
	}
	if n.bridgeRelayer != nil {
		if err := n.bridgeRelayer.Stop(); err != nil {
			nodeLog.Warn("bridgeRelayer stop failed: %v", err)
		}
	}
	if n.bridge != nil {
		if err := n.bridge.Stop(context.Background()); err != nil {
			nodeLog.Warn("bridge stop failed: %v", err)
		}
	}
	// P0-6 FIX (2026-07-13): Close the persistent message store AFTER the
	// bridge has stopped. Order matters: bridge.Stop() must flush any
	// in-flight writes first; only then can we safely close the bbolt file.
	// Closing in the wrong order could lose pending status updates.
	if n.bridgeStore != nil {
		if err := n.bridgeStore.Close(); err != nil {
			nodeLog.Warn("bridgeStore close failed: %v", err)
		}
		n.bridgeStore = nil
	}
	if n.rollupEngine != nil {
		if err := n.rollupEngine.Stop(); err != nil {
			nodeLog.Warn("rollupEngine stop failed: %v", err)
		}
		// Audit H-01: release the anchor commitment journal handle, if the
		// degraded in-memory anchor mode wired one. Writes are unbuffered
		// appends, so this is hygiene rather than durability-critical.
		if anchor := n.rollupEngine.GetL1Anchor(); anchor != nil {
			if closer, ok := anchor.(interface{ Close() error }); ok {
				if err := closer.Close(); err != nil {
					nodeLog.Warn("rollup anchor journal close failed: %v", err)
				}
			}
		}
	}
	if n.keyRotationMgr != nil {
		if err := n.keyRotationMgr.Close(); err != nil {
			nodeLog.Warn("keyRotationMgr close failed: %v", err)
		}
	}
	// P1-1 (2026-07-14): Stop the danksharding / DA committee engine.
	if n.danksharding != nil {
		n.danksharding.Stop()
	}

	rpc.StopGlobalFilterManager()

	n.wg.Wait()

	// R9-01 (2026-10-21 ninth-round audit): release the durable state database
	// once every tracked goroutine has finished. Nothing in the node lifecycle
	// released it before, so the bbolt handle and its exclusive file lock
	// outlived Stop().
	n.closeDurableStateDatabase()

	if n.blockStore != nil {
		n.blockStore.Close()
	}

	// AUDIT (2026) R4-ZK-03: Close the shared privacy store.
	if n.privacyStore != nil {
		if err := n.privacyStore.Close(); err != nil {
			nodeLog.Warn("privacyStore close failed: %v", err)
		}
		n.privacyStore = nil
	}

	if n.shutdownHandler != nil {
		n.shutdownHandler.Stop()
	}

	consensus.FreezeGenesisTime()
	consensus.FreezeAttestationNetworkID()

	return nil
}

// closeDurableStateDatabase releases the durable state database handle.
//
// R9-01 (2026-10-21 ninth-round audit): initState() opens a persistent BoltDB
// for the state and hands it to the StateDB, which is the only thing that can
// close it. Stop() never did, so after a shutdown the file descriptor and the
// exclusive file lock stayed held for the life of the process. The next Start()
// in the same process then stalls in db.openBoltWithRetry (30s bolt.Open timeout
// retried 5 times) and one of two things happens: DevMode=false fails to boot,
// or DevMode=true logs a warning and falls back to a FRESH EMPTY in-memory state
// while the block store on disk still holds the chain — a node that would serve
// and validate blocks against a state root no other node agrees with.
//
// StateDB.Close() serializes the release against durable writers and closes the
// shared handle at most once, so this is idempotent and safe to call again.
//
// Not called from cleanupPartialInit(): that path does not wait for the
// goroutines Start() already launched (no n.wg.Wait()), so closing the state
// database there could pull the durable handle out from under a writer that is
// still running. A failed Start() therefore still leaks the handle until the
// process exits — recorded as a known limitation rather than fixed silently.
func (n *Node) closeDurableStateDatabase() {
	if n.stateDB == nil {
		return
	}
	if err := n.stateDB.Close(); err != nil {
		nodeLog.Error("R9-01: failed to close the durable state database: %v — the file lock stays held until the process exits, and a restart in this process will not be able to open it", err)
	}
}

// cleanupPartialInit tears down any components that were initialized during a
// failed Start() call. Unlike Stop(), it does NOT check n.running (which is
// still false during Start). Every field access is nil-checked so calling
// this on a partially initialized Node is safe.
// FIX: prevents resource leaks when Start() fails midway.
//
// R14-MED (2026-07-21): Comprehensive nil-check audit. Previously this
// function only cleaned up a subset of the components that Stop() handles,
// so a Start() failure after, say, bridgeAPI initialization would leak the
// bridge HTTP server, its bbolt store, the event bus, alert/auth managers,
// frontend/GraphQL servers, rollup engine, key rotation manager, privacy
// store, etc. The function now mirrors Stop()'s teardown order with nil
// checks on every component, so any partial init is fully cleaned up.
func (n *Node) cleanupPartialInit() {
	if n.cancel != nil {
		n.cancel()
	}

	// SECURITY (audit-fix): Persist TSS key shares on shutdown with
	// AES-256-GCM encryption. Best-effort — failures are logged but do not
	// block cleanup.
	if n.tssManager != nil && n.config.TSSKeyShareFile != "" {
		if err := n.persistTSSKeyState(); err != nil {
			nodeLog.Error("Failed to persist encrypted TSS state: %v", err)
		}
	}

	if n.shutdownHandler != nil {
		n.shutdownHandler.Shutdown()
	}

	if n.healthServer != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		n.healthServer.Stop(ctx)
		cancel()
	}

	if n.recoveryManager != nil {
		n.recoveryManager.Stop()
	}

	if n.metricsServer != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		n.metricsServer.Stop(ctx)
		cancel()
	}
	if n.rpcServer != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		n.rpcServer.Stop(ctx)
		cancel()
	}
	n.closeAuthReplayStore()
	if n.wsServer != nil {
		n.wsServer.Stop()
	}

	if n.syncer != nil {
		n.syncer.Stop()
	}
	if n.snapSyncer != nil {
		n.snapSyncer.CancelSnapSync()
	}
	if n.historyExpirer != nil {
		n.historyExpirer.Stop()
	}
	if n.bundler != nil {
		n.bundler.Stop()
	}

	// Close governance manager (stops cleanup goroutine)
	if n.governanceManager != nil {
		if err := n.governanceManager.Save(); err != nil {
			nodeLog.Warn("cleanupPartialInit: failed to save governance state: %v", err)
		}
		n.governanceManager.Close()
	}

	// P1-2 (2026-07-14): Stop ShardBlockProducer before block producer.
	if n.shardProducer != nil {
		n.shardProducer.Stop()
	}
	if n.blockProducer != nil {
		// R114 (2026-12-20, mainnet postmortem): use StopAsync, not Stop.
		// This runs from Start()'s failure/panic defer with n.mu still held;
		// produceLoop's commit path needs n.mu, so waiting here deadlocked
		// startup forever (Start never returned, n.mu never released).
		n.blockProducer.StopAsync()
		// CONS-FIX: also stop QPOS background goroutines in abort path.
		if qpos := n.blockProducer.QPOS(); qpos != nil {
			qpos.Stop()
		}
	}

	// R14-MED: P2P host stop moved here (after blockProducer/QPOS).
	if n.p2pHost != nil {
		n.p2pHost.Stop()
	}

	if n.txPool != nil {
		n.txPool.Stop()
	}

	if n.frontendServer != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		n.frontendServer.Shutdown(ctx)
		cancel()
	}
	if n.graphqlServer != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		n.graphqlServer.Shutdown(ctx)
		cancel()
	}

	if n.eventBus != nil {
		n.eventBus.Stop()
	}
	if n.alertManager != nil {
		n.alertManager.Stop()
	}
	if n.authManager != nil {
		n.authManager.Stop()
	}

	// P3 features (bridge, rollup, quantum crypto)
	if n.bridgeAPI != nil {
		if err := n.bridgeAPI.Stop(); err != nil {
			nodeLog.Warn("cleanupPartialInit: bridgeAPI stop failed: %v", err)
		}
		n.bridgeAPI = nil
	}
	if n.bridgeRelayer != nil {
		if err := n.bridgeRelayer.Stop(); err != nil {
			nodeLog.Warn("cleanupPartialInit: bridgeRelayer stop failed: %v", err)
		}
	}
	if n.bridge != nil {
		if err := n.bridge.Stop(context.Background()); err != nil {
			nodeLog.Warn("cleanupPartialInit: bridge stop failed: %v", err)
		}
	}
	if n.bridgeStore != nil {
		if err := n.bridgeStore.Close(); err != nil {
			nodeLog.Warn("cleanupPartialInit: bridgeStore close failed: %v", err)
		}
		n.bridgeStore = nil
	}
	if n.rollupEngine != nil {
		if err := n.rollupEngine.Stop(); err != nil {
			nodeLog.Warn("cleanupPartialInit: rollupEngine stop failed: %v", err)
		}
	}
	if n.keyRotationMgr != nil {
		if err := n.keyRotationMgr.Close(); err != nil {
			nodeLog.Warn("cleanupPartialInit: keyRotationMgr close failed: %v", err)
		}
	}

	// P1-1 (2026-07-14): Stop danksharding if partially initialized.
	if n.danksharding != nil {
		n.danksharding.Stop()
	}

	rpc.StopGlobalFilterManager()

	if n.blockStore != nil {
		n.blockStore.Close()
	}

	// AUDIT (2026) R4-ZK-03: Close the shared privacy store.
	if n.privacyStore != nil {
		if err := n.privacyStore.Close(); err != nil {
			nodeLog.Warn("cleanupPartialInit: privacyStore close failed: %v", err)
		}
		n.privacyStore = nil
	}

	if n.shutdownHandler != nil {
		n.shutdownHandler.Stop()
	}
}

// initDataDir initializes the data directory
func (n *Node) initDataDir() error {
	// audit-fix L-1: directories with sensitive material use 0700
	type dirEntry struct {
		path string
		perm os.FileMode
	}
	dirs := []dirEntry{
		{n.config.DataDir, 0755},
		{filepath.Join(n.config.DataDir, "blocks"), 0755},
		{filepath.Join(n.config.DataDir, "state"), 0755},
		{filepath.Join(n.config.DataDir, "keystore"), 0700}, // sensitive
		{n.config.KeyRotation.KeyDir, 0700},                 // sensitive
		{n.config.KeyRotation.BackupDir, 0700},              // sensitive
		{n.config.TLSCertRotation.CertDir, 0700},            // sensitive
		{n.config.TLSCertRotation.BackupDir, 0700},          // sensitive
	}

	for _, d := range dirs {
		if err := os.MkdirAll(d.path, d.perm); err != nil {
			return err
		}
	}

	return nil
}

// initDatabase initializes the database
// audit-fix R2-M3: in non-DevMode, refuse to fall back to MemDB because
// that would silently lose all block data on restart.
func (n *Node) initDatabase() error {
	// Use BoltDB for persistent block storage
	dbPath := filepath.Join(n.config.DataDir, "blocks")
	boltDB, err := db.NewBoltDB(dbPath)
	if err != nil {
		if !n.config.DevMode {
			return fmt.Errorf("failed to create persistent database at %s: %w (DevMode=false, refusing MemDB fallback)", dbPath, err)
		}
		nodeLog.Warn("Failed to create persistent database: %v, using memory database (DevMode)", err)
		n.blockStore = block.NewBlockStore(db.NewMemDB())
		return nil
	}
	nodeLog.Info("Using persistent BoltDB at %s", dbPath)
	n.blockStore = block.NewBlockStore(boltDB)
	return nil
}

// initUpgrade initializes the fork scheduling and data migration subsystem.
// NODE-FIX: Previously the upgrade/ package (ForkManager +
// MigrationManager) was fully implemented but never connected to the node
// startup path — hard forks could not be scheduled and database migrations
// never ran. This method:
//  1. Runs pending database migrations (when RunMigrations=true) so that
//     data format upgrades execute automatically on node startup.
//  2. Loads the chain configuration (from file or network default) which
//     contains the fork schedule (activation heights + consensus rules).
//  3. Creates the ForkManager for consensus rule lookups at a given height.
//
// The ForkManager is exposed via Node.ForkManager() for use by consensus
// and validation code to query fork-specific rules (e.g. MaxBlockGas,
// BlockTime, EnableVerkle) at a given block height.
//
// This method is non-fatal for migration-only failures (logs warning and
// continues) but fatal for chain config load failures (returns error) since
// a malformed fork schedule could cause consensus divergence.
func (n *Node) initUpgrade() error {
	cfg := n.config.Upgrade
	if !cfg.Enabled {
		nodeLog.Info("Upgrade subsystem disabled by config, skipping fork scheduling and migrations")
		return nil
	}

	// 1. Run pending database migrations.
	if cfg.RunMigrations && n.blockStore != nil {
		mm := upgrade.NewMigrationManager(n.blockStore.GetDB())
		n.migrationManager = mm
		needs, err := mm.NeedsMigration()
		if err != nil {
			// Migration check failure is non-fatal — log and continue.
			// The node can still operate without migrations; data format
			// may be older but forward-compatible by design.
			nodeLog.Warn("Migration check failed: %v (continuing without migrations)", err)
		} else if needs {
			nodeLog.Info("Pending database migrations detected, running...")
			if err := mm.Migrate(); err != nil {
				// ErrNoMigrationNeeded is benign (race with another process).
				if !errors.Is(err, upgrade.ErrNoMigrationNeeded) {
					return fmt.Errorf("database migration failed: %w", err)
				}
			}
			nodeLog.Info("Database migrations completed successfully")
		} else {
			nodeLog.Info("No pending database migrations")
		}
	}

	// 2. Load chain configuration (fork schedule).
	var chainConfig *upgrade.ChainConfig
	if cfg.ChainConfigFile != "" {
		cc, err := upgrade.LoadChainConfig(cfg.ChainConfigFile)
		if err != nil {
			return fmt.Errorf("failed to load chain config from %s: %w", cfg.ChainConfigFile, err)
		}
		chainConfig = cc
		nodeLog.Info("Loaded chain config from %s (ChainID=%d, forks=%d)",
			cfg.ChainConfigFile, chainConfig.ChainID, len(chainConfig.ForkSchedule))
	} else {
		// Use built-in default based on NetworkID.
		chainConfig = n.defaultChainConfig()
		nodeLog.Info("Using built-in chain config for NetworkID=%d (ChainID=%d, forks=%d)",
			n.config.NetworkID, chainConfig.ChainID, len(chainConfig.ForkSchedule))
	}

	// 3. Verify ChainID matches the genesis ChainID.
	// A mismatch indicates operator misconfiguration (e.g. mainnet config on
	// a testnet node). For the Quantaureum mainnet (chainID 1668) this is a
	// HARD error: silently falling back to the genesis ChainID when the rest
	// of the chain-config file (fork schedule / emergency params / validator
	// enforcement) was authored for a different network silently splits the
	// node from its peers. R40-P1-04 (2026-08-03) — mainnet is hard, devnet
	// and testnet remain soft to preserve the operator-experimentation path.
	if n.chainID != 0 && chainConfig.ChainID != n.chainID {
		msg := fmt.Sprintf("chain config ChainID=%d does not match genesis ChainID=%d", chainConfig.ChainID, n.chainID)
		switch n.chainID {
		case 1668:
			// Mainnet: misconfiguration is unrecoverable; abort startup so the
			// operator notices BEFORE the node advertises a conflicting fork.
			return fmt.Errorf("R40-P1-04: %s on mainnet — refusing to start (check chain config / genesis pairing)", msg)
		default:
			// Testnet / devnet: keep the historical soft-warning behavior to
			// preserve the experimentation workflow where an operator may
			// intentionally run a custom-config node against a different
			// genesis for testing.
			nodeLog.Warn("%s, using genesis ChainID (check config)", msg)
		}
	}

	// 4. Create ForkManager from the chain config.
	n.forkManager = chainConfig.ToForkManager()
	nodeLog.Info("ForkManager initialized with %d fork(s)", len(chainConfig.ForkSchedule))
	for _, entry := range chainConfig.ForkSchedule {
		nodeLog.Info("  Fork: %s (id=%s) activationHeight=%d",
			entry.Name, entry.ForkID, entry.ActivationHeight)
	}

	return nil
}

// defaultChainConfig returns the built-in chain config for the node's NetworkID.
// NODE- Used when config.Upgrade.ChainConfigFile is empty.
func (n *Node) defaultChainConfig() *upgrade.ChainConfig {
	switch n.config.NetworkID {
	case TestnetNetworkID:
		return upgrade.TestnetConfig()
	case DevnetNetworkID:
		return upgrade.DevnetConfig()
	default:
		return upgrade.MainnetConfig()
	}
}

// ForkManager returns the fork manager (nil when upgrade is disabled).
// NODE- Exposed for consensus and validation code to query
// fork-specific rules at a given height via GetRulesAtHeight / IsForkActive.
func (n *Node) ForkManager() *upgrade.ForkManager {
	return n.forkManager
}

// MigrationManager returns the migration manager (nil when upgrade is disabled
// or RunMigrations=false). NODE- Exposed for diagnostics and tooling.
func (n *Node) MigrationManager() *upgrade.MigrationManager {
	return n.migrationManager
}

// loadGenesis loads and validates the genesis configuration
func (n *Node) loadGenesis() error {
	genesisPath := n.config.GenesisFile
	if genesisPath == "" {
		genesisPath = filepath.Join(n.config.DataDir, "genesis.json")
	}

	// Check if genesis file exists
	if _, err := os.Stat(genesisPath); os.IsNotExist(err) {
		// Select appropriate default genesis based on config NetworkID/DevMode.
		// Check specific network IDs first — a configured network takes precedence over DevMode.
		switch {
		case n.config.NetworkID == TestnetNetworkID:
			n.genesis = TestnetGenesis()
		case n.config.DevMode || n.config.NetworkID == DevnetNetworkID:
			n.genesis = DevGenesis()
		default:
			n.genesis = DefaultGenesis()
		}
		nodeLog.Info("Using default genesis (no genesis file at %s)", genesisPath)
	} else {
		// Load genesis from file
		genesis, err := LoadGenesis(genesisPath)
		if err != nil {
			return fmt.Errorf("failed to load genesis: %w", err)
		}
		n.genesis = genesis
		nodeLog.Info("Loaded genesis from %s", genesisPath)
	}

	// Validate genesis
	if err := n.genesis.Validate(); err != nil {
		return fmt.Errorf("invalid genesis: %w", err)
	}

	// AUDIT (2026) NODE-08 FIX: Removed the misleading ComputeAllocHash
	// log line. ComputeAllocHash only hashes the Alloc map (balances/nonces),
	// omitting Validators, Timestamp, GasLimit, ChainID, and per-account
	// Code/Storage — giving a false guarantee that nodes with matching hashes
	// will not fork. ConfigurationHash (below) covers ALL fork-relevant fields
	// and is the authoritative cross-node check.
	//
	//  (original): Log genesis alloc hash for cross-node validation.
	// SUPERSEDED by ConfigurationHash (HIGH-04/NODE-01 fix).

	// AUDIT (2026) HIGH-04 (NODE-01): Log genesis configuration hash and
	// verify it matches the expected hash if configured. This prevents chain
	// splits caused by conflicting genesis files (different validators, stakes,
	// allocations, or timestamps producing different genesis blocks).
	configHash := n.genesis.ConfigurationHash()
	nodeLog.Info("Genesis configuration hash: %s (verify this matches across all nodes)", configHash.String())
	if n.config.ExpectedGenesisHash != "" {
		expectedBytes, err := hex.DecodeString(strings.TrimPrefix(n.config.ExpectedGenesisHash, "0x"))
		if err != nil || len(expectedBytes) != 32 {
			return fmt.Errorf("invalid expectedGenesisHash in config (must be 32-byte hex): %s", n.config.ExpectedGenesisHash)
		}
		var expectedFull types.Hash
		copy(expectedFull[:], expectedBytes)
		if configHash != expectedFull {
			return fmt.Errorf("genesis configuration hash mismatch: expected %s, got %s — refusing to start (audit HIGH-04)", n.config.ExpectedGenesisHash, configHash.String())
		}
		nodeLog.Info("Genesis configuration hash verified: matches expected hash")
	} else if n.genesis.ChainID == MainnetNetworkID {
		// AUDIT (2026) NODE-FIX: Fail-closed for mainnet without
		// ExpectedGenesisHash. Previously only a warning was logged, meaning
		// any conflicting genesis file would be silently accepted — enabling
		// chain splits from misconfigured or hostile genesis files. The
		// anti-split guard is now enforced: mainnet nodes MUST set
		// expectedGenesisHash in their config. Development/test networks
		// (ChainID != 1668) are exempt. An environment variable
		// QAU_SKIP_GENESIS_HASH_CHECK=true is available for dev overrides
		// (e.g. regenerating genesis) but must NEVER be used in production.
		if os.Getenv("QAU_SKIP_GENESIS_HASH_CHECK") == "true" {
			nodeLog.Warn("WARNING: expectedGenesisHash not set for mainnet but QAU_SKIP_GENESIS_HASH_CHECK=true — " +
				"genesis configuration cannot be verified. This should ONLY be used for development (audit NODE-).")
		} else {
			return fmt.Errorf("expectedGenesisHash not set for mainnet (ChainID=%d) — refusing to start. "+
				"Set expectedGenesisHash in config to %s to prevent chain splits (audit NODE-). "+
				"For development only, set QAU_SKIP_GENESIS_HASH_CHECK=true to bypass.",
				n.genesis.ChainID, configHash.String())
		}
	}

	// Set chain ID
	n.chainID = n.genesis.ChainID

	// audit-fix R2-Info-2: verify config NetworkID matches genesis NetworkID
	if n.genesis.NetworkID != 0 && n.config.NetworkID != n.genesis.NetworkID {
		return fmt.Errorf("config networkID (%d) conflicts with genesis networkID (%d)", n.config.NetworkID, n.genesis.NetworkID)
	}

	nodeLog.Info("Chain ID: %d", n.chainID)

	// Check if genesis block already exists in database
	genesisHash, err := n.blockStore.GetBlockHash(0)
	nodeLog.Info("Checking for existing genesis, err=%v, syncOnlyMode=%v", err, n.config.SyncOnlyMode)
	if err == nil {
		// Genesis block exists, verify it matches
		existingBlock, err := n.blockStore.GetBlock(genesisHash)
		if err != nil {
			return fmt.Errorf("failed to load existing genesis block: %w", err)
		}
		n.genesisBlock = existingBlock
		nodeLog.Info("Loaded existing genesis block")

		// AUDIT (2026) R3-NODE-02 FIX: Verify the DB's stored genesis
		// block matches the genesis block derived from the configuration
		// we just loaded. Previously, an old `data/genesis.json` (or any
		// stale DB) could diverge from the canonical config without any
		// check — the node would silently use the DB's genesis, fork off
		// the canonical chain, and only fail when peer handshakes rejected
		// its blocks. Now we compute the expected genesis block hash from
		// the loaded config and refuse to start if it doesn't match the
		// stored DB genesis. This catches:
		//   - old data/genesis.json left over from prior releases
		//   - operator-edited genesis.json that drifts from canonical
		//   - DB transplanted from a different network without --reset
		// SyncOnlyMode skips this check (it has no authoritative genesis
		// yet — it will sync from peers).
		if !n.config.SyncOnlyMode {
			expectedStateRoot, stateErr := n.computeGenesisStateRoot()
			if stateErr != nil {
				return fmt.Errorf("failed to compute expected genesis state root for DB comparison: %w", stateErr)
			}
			expectedGenesisBlock := n.createGenesisBlock(expectedStateRoot)
			expectedGenesisHash := block.ComputeBlockHash(expectedGenesisBlock.Header)
			if genesisHash != expectedGenesisHash {
				return fmt.Errorf(
					"genesis block hash mismatch: DB has %x, config derives %x — "+
						"refusing to start (audit-fix R3-NODE-02). "+
						"This usually means data/genesis.json or the DB is stale and diverges from the canonical config. "+
						"Reset the data directory or restore the matching genesis file.",
					genesisHash[:8], expectedGenesisHash[:8],
				)
			}
			nodeLog.Info("Genesis block hash verified: DB matches config-derived genesis")
		}

		// Load the latest block (not just genesis)
		latestBlock, err := n.blockStore.GetLatestBlock()
		if err != nil {
			// If we can't get latest, use genesis
			n.currentBlock = existingBlock
			nodeLog.Info("No latest block found, using genesis block (height: 0)")
		} else {
			n.currentBlock = latestBlock
			nodeLog.Info("Restored blockchain state - Latest block height: %d", latestBlock.Header.Height)
		}
		return nil
	}

	// In SyncOnlyMode, don't create genesis - wait to sync from peers
	if n.config.SyncOnlyMode {
		nodeLog.Info("SyncOnlyMode enabled - waiting to sync genesis from peers")
		n.genesisBlock = nil
		n.currentBlock = nil
		return nil
	}

	// Create and store genesis block
	stateRoot, err := n.computeGenesisStateRoot()
	if err != nil {
		return fmt.Errorf("failed to compute genesis state root: %w", err)
	}
	genesisBlock := n.createGenesisBlock(stateRoot)
	n.genesisBlock = genesisBlock
	newGenesisHash := block.ComputeBlockHash(genesisBlock.Header)
	nodeLog.Info("Created new genesis block, hash=%x stateRoot=%x chainId=%d", newGenesisHash[:16], genesisBlock.Header.StateRoot[:8], genesisBlock.Header.ChainID)

	if err := n.blockStore.PutBlock(genesisBlock); err != nil {
		return fmt.Errorf("failed to store genesis block: %w", err)
	}

	n.currentBlock = genesisBlock
	nodeLog.Info("Genesis block stored, currentBlock set to height: %d", n.currentBlock.Header.Height)
	return nil
}

// createGenesisBlock creates the genesis block from genesis configuration.
// stateRoot is computed from genesis allocations before calling this function.
func (n *Node) createGenesisBlock(stateRoot types.Hash) *encoding.Block {
	gb := n.genesis.ToBlock()

	return &encoding.Block{
		Header: &encoding.BlockHeader{
			Version:      gb.Header.Version,
			Height:       gb.Header.Height,
			Timestamp:    gb.Header.Timestamp,
			ParentHash:   types.Hash{},
			StateRoot:    stateRoot,
			TxRoot:       types.Hash{},
			ReceiptRoot:  types.Hash{},
			ProposerAddr: types.Address{},
			VRFProof:     nil,
			VRFValue:     types.Hash{},
			Signature:    nil,
			ChainID:      n.chainID, // audit-fix R5-H1: include ChainID
		},
		Transactions: nil,
	}
}

// computeGenesisStateRoot computes the state root from genesis allocations.
// Uses a temporary in-memory state DB to ensure deterministic computation
// before the genesis block is created.
func (n *Node) computeGenesisStateRoot() (types.Hash, error) {
	if n.genesis == nil {
		return types.Hash{}, nil
	}

	tmpDB := state.NewStateDB()

	allocs, err := n.genesis.GetAllocations()
	if err != nil {
		return types.Hash{}, fmt.Errorf("failed to get genesis allocations: %w", err)
	}
	for addr, balance := range allocs {
		tmpDB.SetBalance(addr, balance)
	}

	// Deduct genesis validator stakes from balances (must match initState() logic).
	for _, v := range n.genesis.Validators {
		addr, addrErr := parseAddressString(v.Address)
		if addrErr != nil {
			continue
		}
		stake, ok := new(big.Int).SetString(v.Stake, 10)
		if !ok {
			stake, ok = new(big.Int).SetString(v.Stake, 16)
		}
		if !ok || stake == nil || stake.Sign() <= 0 {
			continue
		}
		currentBal := tmpDB.GetBalance(addr)
		if currentBal.Cmp(stake) < 0 {
			continue
		}
		newBal := new(big.Int).Sub(currentBal, stake)
		tmpDB.SetBalance(addr, newBal)
	}

	nonces, err := n.genesis.GetAccountNonces()
	if err != nil {
		return types.Hash{}, fmt.Errorf("failed to get genesis nonces: %w", err)
	}
	for addr, nonce := range nonces {
		tmpDB.SetNonce(addr, nonce)
	}

	codes, err := n.genesis.GetAccountCodes()
	if err != nil {
		return types.Hash{}, fmt.Errorf("failed to get genesis codes: %w", err)
	}
	for addr, code := range codes {
		tmpDB.SetCode(addr, code)
	}

	storage, err := n.genesis.GetAccountStorage()
	if err != nil {
		return types.Hash{}, fmt.Errorf("failed to get genesis storage: %w", err)
	}
	for addr, storageMap := range storage {
		for key, value := range storageMap {
			tmpDB.SetState(addr, key, value)
		}
	}

	// AUDIT-FIX (effective-balance testnet, 2026-09): initState() adds the
	// deterministic dev accounts to state when DevMode is enabled. This
	// computation MUST mirror that, otherwise the genesis block header stores
	// a stateRoot that omits the dev-account balances while the live stateDB
	// includes them - a permanent genesis StateRoot mismatch that breaks
	// block validation and prevents finality on any DevMode/testnet chain.
	// Dev accounts use a fixed domain-separated seed so every node agrees.
	if n.config.DevMode {
		_, balances, derr := InitDevAccounts(n.config.DataDir, 3)
		if derr != nil {
			return types.Hash{}, fmt.Errorf("failed to init dev accounts for genesis root: %w", derr)
		}
		for addr, balance := range balances {
			tmpDB.SetBalance(addr, balance)
		}
	}

	stateRoot, err := tmpDB.Commit()
	if err != nil {
		return types.Hash{}, fmt.Errorf("failed to commit genesis state: %w", err)
	}

	return stateRoot, nil
}

// initState initializes the state database
func (n *Node) initState() error {
	// Use BoltDB for persistent state storage
	statePath := filepath.Join(n.config.DataDir, "state")
	stateDB, err := db.NewBoltDB(statePath)
	if err != nil {
		if !n.config.DevMode {
			return fmt.Errorf("failed to create persistent state DB at %s: %w", statePath, err)
		}
		nodeLog.Warn("Failed to create persistent state DB: %v, using memory (DevMode)", err)
		n.stateDB = state.NewStateDB()
	} else {
		nodeLog.Info("Using persistent state BoltDB at %s", statePath)
		n.stateDB = state.NewStateDB(stateDB)
	}

	// R62×R38-SNAP-PIVOT-MARKER: reconcile the durable state against the
	// snap pivot marker BEFORE the "state already persisted" check. A
	// completed snap import stores raw account keys with no trie nodes and
	// no committed-height anchor, so its only durable provenance is the
	// pivot marker. If the state does not verify against that marker, it is
	// wiped here: the hasState check below then sees an empty state, genesis
	// is re-applied by the normal flow, and the node full-replays from a
	// clean base (fail-closed self-healing) instead of replaying history
	// over unverifiable leftover state.
	if err := n.reconcileSnapPivotState(); err != nil {
		return err
	}

	// Check if state already has data (i.e. persisted from previous run)
	hasState := false
	if n.genesis != nil {
		allocs, err := n.genesis.GetAllocations()
		if err != nil {
			return fmt.Errorf("failed to check genesis allocations: %w", err)
		}
		for addr := range allocs {
			if n.stateDB.Exist(addr) {
				hasState = true
				break
			}
		}
	}

	// SNAP-ORPHAN-FIX (F3+F8): fail-closed provenance reconciliation for a
	// state that carries no durable proof of what it represents.
	// reconcileSnapPivotState above only adjudicates states that carry a snap
	// pivot marker; everything below handles the no-marker cases.
	//
	// F3 — no provenance at all: a state whose import session aborted before
	// any marker was written — or whose block store was deleted while the
	// state DB survived — reaches this point with hasState==true yet nothing
	// that proves what the persisted accounts are. Fresh signature: the
	// block store's continuous tip is still at genesis, no snap pivot marker
	// exists, and the state carries no committed-height anchor (snap imports
	// leave lastCommittedHeight untouched). Such accounts cannot be anything
	// but unverifiable leftovers.
	//
	// F8 — provenance that does not verify: a state WITH a committed-height
	// anchor must (a) have a store that continuously covers that height, and
	// (b) reproduce the canonical root the anchor-height block header
	// carries. This is the total gate against "alien state survives
	// restarts": the state DB is self-consistent (RecoverConsistency already
	// validated trie-vs-raw above), yet its committed root is a root the
	// canonical chain never had — replaying history over it fails nonce
	// validation and wedges the node (the M4-F1/M4-F6 silent-breaker loop).
	// A healthy node always verifies: its committed root is the root its own
	// apply/commit path verified against the same header.
	//
	// Either way: wipe the state and let the genesis initialization below
	// restart a clean from-genesis full replay (the forced full-sync
	// mechanism is the same one the marker reconciliation uses). Validators
	// and normal restarts never match: they have a continuous tip above
	// genesis with a verifying root, a pivot marker, or no committed anchor
	// with a mid-sync store.
	if hasState && n.blockStore != nil {
		tip := n.blockStore.FindContinuousTip()
		_, _, hasMarker := n.blockStore.SnapPivotMarker()
		lch := n.stateDB.LastCommittedHeight()
		wipeReason := ""
		if tip == 0 && !hasMarker && lch == 0 {
			wipeReason = "no provenance (block store continuous tip still at genesis, no snap pivot marker, no committed-height anchor)"
		} else if !hasMarker && lch > 0 {
			if tip < lch {
				wipeReason = fmt.Sprintf("block store continuous tip %d cannot prove the state's committed height %d", tip, lch)
			} else if anchorBlk, anchorErr := n.blockStore.GetBlockByHeight(lch); anchorErr != nil || anchorBlk == nil || anchorBlk.Header == nil {
				wipeReason = fmt.Sprintf("anchor block at the state's committed height %d is missing from the store", lch)
			} else if anchorBlk.Header.StateRoot != n.stateDB.Root() {
				persistedRoot := n.stateDB.Root()
				driftDetail := fmt.Sprintf("state root %x does not reproduce the canonical root %x carried by the anchor block at committed height %d",
					persistedRoot[:8], anchorBlk.Header.StateRoot[:8], lch)
				if n.config.StateRootLenient {
					// VOXY-R2-LENIENT-BOOT: the M4-class derivation drift is the
					// same mismatch R97g already tolerates at runtime (the syncer
					// logs and counts it instead of rejecting). Wiping here would
					// contradict that posture: a lenient follower would destroy
					// state it is otherwise allowed to keep following with. Under
					// lenient mode this specific arm therefore keeps the state,
					// records the drift loudly, and boots into the normal lenient
					// runtime posture. The other arms above (no provenance,
					// structurally unprovable height, missing anchor block) are
					// alien-state shapes, not derivation drift, and still wipe;
					// strict nodes (StateRootLenient=false) keep the wipe here.
					nodeLog.Error("initState: [VOXY-R2-LENIENT-BOOT] persisted state fails provenance reconciliation (%s) — StateRootLenient is on: keeping the drifted state and booting into the lenient runtime posture (drift counted, not wiped; strict mode still wipes)", driftDetail)
					n.stateProvenanceDriftTotal.Add(1)
				} else {
					wipeReason = driftDetail
				}
			}
		}
		if wipeReason != "" {
			nodeLog.Error("initState: persisted state fails provenance reconciliation (%s) — wiping it for a clean from-genesis full replay (fail-closed)", wipeReason)
			if err := n.stateDB.WipeAllState(); err != nil {
				return fmt.Errorf("initState: failed to wipe the unprovenanced state — halting rather than replaying over it: %w", err)
			}
			n.forceFullSyncAfterStateReset = true
			// The state is now empty: fall through so genesis is re-applied
			// by the normal flow below.
			hasState = false
		}
	}

	if hasState {
		nodeLog.Info("State already persisted, skipping genesis initialization")
		n.stateAlreadyPersisted = true
		return nil
	}

	return n.applyGenesisAllocations()
}

// applyGenesisAllocations writes the genesis state into the state database
// and commits it durably: allocations, genesis-validator stake deduction,
// account nonces, contract codes and storage, plus the dev accounts in dev
// mode. Extracted verbatim from initState so the F6 fail-closed heal can
// rebuild the genesis base in-process — after a state wipe, the stored
// blocks cannot be re-executed without the genesis accounts underneath them.
func (n *Node) applyGenesisAllocations() error {
	// Apply genesis allocations
	if n.genesis != nil {
		// Set balances
		allocs, err := n.genesis.GetAllocations()
		if err != nil {
			return fmt.Errorf("failed to get genesis allocations: %w", err)
		}
		for addr, balance := range allocs {
			n.stateDB.SetBalance(addr, balance)
		}

		// Deduct genesis validator stakes from balances.
		// Genesis alloc gives each validator 32000 QAU; stake is 30000 QAU.
		// After deduction the balance is 2000 QAU (gas/fees operational overhead).
		for _, v := range n.genesis.Validators {
			addr, addrErr := parseAddressString(v.Address)
			if addrErr != nil {
				nodeLog.Warn("Failed to parse validator address %s for stake deduction: %v", v.Address, addrErr)
				continue
			}
			stake, ok := new(big.Int).SetString(v.Stake, 10)
			if !ok {
				stake, ok = new(big.Int).SetString(v.Stake, 16)
			}
			if !ok || stake == nil || stake.Sign() <= 0 {
				continue
			}
			currentBal := n.stateDB.GetBalance(addr)
			if currentBal.Cmp(stake) < 0 {
				nodeLog.Warn("Validator %s balance %s < stake %s, skipping deduction", v.Address, currentBal.String(), stake.String())
				continue
			}
			newBal := new(big.Int).Sub(currentBal, stake)
			n.stateDB.SetBalance(addr, newBal)
			nodeLog.Info("Genesis validator %s: deducted %s stake, balance = %s", v.Address, stake.String(), newBal.String())
		}

		// Set nonces
		nonces, err := n.genesis.GetAccountNonces()
		if err != nil {
			return fmt.Errorf("failed to get genesis nonces: %w", err)
		}
		for addr, nonce := range nonces {
			n.stateDB.SetNonce(addr, nonce)
		}

		// Set contract codes
		codes, err := n.genesis.GetAccountCodes()
		if err != nil {
			return fmt.Errorf("failed to get genesis codes: %w", err)
		}
		for addr, code := range codes {
			n.stateDB.SetCode(addr, code)
		}

		// Set contract storage
		storage, err := n.genesis.GetAccountStorage()
		if err != nil {
			return fmt.Errorf("failed to get genesis storage: %w", err)
		}
		for addr, storageMap := range storage {
			for key, value := range storageMap {
				n.stateDB.SetState(addr, key, value)
			}
		}
	}

	// Initialize dev accounts in dev mode
	if n.config.DevMode {
		accounts, balances, err := InitDevAccounts(n.config.DataDir, 3)
		if err != nil {
			nodeLog.Warn("Failed to init dev accounts: %v", err)
		} else {
			for addr, balance := range balances {
				n.stateDB.SetBalance(addr, balance)
			}
			PrintDevAccounts(accounts)
		}
	}

	// Commit initial state
	if n.genesis != nil || n.config.DevMode {
		_, err := n.stateDB.Commit()
		if err != nil {
			return fmt.Errorf("failed to commit genesis state: %w", err)
		}
	}

	return nil
}

// reconcileSnapPivotState verifies the durable state against the persisted
// snap pivot marker at boot. Called from initState right after the stateDB is
// created and BEFORE the hasState/genesis-init decision, so a failed
// verification flows into a clean from-genesis full replay:
//
//   - marker absent, or the state verifiably covers the pivot (its committed
//     height reached the pivot, or a rebuild from the raw account keys
//     reproduces the marker's state root, and the pivot block still anchors
//     the store): nothing to do — the syncer's Start() lifts the head along
//     the marker.
//   - otherwise the marker is a lie about the local state (leftover
//     pivot-era accounts whose provenance cannot be established, or store
//     tampering): the marker is cleared, the state is wiped, full sync mode
//     is forced at syncer construction, and the empty state makes the caller
//     re-apply genesis. Replaying history OVER the leftover state would fail
//     nonce validation against stale accounts and wedge the node — removal,
//     not trust, is the fail-closed answer.
func (n *Node) reconcileSnapPivotState() error {
	if n.blockStore == nil || n.stateDB == nil {
		return nil
	}
	markerH, markerRoot, ok := n.blockStore.SnapPivotMarker()
	if !ok || markerH == 0 {
		return nil
	}

	covered := false
	rejectReason := ""
	if n.stateDB.LastCommittedHeight() >= markerH {
		covered = true
	} else {
		root, err := n.stateDB.RebuildTrieFromAccounts()
		if err != nil {
			rejectReason = fmt.Sprintf("account-state rebuild failed: %v", err)
		} else if root == markerRoot {
			covered = true
		} else {
			rejectReason = fmt.Sprintf("rebuilt state root %x does not match the marker root", root[:8])
		}
	}
	if covered {
		pivotBlk, pivotErr := n.blockStore.GetBlockByHeight(markerH)
		if pivotErr != nil || pivotBlk == nil {
			covered = false
			rejectReason = "pivot block is missing from the block store"
		}
	}
	if covered {
		return nil
	}

	nodeLog.Error("reconcileSnapPivotState: snap pivot marker covers height %d (root %x) but the durable state does not verify against it (%s) — wiping state for a clean from-genesis full replay (fail-closed)",
		markerH, markerRoot[:8], rejectReason)
	if err := n.blockStore.ClearSnapPivotMarker(); err != nil {
		return fmt.Errorf("reconcileSnapPivotState: failed to clear the unverifiable snap pivot marker: %w", err)
	}
	if err := n.stateDB.WipeAllState(); err != nil {
		return fmt.Errorf("reconcileSnapPivotState: failed to wipe the unverifiable state — halting rather than replaying over it: %w", err)
	}
	n.forceFullSyncAfterStateReset = true
	return nil
}

// initTxPool initializes the transaction pool
func (n *Node) initTxPool() error {
	minGasPrice := big.NewInt(1) // 1 wei minimum gas price
	validator := txpool.NewTxValidator(minGasPrice, n.config.MaxGasLimit, n.config.NetworkID)
	n.txPool = txpool.NewTxPool(validator, n.stateDB)

	// audit-fix N-1: front-running protection infrastructure.
	// Integrate commit-reveal manager for front-running (MEV) protection.
	// This prevents attackers from seeing pending transactions in the mempool
	// and front-running them by requiring high-value transactions to go through
	// a commit-reveal phase before execution.
	// CRV2: block-height-based config; threshold 10 QAU (see
	// docs/commit-reveal-v2-design.md). Commitments are on-chain
	// TxTypeCommit transactions — no HMAC secret involved.
	crm := txpool.NewCommitRevealManager(txpool.DefaultCommitRevealConfig())
	n.commitRevealManager = crm
	n.txPool.SetCommitRevealManager(crm)

	// AA Bundler (Account Abstraction) — wires up the EIP-4337 bundler to the
	// txpool so that UserOperations can be validated via the EntryPoint and
	// bundled for block proposers.
	executor := qvm.NewExecutor()
	// R43-QVM-BYTECODE-01 (2026-08-03): on devnet chainIDs tolerate unknown
	// opcodes (legacy behavior, supports EVM-compat experiments); on all
	// other chainIDs reject deployment of bytecode with unknown opcodes
	// (production-hardened). Centralized in node wiring so every Executor
	// instance created by the node follows the same policy.
	if n.chainID == 1333 || n.chainID == 1334 {
		executor.SetDevnetValidation(true)
	}
	entryPoint := qvm.NewEntryPoint(executor)
	stateAdapter := &qvmasync.StateDBAdapter{StateDB: n.stateDB}
	bundlerCfg := &txpool.BundlerConfig{
		ChainID:        n.chainID,
		Beneficiary:    types.Address{},
		MaxBundleSize:  txpool.DefaultMaxBundleSize,
		BundleInterval: txpool.DefaultBundleInterval,
		MinPriorityFee: big.NewInt(txpool.DefaultMinPriorityFee),
	}
	n.bundler = txpool.NewBundler(bundlerCfg, entryPoint, executor, stateAdapter)
	// R4-07 (2026-10-21 audit): AA validation simulation executes account code on
	// the live StateDB, whose snapshot stack and dirty journal are global to that
	// instance. Give the bundler the state's execution guard so a simulation runs
	// inside an exclusive frame and fails fast while consensus is applying a
	// block, instead of reverting state that belongs to the in-flight block.
	n.bundler.SetExecutionGuard(n.stateDB)
	n.txPool.SetBundler(n.bundler)
	n.bundler.Start()

	// R14-MED (2026-07-21): Launch the background zombie-cleanup goroutine
	// so that zombies are reclaimed even when the pool is idle (no new txs).
	// Without this an attacker who floods then stops sending can pin maxSize
	// worth of memory for up to 6h (maxTxAge).
	n.txPool.Start()

	return nil
}

type defaultKeyVersionValidator struct{}

func (d *defaultKeyVersionValidator) ValidateKeyVersion(blockKeyVersion uint64, blockTimestamp int64) error {
	return nil
}

func (d *defaultKeyVersionValidator) GetCurrentKeyVersion() uint64 {
	return 0
}

type qposKeyVersionValidator struct {
	qpos *consensus.QPOS
}

func (qkv *qposKeyVersionValidator) ValidateKeyVersion(blockKeyVersion uint64, blockTimestamp int64) error {
	return qkv.qpos.ValidateKeyVersion(blockKeyVersion, blockTimestamp)
}

func (qkv *qposKeyVersionValidator) GetCurrentKeyVersion() uint64 {
	return qkv.qpos.GetCurrentKeyVersion()
}

// initConsensus initializes the consensus components
func (n *Node) initConsensus() error {
	n.validatorManager = consensus.NewValidatorManager()
	// FIX: When the genesis declares an explicit minSignatures
	// threshold (e.g. testnet = 3 for 4 validators, tolerating 1 failure), use it
	// as the checkpoint fallback instead of DefaultCheckpointConfig() (4, sized for
	// 6 validators). The dynamic ComputeMinSignatures() still takes precedence
	// once the live validator set is known.
	cpConfig := consensus.DefaultCheckpointConfig()
	if n.genesis != nil && n.genesis.MinSignatures > 0 {
		cpConfig.MinSignatures = n.genesis.MinSignatures
	}
	n.checkpointManager = consensus.NewCheckpointManager(cpConfig, n.validatorManager)
	n.blockValidator = core.NewBlockValidator(n.chainID, n.config.MaxGasLimit)
	// QR-40: epoch-gated VRF proof enforcement. 0 keeps the historical
	// behavior; a non-zero value must be identical on every node.
	// H-04 (ported from node 8245a07): VRFProofEnforcementActivationEpoch is
	// an independent override; when unset it preserves the legacy
	// ConsensusHardeningActivationEpoch wiring.
	vrfActivationEpoch := n.config.VRFProofEnforcementActivationEpoch
	if vrfActivationEpoch == 0 {
		vrfActivationEpoch = n.config.ConsensusHardeningActivationEpoch
	}
	n.blockValidator.SetVRFEnforcedEpoch(vrfActivationEpoch)
	// H-03: per-transaction ChainID equality gate (ported from node 8245a07).
	// 0 = active from genesis (hardened default); math.MaxUint64 = disabled
	// (legacy behavior). See core.TxChainIDEnforcementDisabled.
	n.blockValidator.SetTxChainIDEnforcementEpoch(n.config.TxChainIDEnforcementActivationEpoch)
	// TSS-R3-B-1 P0/P1: the block validator's per-epoch Dilithium3 v1
	// group-signature verification branch. 0 (the default) keeps the branch
	// inert; a configured epoch must be identical on every node. The epoch's
	// v1 group public keys are served read-only from the QTD anchor custody
	// (wired below in wireTSSVerifier), so only anchor-checked keys are
	// reachable by the branch.
	n.blockValidator.SetTSSV1ProposalActivationEpoch(n.config.TSSV1ProposalActivationEpoch)
	// GHSA-xwvp-f45j-9xvq (C-01): arm strict slot monotonicity at the
	// configured height (default 0 preserves historical replay).
	n.blockValidator.SetSlotMonotonicityActivationHeight(n.config.SlotMonotonicityActivationHeight)
	n.blockValidator.SetPermanentSlashActivationHeight(n.config.PermanentSlashActivationHeight)

	n.blockValidator.SetValidatorLookup(&epochValidatorKeyLookup{node: n})
	n.blockValidator.SetKeyVersionValidator(&defaultKeyVersionValidator{})

	// AUDIT (2026) R4-ECON-02: Wire NonceReader so block validation
	// rejects already-executed (replayed) transactions that waste block
	// space and Dilithium verification time.
	if n.stateDB != nil {
		n.blockValidator.SetNonceReader(n.stateDB)
	}

	// AUDIT (2026) R4-NODE-01: Wire ForkRuleProvider so block validation
	// enforces fork-gated consensus rules (MaxBlockGas, MaxTxSize, BlockTime)
	// active at each block's height. Without this, the ForkManager constructed
	// in initUpgrade is dead code — planned hard forks never take effect.
	if n.forkManager != nil {
		n.blockValidator.SetForkRuleProvider(&forkRuleProviderAdapter{fm: n.forkManager})
	}

	// AUDIT-FULL-ROUND1-2026-08-15 P0-02 FIX: wire the on-chain multisig
	// signer-roster provider so BlockValidator routes TxTypeMultiSig
	// transactions to encoding.VerifyMultiSigAuthorization. Without this
	// adapter every MultiSig-containing block was rejected fail-closed by
	// encoding.VerifyTransactionAuthorization's ErrAuthMultiSigUnsupported.
	// The adapter shares n.multisigStore with the executor and RPC API —
	// single source of truth for the on-chain wallet registry.
	if n.multisigStore != nil {
		n.blockValidator.SetMultiSigRosterProvider(&multisigRosterProviderAdapter{store: n.multisigStore})
	}

	// SECURITY FIX: Share the txpool's SigningVerifier with the block validator.
	// This ensures block validation verifies all transaction signatures (preventing
	// malicious proposers from including forged-signature txs) while sharing the
	// SignatureCache for maximum cache hit rates (txs verified in txpool are
	// cache hits when the same txs appear in blocks).
	if n.txPool != nil {
		if tv, ok := n.txPool.Validator(); ok {
			if sv := tv.GetSigningVerifier(); sv != nil {
				n.blockValidator.SetSigningVerifier(sv)
				nodeLog.Info("Shared SigningVerifier between txpool and block validator (50K SignatureCache)")
			}
		}
	}

	// Initialize staking manager
	n.stakingManager = economics.NewStakingManager(nil) // Use default config

	// Initialize DeFi manager
	n.defiManager = economics.NewDeFiManager(nil) // Use default config
	nodeLog.Info("DeFi manager initialized")

	// Initialize governance manager
	n.governanceManager = economics.NewGovernanceManager(nil)
	n.governanceManager.SetStakeQuerier(&stakeQuerierAdapter{sm: n.stakingManager})
	// VOXY-F1 FIX (2026-12-12): quorum denominators are computed from the
	// on-chain total-stake aggregate; client-supplied totalVotePower values
	// are ignored (see economics.SetTotalStakeQuerier).
	n.governanceManager.SetTotalStakeQuerier(&totalStakeQuerierAdapter{sm: n.stakingManager})
	n.governanceManager.InitializeParameters(economics.DefaultGovernanceParameters())
	// Set data directory for persistence (proposals survive restart)
	govDataDir := filepath.Join(n.config.DataDir, "governance")
	if err := n.governanceManager.SetDataDir(govDataDir); err != nil {
		nodeLog.Warn("Failed to load governance state: %v", err)
	}
	// R42-GOVDEP-01 (2026-08-03): enable production hardening on recognized
	// production networks so CreateProposal rejects nil DepositLocker
	// (zero-cost proposal DoS guard). Devnet (1333) keeps the legacy
	// warning-only behavior so contract authors can prototype without
	// wiring a locker; mainnet/testnet must fail-closed.
	//
	// R3-09 (2026-10-21): the locker is now actually wired below, so this
	// fail-closed branch is a defense-in-depth check rather than the
	// permanent proposal-creation failure it used to be. The locker reserves
	// the deposit against the proposer's free on-chain balance and persists
	// reservations next to the governance state.
	switch n.chainID {
	case 1668, 1669:
		n.governanceManager.SetProductionMode(true)
		nodeLog.Info("Governance production hardening enabled (chainID=%d): nil DepositLocker will fail-closed", n.chainID)
	}
	depositLocker, err := newGovernanceDepositLocker(
		filepath.Join(govDataDir, "deposit-locks.json"),
		func(addr types.Address) (*big.Int, error) {
			n.mu.RLock()
			sdb := n.stateDB
			n.mu.RUnlock()
			if sdb == nil {
				return nil, fmt.Errorf("state database is not initialized")
			}
			return sdb.GetBalance(addr), nil
		},
	)
	if err != nil {
		return fmt.Errorf("initialize governance deposit locker: %w", err)
	}
	n.governanceManager.SetDepositLocker(depositLocker)
	nodeLog.Info("Governance deposit locker wired (governance/deposit-locks.json)")
	nodeLog.Info("Governance manager initialized")

	// Initialize economics components (inflation, gas fees, fee distribution, rewards, DeFi incentives, liquid staking)
	initialSupply := big.NewInt(0)
	if n.genesis != nil {
		if allocs, allocErr := n.genesis.GetAllocations(); allocErr == nil {
			for _, balance := range allocs {
				initialSupply.Add(initialSupply, balance)
			}
		}
	}
	n.inflationModel = economics.NewInflationModel(nil, initialSupply)

	gfc, gfcErr := economics.NewGasFeeCollector(nil)
	if gfcErr != nil {
		return fmt.Errorf("failed to create gas fee collector: %w", gfcErr)
	}
	n.gasFeeCollector = gfc

	rc, rcErr := economics.NewRewardCalculator(nil)
	if rcErr != nil {
		return fmt.Errorf("failed to create reward calculator: %w", rcErr)
	}
	n.rewardCalculator = rc

	rd, rdErr := economics.NewRewardDistributor(n.rewardCalculator, 2500)
	if rdErr != nil {
		return fmt.Errorf("failed to create reward distributor: %w", rdErr)
	}
	n.rewardDistributor = rd

	// Treasury, developer, and insurance addresses default to zero address;
	// in production these should be configured via governance or config.
	// R32-P3-5 FIX: Use real addresses for Treasury/Developer/Insurance pools.
	// Previously all three were types.Address{} (zero address), causing distributed
	// fees to be effectively burned. Now they map to the project's designated accounts:
	// Treasury → account 8 (foundation reserve) 0xa8f6063b8a979f9f24757de03edfe87dab85e2c1
	// Developer → account 6 (development fund) 0xbb8c1a37192a94fdff8f85a7e3e19b26cdd426a5
	// Insurance → account 4 (ecosystem fund) 0xc5efb24a48b426dde56544a683cb9031a034b64a
	treasuryAddr, addrErr := types.ParseHexAddress("0xa8f6063b8a979f9f24757de03edfe87dab85e2c1")
	if addrErr != nil {
		return fmt.Errorf("invalid treasury address: %w", addrErr)
	}
	developerAddr, addrErr := types.ParseHexAddress("0xbb8c1a37192a94fdff8f85a7e3e19b26cdd426a5")
	if addrErr != nil {
		return fmt.Errorf("invalid developer address: %w", addrErr)
	}
	insuranceAddr, addrErr := types.ParseHexAddress("0xc5efb24a48b426dde56544a683cb9031a034b64a")
	if addrErr != nil {
		return fmt.Errorf("invalid insurance address: %w", addrErr)
	}
	// FIX: FeeDistributionInterval was hardcoded to 100 in
	// DefaultFeeDistributionConfig. Now configurable via node config.
	// 0 means use the default (100).
	feeDistConfig := economics.DefaultFeeDistributionConfig()
	if n.config.FeeDistributionInterval > 0 {
		feeDistConfig.DistributionInterval = n.config.FeeDistributionInterval
	}
	n.feeDistributor = economics.NewFeeDistributor(feeDistConfig, n.stakingManager, treasuryAddr, developerAddr, insuranceAddr)

	n.defiIncentiveManager = economics.NewDeFiIncentiveManager(big.NewInt(0))

	n.liquidStakingManager = economics.NewLiquidStakingManager(nil, n.stakingManager)
	// R37-INFO FIX (2026-07-31): CompoundRewards is fail-closed when no
	// TreasuryVerifier is injected. No on-chain treasury view is wired at
	// this layer yet, so explicitly opt out of verification here — this
	// makes the skip a conscious, visible decision instead of the previous
	// silent nil default.
	// TODO: inject a real TreasuryVerifier backed by chain state so reward
	// compounding is verified against actual treasury deposits.
	n.liquidStakingManager.AllowUnverifiedCompounding()

	// R43-ECON-POOLID-01 (2026-08-03): enable liquid staking production
	// hardening on mainnet (1668/1670) and testnet (1669). CreatePool
	// then REQUIRES a non-zero blockHeight variadic, eliminating the
	// non-deterministic time.Now() fallback for pool ID derivation that
	// would break cross-node consensus on pool identity. Devnet
	// (1333/1334) keeps the fallback for backward compatibility with
	// existing devnet tests, mirroring the governance R42-GOVDEP-01 gating
	// pattern above.
	if n.chainID == 1668 || n.chainID == 1669 || n.chainID == 1670 {
		n.liquidStakingManager.SetProductionMode(true)
	}

	nodeLog.Info("Economics components initialized (inflation, gas fees, fee distribution, rewards, DeFi incentives, liquid staking)")

	// FIX: Create EconomicsManager and wire all existing sub-components into it.
	// Without this, EconomicsManager.ProcessBlock() (which contains the  FeeDistributor
	// integration) is dead code — gas fees are never collected or distributed per-block.
	// We create the manager via NewEconomicsManager (which initializes internal fields like
	// totalSupply and config) and then replace its sub-components with the already-created
	// instances above, so there is exactly one instance of each component (no duplication).
	em, emErr := economics.NewEconomicsManager(nil)
	if emErr != nil {
		return fmt.Errorf("failed to create economics manager: %w", emErr)
	}
	em.RewardCalculator = n.rewardCalculator
	em.RewardDistributor = n.rewardDistributor
	em.GasFeeCollector = n.gasFeeCollector
	em.StakingManager = n.stakingManager
	em.GovernanceManager = n.governanceManager
	em.SetFeeDistributor(n.feeDistributor)
	em.SetInflationModel(n.inflationModel)
	em.SetTotalSupply(initialSupply)
	n.economicsManager = em

	// FIX: Register totalStaked synchronization callback.
	// When consensus reduces a validator's stake (e.g., via slashing), the
	// EconomicsManager's StakingManager must be updated to keep totalStaked
	// in sync. Without this callback, the two totalStaked values drift.
	if n.validatorManager != nil {
		if vs, vsErr := n.validatorManager.GetValidatorSet(); vsErr == nil && vs != nil {
			vs.SetStakeChangedCallback(func(addr types.Address, newStake *big.Int) {
				// RecomputeTotalStaked is the safest approach — it recalculates
				// from actual individual stakes, avoiding any drift accumulation.
				n.stakingManager.RecomputeTotalStaked()
			})
		}
	}

	nodeLog.Info("EconomicsManager initialized — ProcessBlock fee distribution active")

	// Add initial validators from genesis (bootstrap with 0 stake)
	// Validators will receive QAU and stake via normal transactions after launch,
	// keeping genesis.json clean of any founder-controlled allocations.
	if n.genesis != nil {
		for _, v := range n.genesis.Validators {
			addr, err := parseAddressString(v.Address)
			if err != nil {
				return fmt.Errorf("invalid validator address %q: %w", v.Address, err)
			}
			var pubKey *crypto.PublicKey
			if v.PublicKey != "" {
				pkBytes, pkErr := hex.DecodeString(stripHexPrefix(v.PublicKey))
				if pkErr != nil {
					return fmt.Errorf("invalid validator public key %q: %w", v.PublicKey, pkErr)
				}
				var keyErr error
				pubKey, keyErr = crypto.PublicKeyFromBytes(pkBytes)
				if keyErr != nil {
					return fmt.Errorf("invalid validator public key bytes %q: %w", v.PublicKey, keyErr)
				}
			}
			// Bootstrap: add validator with genesis stake, activate for block production
			// Parse stake from genesis config (decimal string in wei)
			var genesisStake *big.Int
			if v.Stake != "" {
				if s, ok := new(big.Int).SetString(v.Stake, 10); ok {
					genesisStake = s
				}
			}
			if genesisStake == nil {
				genesisStake = big.NewInt(0)
			}
			if vmErr := n.validatorManager.AddGenesisValidator(addr, addr, pubKey, genesisStake, 100, 0); vmErr != nil {
				nodeLog.Error("Failed to add genesis validator %s: %v", addr.String(), vmErr)
			}
			// R42-P0 FIX (2026-08-05): Inject genesis stake into EconomicsManager
			// (StakingManager.stakes) as well. Previously only ValidatorManager
			// (consensus layer) was injected, causing EconomicsManager.ProcessBlock
			// to fail with "no validator for reward" on every block → no rewards
			// distributed, no finality, executive chamber empty. The compensation
			// logic in syncStakingFromChain() only runs when latestHeight > 0,
			// so on a fresh chain it never executes.
			// Safe with restart: syncStakingFromChain calls SyncFromChain first
			// (clears sm.stakes), then re-adds genesis stakes, so no duplication.
			if genesisStake.Sign() > 0 {
				if smErr := n.stakingManager.Stake(addr, genesisStake, 100, 0); smErr != nil {
					nodeLog.Warn("Failed to inject genesis stake into EconomicsManager: addr=%x, err=%v", addr[:8], smErr)
				}
			}
			// Validator is already active from AddGenesisValidator (Active=true).
			// Stake is set from genesis config — no separate staking transaction needed.
		}
	}

	return nil
}

// initOptimizations initializes the optimization modules.
func (n *Node) initOptimizations() error {
	// CRIT-1/CRIT-2 (R8 2026-07-19 FIX) + R31-HIGH-1 FIX (2026-09-06):
	// Production hard guard, now fail-closed. The parallel QVM executor has
	// known consensus-safety holes (MVMemory Version.Value not populated,
	// validateTransaction missing codeKey check) that can cause different
	// validators to compute different states -> consensus divergence.
	//
	// R31-HIGH-1: the previous guard keyed ONLY on QAU_PRODUCTION=1 -- an
	// operator who forgot the env var on a mainnet deployment would run
	// the known-unsafe executor. params.ParallelQVMAllowed closes both
	// failure modes at once:
	//  1. a mainnet network ID is production by definition (env var or not),
	//  2. on non-production networks the executor additionally requires the
	//     EXPLICIT opt-in QAU_ENABLE_PARALLEL_QVM=1 (a stray config
	//     `enabled: true` alone no longer arms it).
	if n.config.ParallelExecution.Enabled {
		if !params.ParallelQVMAllowed(n.chainID) {
			nodeLog.Warn("[CRIT-1/CRIT-2 GUARD / R31-HIGH-1] force-disabling ParallelExecution.Enabled: "+
				"the parallel QVM executor has known consensus-safety holes (MVMemory Version."+
				"Value not populated, validateTransaction missing codeKey check) and is "+
				"refused in production mode (mainnet chain ID or QAU_PRODUCTION=1). "+
				"On devnets it requires the explicit opt-in QAU_ENABLE_PARALLEL_QVM=1. "+
				"chainID=%d isProduction=%v", n.chainID, params.IsProduction(n.chainID))
			n.config.ParallelExecution.Enabled = false
		}
	}

	// Initialize parallel QVM executor
	if n.config.ParallelExecution.Enabled {
		pqvmConfig := &parallel.ParallelQVMConfig{
			NumWorkers:                 n.config.ParallelExecution.NumWorkers,
			MaxRetries:                 n.config.ParallelExecution.MaxRetries,
			EnableSpeculativeExecution: true,
			// AUDIT (2026) QVM B-1 FIX: Set ChainID so Execute doesn't
			// reject all calls with ErrChainIDNotSet. Without this, parallel
			// QVM was wired but completely non-functional.
			ChainID: n.chainID,
		}
		n.parallelQVM = parallel.NewParallelQVM(pqvmConfig)
	}

	// Initialize multi-level cache
	n.multiCache = cache.NewMultiLevelCache(newMultiLevelCacheConfig(n.config.CacheConfig))

	return nil
}

// newMultiLevelCacheConfig translates the operator-facing CacheOptConfig into
// the cache package's MultiLevelCacheConfig.
//
// MEMORY-BUDGET FIX: the previous inline literal set only the L1/L2 tiers and
// the single TTL field, which produced two silent misconfigurations:
//  1. the L3 tier was built with a zero capacity — NewLRUCache promotes that
//     to a degenerate 1-slot LRU and logs a "[WARN] capacity=0; promoting to
//     1" warning on every node start;
//  2. cache.NewMultiLevelCache reads the per-tier L*TTL fields and ignores
//     the single TTL field, so no tier had an expiry at all.
//
// This builder wires capacity, memory limit and TTL for all three tiers from
// the config; the defaults in DefaultConfig keep every tier real.
func newMultiLevelCacheConfig(cfg CacheOptConfig) *cache.MultiLevelCacheConfig {
	return &cache.MultiLevelCacheConfig{
		L1MaxSize:    cfg.L1MaxSize,
		L1MaxMemory:  cfg.L1MaxMemory,
		L2MaxSize:    cfg.L2MaxSize,
		L2MaxMemory:  cfg.L2MaxMemory,
		L3MaxSize:    cfg.L3MaxSize,
		L3MaxMemory:  cfg.L3MaxMemory,
		L1TTL:        secondsToTTL(cfg.TTLSeconds),
		L2TTL:        secondsToTTL(cfg.TTLSeconds),
		L3TTL:        secondsToTTL(cfg.TTLSeconds),
		PromoteOnHit: true,
	}
}

// secondsToTTL converts the config's TTL seconds into a time.Duration.
// A non-positive value maps to the zero duration, which the cache package
// treats as "no expiry" — matching the previous (accidental) behavior for
// deployments that explicitly set ttlSeconds to 0.
func secondsToTTL(seconds int) time.Duration {
	if seconds <= 0 {
		return 0
	}
	return time.Duration(seconds) * time.Second
}

// initP2P initializes the P2P network host (without starting it).
//
// P2P-R13-CRIT-004 (2026-07-21) FIX: Previously this method created the host
// AND immediately called Start() — opening the listener and beginning to
// accept peer connections. initP2PSignatureVerifier() was called much later
// (after startServices). During this multi-second window the host was
// accepting connections and GossipSub messages while payloadVerifier == nil,
// causing signature verification to be silently skipped (fail-open). An
// attacker who knew a node was restarting could inject forged
// blocks/votes/transactions during this window.
//
// The fix splits the lifecycle: initP2P() now only creates the host. The
// actual Start() is deferred to startP2P(), which is called AFTER
// initP2PSignatureVerifier() completes — so by the time the host begins
// accepting connections, the Dilithium3 payload verifier is already wired
// into both the direct-P2P MessageValidator and the GossipSub router.
func (n *Node) initP2P() error {
	bootstrapPeers := make([]string, 0)
	bootstrapPeers = append(bootstrapPeers, n.config.BootstrapPeers...)

	// audit-fix R3-Info-1: removed dead NodeID assignment — NewHost()
	// generates a Dilithium3 keypair and derives PeerID from the public key,
	// overwriting any value set here.
	// CRITICAL-DEVMODE FIX: Pass NetworkID so p2p layer can enforce DevMode security checks.
	cfg := &p2p.Config{
		ListenAddr:     n.config.ListenAddr,
		BootstrapPeers: bootstrapPeers,
		MaxPeers:       n.config.MaxPeers,
		EnableDHT:      n.config.EnableDHT,
		NodeDBPath:     n.config.NodeDBPath,
		DevMode:        n.config.DevMode,
		NetworkID:      n.config.NetworkID,
		NodeKeyPath:    n.config.NodeKeyPath,
		ExternalIP:     n.config.ExternalIP,
	}

	host, err := p2p.NewHost(cfg)
	if err != nil {
		return err
	}

	n.p2pHost = host

	// AUDIT run-3 H-01 FIX: activate the Protocol V2 status-authentication
	// controls. The p2p host already implements a clock-skew freshness window,
	// an active-validator-set membership check, and a session-nonce replay
	// tracker, but production never wired any of them, so the checks were inert
	// and a replayed validator status could hijack the address→PeerID mapping.
	n.p2pHost.SetStatusFreshnessWindowSec(statusFreshnessWindowSec)
	n.p2pHost.SetSessionNonceTracker(p2p.NewSessionNonceTracker())
	if err := n.p2pHost.EnableSessionNoncePersistence(filepath.Join(n.config.DataDir, "status_nonces.json")); err != nil {
		nodeLog.Warn("initP2P: failed to enable status nonce persistence: %v", err)
	}
	n.p2pHost.SetActiveValidatorIdentityVerifier(n)

	// P2P-R13-CRIT-004: Do NOT call p2pHost.Start() here. Start() is deferred
	// to startP2P() which runs after initP2PSignatureVerifier() — eliminating
	// the TOCTOU window where the host accepted connections with no payload
	// signature verifier wired.
	return nil
}

// statusFreshnessWindowSec bounds how far a signed status timestamp may drift
// from the local clock. Status messages are broadcast every 15s, so 120s
// tolerates normal clock skew while keeping the replay window small.
const statusFreshnessWindowSec = 120

// VerifyActiveValidator implements p2p.ActiveValidatorIdentityVerifier
// (AUDIT run-3 H-01). It confirms that the (address, publicKey) pair claimed by
// a signed status belongs to a currently active validator, so a validator that
// has been removed from the active set can no longer own the address→PeerID
// mapping.
func (n *Node) VerifyActiveValidator(addr types.Address, publicKey []byte) error {
	if n.validatorManager == nil {
		return errors.New("validator manager not initialized")
	}
	for _, v := range n.validatorManager.GetActiveValidators() {
		if v == nil || v.Address != addr {
			continue
		}
		if v.PublicKey == nil {
			// AUDIT run-4 REG-02 FIX: legacy or third-party genesis files may
			// carry validator entries without a publicKey field. The host has
			// already proven that the status signature verifies under the
			// claimed key AND that the key derives the claimed address
			// (pubKey.Address() == status.ValidatorAddress), so an attacker
			// cannot claim this address without a Dilithium key that hashes to
			// it. Falling back to active-set membership by address keeps the
			// anti-hijack guarantee and avoids permanently losing the
			// address→PeerID mapping (which would break TSS/DKG routing).
			syncLog.Warn("REG-02 fallback: active validator %s has no public key in the active set; verifying membership by address only", addr.ToHexAddress())
			return nil
		}
		if !bytes.Equal(v.PublicKey.Bytes(), publicKey) {
			return fmt.Errorf("validator %s public key mismatch", addr.ToHexAddress())
		}
		return nil
	}
	return fmt.Errorf("validator %s is not in the active set", addr.ToHexAddress())
}

// startP2P starts the P2P host (listener + dialers + GossipSub router).
//
// P2P-R13-CRIT-004 (2026-07-21) FIX: This is the second half of the split
// lifecycle. It MUST run after initP2PSignatureVerifier() so that the
// payload signature verifier is already wired when the host begins accepting
// connections. Calling Start() before the verifier is wired opens a TOCTOU
// window where attackers can inject forged P2P messages that bypass
// signature verification.
func (n *Node) startP2P() error {
	if n.p2pHost == nil {
		return nil
	}
	if err := n.p2pHost.Start(); err != nil {
		return err
	}
	// Print enode URL so operators can configure -bootnodes on peer nodes
	enodeURL := n.p2pHost.EnodeURL()
	// FIX: Do not log the full enode URL (contains full public key).
	// Log a truncated version for identification, and the full URL only at
	// debug level for operators who need it.
	redactedEnode := redactEnodeURL(enodeURL)
	nodeLog.Info("P2P host started, enode: %s", redactedEnode)
	nodeLog.Debug("Full enode URL (for -bootnodes): %s", enodeURL)
	return nil
}

// initP2PSignatureVerifier wires up the Dilithium3 payload signature
// verifier for both the direct-P2P MessageValidator and the GossipSub
// router.
//
// P2P-R12-CRIT-001 (2026-07-20) FIX: R11 added the Dilithium3PayloadVerifier
// framework in p2p/signature_verifier.go and the SetPayloadSignatureVerifier
// setters on MessageValidator / GossipSub, but the node init flow never
// instantiated a verifier or called the setters. As a result both
// payloadVerifier fields stayed nil, the `if v.payloadVerifier != nil`
// checks in the validation paths skipped signature verification entirely,
// and attackers could forge arbitrary P2P messages (blocks, votes,
// transactions, QTD partial seals) that would propagate through the
// network before being rejected by application-layer validation.
//
// This method MUST run after:
//   - initP2P (creates p2pHost)
//   - initConsensus (creates blockValidator with ValidateSignature)
//   - startServices (creates blockProducer + QPOS for attestation verification)
//
// Verification semantics:
//   - KindBlock: decode via encoding.UnmarshalBlock, then call
//     n.blockValidator.ValidateSignature(header). Fail-closed if
//     blockValidator is nil (returns ErrSignatureInvalid).
//   - KindVote / KindAttestation: parse the wire-format attestation via
//     n.parseAttestation, then call QPOS.VerifyAttestationSignature(att).
//     Fail-closed while blockProducer or QPOS is nil (returns
//     ErrSignatureInvalid). Once QPOS is initialized, this performs a
//     full Dilithium3 signature check against the validator's public key.
//   - KindTransaction: handled inside Dilithium3PayloadVerifier itself
//     (transactions carry their own PublicKey, no lookup needed).
//   - KindOther / KindUnknown: skipped (no signature required).
func (n *Node) initP2PSignatureVerifier() {
	if n.p2pHost == nil {
		// P2P disabled (e.g., SyncOnlyMode without a host). Nothing to wire.
		return
	}

	blockVerify := func(payload []byte) error {
		if n.blockValidator == nil {
			// Fail-closed: block signature verification unavailable.
			return p2p.ErrSignatureInvalid
		}
		blk, err := encoding.UnmarshalBlock(payload)
		if err != nil {
			return fmt.Errorf("%w: failed to decode block: %v", p2p.ErrSignatureInvalid, err)
		}
		if blk == nil || blk.Header == nil {
			return p2p.ErrSignatureMissing
		}
		return n.blockValidator.ValidateSignature(blk.Header)
	}

	voteVerify := func(payload []byte) error {
		// Fail-closed while QPOS is not yet initialized. During startup
		// (before startServices creates blockProducer), gossip messages
		// may already arrive — rejecting them is safer than accepting
		// unverified, and they will be re-propagated by honest peers
		// after this node's QPOS comes online.
		if n.blockProducer == nil || n.blockProducer.QPOS() == nil {
			return p2p.ErrSignatureInvalid
		}
		att, err := n.parseAttestation(payload)
		if err != nil {
			return fmt.Errorf("%w: failed to decode attestation: %v", p2p.ErrSignatureInvalid, err)
		}
		if att == nil {
			return p2p.ErrSignatureMissing
		}
		return n.blockProducer.QPOS().VerifyAttestationSignature(att)
	}

	verifier := p2p.NewDilithium3PayloadVerifier(blockVerify, voteVerify)

	// Wire the direct-P2P path (MsgTypeBlock/Vote/Transaction messages
	// exchanged via host.broadcast / stream handlers).
	if mv := n.p2pHost.MessageValidator(); mv != nil {
		mv.SetPayloadSignatureVerifier(verifier)
	}

	// Wire the GossipSub path (TopicBlocks/Votes/Transactions/Attestations).
	// The adapter converts the topic-based verifier interface to the
	// kind-based verifier interface.
	if gs := n.p2pHost.GossipSub(); gs != nil {
		gs.SetPayloadSignatureVerifier(p2p.NewTopicPayloadVerifierAdapter(verifier))
	}

	nodeLog.Info("P2P payload signature verifier wired (P2P-R12-CRIT-001): block + vote + tx verification active")
}

// initDanksharding initializes the danksharding / DA committee engine.
// P1-1 (2026-07-14): Creates and wires all DA components (blob storage, DAS
// client, network manager, committee manager, attestation collector, subnet
// manager, garbage collector) into a DankshardingEngine instance, then
// injects the P2P bridge and starts the engine.
//
// This method is a no-op when config.Danksharding.Enabled is false (the
// default). Operators must explicitly enable DA via the config file's
// "danksharding" section.
//
// Initialization order: must run AFTER initP2P (needs p2pHost for the P2P
// bridge) and AFTER initConsensus (needs validatorManager for committee
// computation). The getRandao callback uses a lazy lookup because
// blockProducer is created later in startServices().
func (n *Node) initDanksharding() error {
	daCfg := n.config.Danksharding
	if !daCfg.Enabled {
		nodeLog.Info("Danksharding/DA committee disabled by configuration")
		return nil
	}

	// AUDIT (2026) DA-FIX (CRITICAL): Defense-in-depth mainnet
	// hard guard. Config.Validate() should have caught this already, but
	// this guard ensures the block is enforced even if Validate is bypassed
	// (e.g., programmatic config construction, partial reload, or future
	// refactors). The DA subsystem's KZG commitments and opening proofs are
	// hash placeholders, not real polynomial commitments — enabling DA on
	// mainnet would give false availability guarantees. See DA-.
	if n.config.NetworkID == MainnetNetworkID {
		return fmt.Errorf("danksharding/DA committee cannot be enabled on mainnet "+
			"(networkId=%d): KZG commitments are hash placeholders (DA-). "+
			"Disable danksharding.enabled in config", n.config.NetworkID)
	}

	nodeLog.Info("Initializing Danksharding/DA committee engine (P1-1)")

	// 1. Blob storage — in-memory for now. P0-9 implemented
	// PersistentBlobStorage; node integration can swap this in later.
	blobStorage := encoding.NewBlobStorage()

	// 2. DAS client for availability sampling.
	dasClient := encoding.NewDASClient(encoding.DefaultDASConfig())

	// 3. Blob network manager for cross-node cell requests.
	networkMgr := encoding.NewBlobNetworkManager(blobStorage, dasClient)

	// 4. DA committee manager with lazy validator/randao lookups.
	// getValidators uses the validator manager (available from initConsensus).
	// getRandao uses a lazy lookup because blockProducer is created later
	// in startServices(). When blockProducer is nil (before startServices),
	// returns zero hash — GetCommittee will fail with "insufficient active
	// validators" which is the correct behavior during startup.
	committeeMgr := consensus.NewDACommitteeManager(
		func() []*consensus.ValidatorInfo {
			if n.validatorManager == nil {
				return nil
			}
			return n.validatorManager.GetActiveValidators()
		},
		func(epoch uint64) types.Hash {
			if n.blockProducer == nil {
				return types.Hash{}
			}
			qpos := n.blockProducer.QPOS()
			if qpos == nil {
				return types.Hash{}
			}
			// AUDIT (2026) DA-FIX: Eliminate last-revealer bias
			// in the DA committee shuffle seed. See selectDACommitteeSeed
			// (da_r5_03_seed.go) for the full three-tier rationale and
			// unit tests.
			return selectDACommitteeSeedGated(qpos, epoch)
		},
	)
	// Apply runtime config (enabled flag + committee size override).
	committeeMgr.SetConfig(daCfg.ToDACommitteeConfig())

	// 5. Attestation collector with committee size for index validation.
	attestCollector := consensus.NewDAAttestationCollector()
	committeeSize := daCfg.CommitteeSize
	if committeeSize <= 0 {
		committeeSize = consensus.DACommitteeSize
	}
	attestCollector.SetCommitteeSize(committeeSize)

	// AUDIT (2026) R4-CRND-02 FIX: Wire the production attestation
	// verifier into the collector. Without this, SubmitAttestation falls
	// back to fail-closed mode (rejecting all submissions) — or worse, if
	// a future change flips the default to accept-all, unauthenticated
	// attestations could be mixed in to inflate the aggregate availability
	// count, faking data availability for a blob that no committee member
	// actually sampled. The verifier performs three checks: signature
	// validity, validator index range, and committee membership (skipped
	// when the committee is disabled, e.g., on testnet/devnet).
	daValidatorLookup := func() []*consensus.ValidatorInfo {
		if n.validatorManager == nil {
			return nil
		}
		return n.validatorManager.GetActiveValidators()
	}
	attestCollector.SetAttestationVerifier(
		consensus.NewDAAttestationVerifier(daValidatorLookup, committeeMgr),
	)

	// 6. Subnet manager for column-to-subnet assignment.
	subnetMgr := consensus.NewDASubnetManager(blobStorage)

	// 7. Garbage collector for old blob data.
	gc := encoding.NewBlobGarbageCollector(blobStorage, func() uint64 {
		if n.blockStore == nil {
			return 0
		}
		// Return current chain height as the slot for GC purposes.
		if blk, err := n.blockStore.GetLatestBlock(); err == nil && blk != nil && blk.Header != nil {
			return blk.Header.Slot
		}
		return 0
	})

	// 8. Create the DankshardingEngine.
	engine := core.NewDankshardingEngine(
		blobStorage,
		dasClient,
		networkMgr,
		committeeMgr,
		attestCollector,
		subnetMgr,
		gc,
		daCfg.ToDankshardingConfig(),
	)

	// 9. Wire the P2P bridge for cross-node DAS sampling.
	// P0-10 provides factory functions that create closures backed by the
	// P2P Host. These enable RequestCell to fetch cells from peers.
	if n.p2pHost != nil {
		engine.SetP2PBridge(
			p2p.NewDASPeerGetter(n.p2pHost),
			p2p.NewDASPeerList(n.p2pHost),
		)
	} else {
		nodeLog.Warn("Danksharding initialized without P2P bridge — DAS sampling limited to local storage")
	}

	// 10. P3-1/P3-3 (2026-07-15): Create and inject DA Prometheus metrics.
	// DAMetrics exposes 10 gauges/counters (qau_da_* namespace) and powers
	// the 5 DA alert rules in metrics/metrics.go. SetDAMetrics must be called
	// BEFORE engine.Start() because the BlobGarbageCollector snapshots the
	// onGC callback at Start() time (to avoid a data race). The same
	// *DAMetrics instance is also injected into the global Metrics instance
	// as a DAMetricProvider so the AlertManager can evaluate DA alert rules.
	daMetrics := consensus.NewDAMetrics()
	daMetrics.SetCommitteeSize(committeeSize)
	engine.SetDAMetrics(daMetrics)
	metrics.Global().SetDAMetricProvider(daMetrics)
	nodeLog.Info("DA Prometheus metrics enabled (10 metrics, qau_da_* namespace) + 5 alert rules")

	// 11. Start the engine (starts GC, wires cellGetter, registers P2P protocol).
	if err := engine.Start(); err != nil {
		return fmt.Errorf("failed to start DankshardingEngine: %w", err)
	}

	n.danksharding = engine
	nodeLog.Info("Danksharding/DA committee engine started successfully (committeeSize=%d)", committeeSize)
	return nil
}

// redactEnodeURL truncates the public key in an enode URL to prevent leaking
// the full node identity in logs. Example:
//
//	"enode://abcdef...123@198.51.100.10:9000" → "enode://abcdef…REDACTED@198.51.100.10:9000"
func redactEnodeURL(enodeURL string) string {
	if len(enodeURL) > 22 { // "enode://" = 7 chars + "@" minimum
		atIdx := -1
		for i := 7; i < len(enodeURL); i++ {
			if enodeURL[i] == '@' {
				atIdx = i
				break
			}
		}
		if atIdx > 7 {
			pubkeyPart := enodeURL[7:atIdx]
			if len(pubkeyPart) > 16 {
				return "enode://" + pubkeyPart[:16] + "…REDACTED@" + enodeURL[atIdx+1:]
			}
		}
	}
	return enodeURL
}

// initRPC initializes the RPC server
func (n *Node) initRPC() (retErr error) {
	nodeLog.Info("initRPC called, RPCEnabled=%v", n.config.RPCEnabled)
	if !n.config.RPCEnabled {
		return nil
	}

	allowedOrigins := n.config.AllowedOrigins
	// R7-C3 FIX: Dev mode previously fell back to CORS AllowOrigins=["*"], which
	// lets any website issue credentialed cross-origin RPC against a developer
	// node (and, with personal_sendTransaction, drive unlocked keys to sign).
	// Restrict to localhost origins only; dev tools run on localhost anyway.
	if n.config.DevMode && len(allowedOrigins) == 0 {
		allowedOrigins = []string{
			"http://localhost",
			"http://localhost:3000",
			"http://localhost:5173",
			"http://localhost:8080",
			"http://127.0.0.1",
			"http://127.0.0.1:3000",
			"http://127.0.0.1:5173",
			"http://127.0.0.1:8080",
		}
	}

	cfg := &rpc.Config{
		Addr:           n.config.RPCAddr,
		MaxBatchSize:   100,
		ReadTimeout:    120 * time.Second,
		WriteTimeout:   120 * time.Second,
		AllowedOrigins: allowedOrigins,
	}

	n.rpcServer = rpc.NewServer(cfg)
	nodeLog.Info("RPC server created")

	// Register Personal API handlers for account management first
	keystoreDir := filepath.Join(n.config.DataDir, "keystore")
	personalAPI := rpc.NewPersonalAPI(keystoreDir, &txPoolAdapter{n.txPool, n}, &stateReaderAdapter{n}, &chainInfoAdapter{n})
	// run-3 production-env-gate-not-backstopped (node 8245a07 port): the
	// network ID arms the personal_* production backstop so a mainnet node
	// refuses allow-insecure-unlock even if QAU_PRODUCTION was forgotten.
	personalAPI.SetNetworkID(n.config.NetworkID)
	personalAPI.RegisterHandlers(n.rpcServer)
	nodeLog.Info("Personal API handlers registered")

	// Apply --allow-insecure-unlock flag (Ethereum-compatible)
	if n.config.AllowInsecureUnlock {
		personalAPI.SetAllowInsecureUnlock(true)
	}

	// In dev mode ONLY, auto-unlock dev accounts for testing convenience
	// SECURITY FIX M-2: DevAutoUnlockAccounts must be explicitly set to true
	// This prevents accidental auto-unlock if DevMode is somehow enabled in non-dev config
	if n.config.DevMode && n.config.DevAutoUnlockAccounts {
		nodeLog.Info("WARNING: Dev mode enabled - auto-unlocking dev accounts (NOT FOR PRODUCTION!)")
		// audit-fix M-2: explicitly enable dev mode before calling dev-only methods
		personalAPI.SetDevMode(true)
		devAccountsPath := filepath.Join(n.config.DataDir, "dev_accounts.json")
		if devAccounts, err := loadDevAccountsForUnlock(devAccountsPath); err == nil {
			for _, acc := range devAccounts {
				if err := personalAPI.UnlockFromPrivateKey(acc.PrivateKey); err != nil {
					nodeLog.Warn("Failed to unlock dev account %s: %v", acc.Address, err)
				}
			}
		}
	}

	// F-01: one persistent replay cache shared by every signed RPC namespace.
	// A restart must not forget which nonces were already accepted, otherwise
	// a captured signed request becomes replayable after a node reboot.
	replayStore, replayErr := rpc.OpenAuthReplayStore(filepath.Join(n.config.DataDir, "rpc", "auth_replay.db"))
	if replayErr != nil {
		return fmt.Errorf("open auth replay store: %w", replayErr)
	}
	n.authReplayStore = replayStore
	defer func() {
		if retErr != nil {
			n.closeAuthReplayStore()
		}
	}()

	// Register API handlers using adapter types, with PersonalAPI as AccountManager
	api := rpc.NewAPI(
		&stateReaderAdapter{n},
		&blockReaderAdapter{n.blockStore, n.stateDB, n.config.MaxGasLimit, n},
		&txPoolAdapter{n.txPool, n},
		&chainInfoAdapter{n},
		personalAPI, // AccountManager for eth_sendTransaction
	)
	n.api = api // store for late-injected ConsensusStakeUpdater in startServices()
	api.SetAuthReplayStore(replayStore)
	// Set staking manager
	api.SetStakingManager(&stakingManagerAdapter{n.stakingManager})
	// R131: validator-key registry status (read-only). Resolved lazily via
	// blockProducer → QPOS so it works whether or not this node is a validator.
	api.SetValidatorKeyStatusFn(func(addr types.Address) (map[string]any, error) {
		qpos := n.qposForVK()
		if qpos == nil {
			return nil, fmt.Errorf("qpos not initialized")
		}
		out := map[string]any{}
		if addr != (types.Address{}) {
			st := qpos.ValidatorKeyStatus(addr)
			if st == nil {
				return map[string]any{"validator": addr.String(), "registered": false}, nil
			}
			return vkEntryToJSON(st), nil
		}
		// all entries
		entries := []map[string]any{}
		for _, e := range qpos.ValidatorKeyStatusAll() {
			entries = append(entries, vkEntryToJSON(e))
		}
		out["entries"] = entries
		return out, nil
	})
	// Note: ConsensusStakeUpdater is wired in startServices() after blockProducer
	// is initialized, because it needs n.blockProducer.QPOS() which is nil here.
	// Set contract caller for eth_call operations. The adapter is shared with
	// the Debug and AccessList APIs which also need ContractCaller.
	// R43-QVM-BYTECODE-01: same devnet/prod gating as the bundler-executor above.
	contractCallerExec := qvm.NewExecutor()
	if n.chainID == 1333 || n.chainID == 1334 {
		contractCallerExec.SetDevnetValidation(true)
	}
	contractCaller := &contractCallerAdapter{
		stateDB:    n.stateDB,
		blockStore: n.blockStore,
		qvmExec:    contractCallerExec,
		gasLimit:   n.config.MaxGasLimit,
		chainID:    n.chainID, // P2-13 FIX: pass actual chain ID
		node:       n,
	}
	api.SetContractCaller(contractCaller)
	// R6-01 (2026-10-21 sixth-round audit): the height-keyed snapshot backend
	// behind evm_snapshot/evm_revert is gone — those handlers now refuse, so
	// there is nothing to inject. Fork recovery keeps its own backend below.
	// R45-FORKRECOVERY-API (2026-08-12): wire debug_rollbackChainToHeight
	// backend so the sealer operator can manually resolve a persistent
	// chain fork when syncer-side OnForkRollback can't (e.g. when local
	// branch has invalid blocks since-beforre-peer-tip that don't match
	// peer's parentHash for any re-proposed child).
	api.SetForkRecoveryManager(newForkRecoveryBackend(n))
	// audit-fix WS-H3: enable dev-mode RPC methods only when node is in dev mode
	if n.config.DevMode {
		api.SetDevMode(true)
		n.rpcServer.SetDevMode(true)
		n.rpcServer.SetExposeErrorData(true)
	}
	// / + R73-DEVMODE-STAKE + R74-STAKE-ALLOWLIST: decide the
	// user-allowlist policy for the state-mutating staking/DeFi RPC methods.
	//
	// The allowlist is now explicit opt-in and no longer depends on DevMode:
	// it used to be filled with the genesis validators in production, which
	// made qau_stake unusable for every ordinary user (-32003). Authorization
	// for these methods comes from the mandatory Dilithium3 signature + nonce
	// in verifyStakingSignature / verifyDeFiSignature, and the same state
	// transition is reachable ungated by signing a stake transaction to
	// 0x…1001. See node/rpc_user_allowlist.go for the full rationale.
	userAllowlist, enforceUserAllowlist, allowlistErr := resolveRPCUserAllowlist(
		n.config.RPCUserAllowlist, os.Getenv(rpcUserAllowlistEnv))
	if allowlistErr != nil {
		return fmt.Errorf("RPC user allowlist: %w", allowlistErr)
	}
	if enforceUserAllowlist {
		api.SetAdminAddresses(userAllowlist)
		api.SetEnforceAdminAuth(true)
		nodeLog.Info("Staking/DeFi RPC restricted to %d allowlisted addresses (fail-closed)", len(userAllowlist))
	} else {
		api.SetEnforceAdminAuth(false)
		nodeLog.Info("Staking/DeFi RPC open to any caller with a valid signature (no user allowlist configured)")
	}
	api.RegisterHandlers(n.rpcServer)
	nodeLog.Info("API handlers registered")

	// Register Fee API handlers for EIP-1559 fee history and priority fee
	feeAPI := rpc.NewFeeAPI(
		&blockReaderAdapter{n.blockStore, n.stateDB, n.config.MaxGasLimit, n},
		&feeHistoryReaderAdapter{n.blockStore},
	)
	feeAPI.RegisterHandlers(n.rpcServer)
	nodeLog.Info("Fee API handlers registered")

	// Register DeFi API handlers
	if n.defiManager != nil {
		defiAPI := rpc.NewDeFiAPI(n.defiManager, &blockReaderAdapter{n.blockStore, n.stateDB, n.config.MaxGasLimit, n})
		defiAPI.SetAuthReplayStore(replayStore)
		// Bind the real chain ID into the DeFi signature domain
		// ("QAU-<method>|<chainID>|..."). NewDeFiAPI leaves chainID=0, so
		// without this the cross-chain replay domain separator is inert.
		defiAPI.SetChainID(n.chainID)
		// VOXY-F2 (2026-12-12): legacy bare-concatenation DeFi signatures are
		// rejected by default. Operators may open the compatibility window
		// explicitly while old clients migrate (allowLegacyDefiSignatures).
		if n.config.AllowLegacyDefiSignatures {
			defiAPI.SetAllowLegacyDeFiSignatures(true)
			nodeLog.Warn("allowLegacyDefiSignatures is ENABLED: legacy bare-concatenation DeFi signatures are accepted (compatibility window; scheduled for removal)")
		}
		// R74-STAKE-ALLOWLIST: apply the same policy as the staking API. This
		// used to be SetEnforceAdminAuth(true) in production with no allowlist
		// ever configured — an empty list under enforcement is fail-closed, so
		// all 11 DeFi mutators were rejecting everyone, validators included.
		if enforceUserAllowlist {
			defiAPI.SetAdminAddresses(userAllowlist)
			defiAPI.SetEnforceAdminAuth(true)
		} else {
			defiAPI.SetEnforceAdminAuth(false)
		}
		defiAPI.RegisterDeFiHandlers(n.rpcServer)
		nodeLog.Info("DeFi API handlers registered")
	}

	// Register Governance API handlers
	if n.governanceManager != nil {
		govAPI := rpc.NewGovernanceAPI(n.governanceManager, &blockReaderAdapter{n.blockStore, n.stateDB, n.config.MaxGasLimit, n})
		govAPI.SetAuthReplayStore(replayStore)
		// Bind the real chain ID into the governance signature domain, same
		// rationale as the DeFi wiring above.
		govAPI.SetChainID(n.chainID)
		govAPI.RegisterGovernanceHandlers(n.rpcServer)
		nodeLog.Info("Governance API handlers registered")
	}

	// Register Economics API handlers
	econAPI := rpc.NewEconomicsAPI(
		n.inflationModel,
		n.gasFeeCollector,
		n.feeDistributor,
		n.rewardCalculator,
		n.rewardDistributor,
		n.defiIncentiveManager,
		n.liquidStakingManager,
		n.stakingManager,
		&blockReaderAdapter{n.blockStore, n.stateDB, n.config.MaxGasLimit, n},
	)
	econAPI.SetAuthReplayStore(replayStore)
	// Bind the real chain ID for the economics mutators. R2-04 binds it into
	// the signed message, so a signature produced for one chain cannot be
	// replayed on another (KEYS-08-style cross-chain binding).
	econAPI.SetChainID(n.chainID)
	econAPI.RegisterEconomicsHandlers(n.rpcServer)
	nodeLog.Info("Economics API handlers registered")

	// Initialize TSS Manager for quantum-safe threshold signatures
	tssCfg := tss.TSSConfig{
		Threshold:     n.config.TSSThreshold,
		TotalShares:   n.config.TSSTotalShares,
		SecurityLevel: 256,
	}
	// R33 CONS-05: Enforce threshold >= 2 at the node integration layer too.
	// If the config explicitly sets T=1, we silently bump it to 2 and log a
	// warning — T=1 provides no threshold security (a single share can sign).
	if tssCfg.Threshold < 2 {
		if tssCfg.Threshold > 0 {
			nodeLog.Warn("TSSThreshold=%d in config is insecure (T=1 defeats TSS); bumping to 2 (R33 CONS-05)",
				tssCfg.Threshold)
		}
		tssCfg.Threshold = 2
	}
	if tssCfg.TotalShares <= 0 {
		tssCfg.TotalShares = 3
	}

	if n.genesisBlock != nil {
		genesisHash := block.ComputeBlockHash(n.genesisBlock.Header)
		if !n.config.TSSDistributedDKG {
			// Task 5 (TSSDistributedDKG): a distributed DKG round MUST NOT be
			// deterministic — no single party may control the seed (TSS-).
			// When the runtime distributed DKG switch is ON, skip the
			// genesis-derived seed so generateKeySharesDistributed() accepts
			// the request.
			tssCfg.Seed = genesisHash[:]
			nodeLog.Info("TSS deterministic seed derived from genesis hash: %x", genesisHash[:8])
		}
	}

	var tssErr error
	n.tssManager, tssErr = tss.NewTSSManager(tssCfg)
	if tssErr != nil {
		nodeLog.Error("Failed to initialize TSS manager: %v", tssErr)
	} else {
		nodeLog.Info("TSS manager initialized with threshold=%d and totalShares=%d", tssCfg.Threshold, tssCfg.TotalShares)
	}

	if n.tssManager != nil {
		sharesLoaded, loadErr := n.loadTSSKeyState()
		if loadErr != nil {
			return fmt.Errorf("load encrypted TSS state: %w", loadErr)
		}
		if sharesLoaded {
			nodeLog.Info("TSS encrypted state restored (active shares=%d)", n.tssManager.ShareCount())
		}

		if !sharesLoaded {
			groupKeyLoaded := false
			if n.config.TSSGroupKeyFile != "" {
				if data, err := os.ReadFile(n.config.TSSGroupKeyFile); err == nil {
					if err := n.tssManager.ImportGroupPublicKey(data); err != nil {
						nodeLog.Error("Failed to import TSS group key from %s: %v", n.config.TSSGroupKeyFile, err)
					} else {
						nodeLog.Info("TSS group public key imported from %s (size=%d)", n.config.TSSGroupKeyFile, len(data))
						groupKeyLoaded = true
					}
				}
			}

			// Task 5 (TSSDistributedDKG): wire the distributed DKG coordinator
			// when the switch is ON (non-mainnet only — mainnet is hard-blocked
			// by Config.Validate()). The coordinator injects a real
			// DistributedDKGRunner + P2P DKGTransport into the TSSManager so
			// GenerateKeyShares() below takes the multi-party distributed path
			// instead of the single-process simulated trusted-dealer path.
			// When TSSDistributedDKG is OFF (the default), no coordinator is
			// created and node behavior is unchanged.
			// TSS-R7-08 (2026-09): when distributed DKG is enabled, DEFER it to
			// a background task (runDistributedDKGBackground, launched after
			// startServices). Running it here in initRPC is too early: the
			// blockProducer that resolves this node's participant ID is created
			// later in startServices, and no P2P peers are connected yet — so a
			// synchronous run here made every node believe it was participant=1
			// and timed out Round1 with zero commitments. Set the pending flag
			// and skip the synchronous DKG below; the RPC-M1 guard treats
			// dkgPending as a non-fatal "not ready yet" state.
			if n.config.TSSDistributedDKG && n.tssManager != nil {
				n.dkgPending = true
				nodeLog.Info("TSS distributed DKG ENABLED (TSSDistributedDKG=true) — " +
					"deferring multi-party DKG to background task (runs after peer mesh + " +
					"blockProducer are ready; see runDistributedDKGBackground)")
			}

			if !groupKeyLoaded && !n.dkgPending {
				// TSS- / TSS- (2026-07-17) — Defense-in-depth mainnet guard.
				// Config.Validate() already blocks this combination, but we
				// re-check here to fail-closed if Validate was bypassed (e.g.
				// programmatic Config construction without validation).
				//
				// TSS- GenerateKeyShares() now uses distributed DKG by
				// default (no single point of trust). However, mainnet still
				// MUST NOT run any runtime DKG — even distributed DKG in a
				// single process briefly aggregates s1/s2/t0 in memory. Mainnet
				// validators MUST import pre-generated shares via TSSKeyShareFile
				// (produced by an offline key ceremony).
				if n.config.NetworkID == MainnetNetworkID &&
					os.Getenv("QAU_ALLOW_TRUSTED_DEALER_CEREMONY") != "1" {
					nodeLog.Error("[SECURITY] [BLOCKED] TSS- refusing to run runtime DKG on mainnet " +
						"(networkId=1668). Even though GenerateKeyShares() now uses distributed DKG by " +
						"default, mainnet MUST NOT run any runtime DKG — single-process aggregation " +
						"briefly holds s1/s2/t0 in memory. Provide tssKeyShareFile pointing to " +
						"pre-generated encrypted shares from an offline key ceremony " +
						"(QAU_ALLOW_TRUSTED_DEALER_CEREMONY=1 on an air-gapped host for the trusted-dealer " +
						"ceremony, OR use distributed DKG on air-gapped hosts for threshold >= 2).")
				} else {
					// R7-OBS-2 (2026-07-18): Observe DKG duration and failure
					// count. initRPC() runs BEFORE initMetrics(), so on a fresh
					// node startup n.nodeMetrics is still nil here. We MUST NOT
					// lazily call NewNodeMetrics() — that registers Prometheus
					// collectors on the global registry, which panics when a
					// later test case in the same binary reuses the registry.
					// Instead, capture the observation as a closure and replay
					// it in initMetrics() once nodeMetrics is created. When
					// MetricsEnabled=false the observation is discarded.
					dkgStart := time.Now()
					var shares []*tss.KeyShare
					var err error
					if os.Getenv("QAU_ALLOW_TRUSTED_DEALER_CEREMONY") == "1" {
						nodeLog.Info("QAU_ALLOW_TRUSTED_DEALER_CEREMONY=1: using trusted dealer key ceremony (offline ceremony mode)")
						shares, err = n.tssManager.GenerateKeySharesTrustedDealer()
					} else {
						shares, err = n.tssManager.GenerateKeyShares()
					}
					dkgDuration := time.Since(dkgStart).Seconds()
					dkgFailed := err != nil
					// R8-OBS-1 (2026-07-18): Track simulated DKG usage. When
					// no real P2P DistributedDKGRunner is injected, the path
					// falls back to GenerateDKGDistributedSimulated — the
					// trusted-dealer ceremony mode. On mainnet this should
					// never happen (hard guard in config.go Validate()); the
					// counter provides defense-in-depth visibility.
					simulatedDKG := !n.tssManager.HasDistributedDKGRunner()
					if n.nodeMetrics != nil {
						// Metrics already initialized — observe immediately.
						n.nodeMetrics.QTDDKGDuration.Observe(dkgDuration)
						if dkgFailed {
							n.nodeMetrics.QTDDKGFailedTotal.Inc()
						}
						if simulatedDKG {
							n.nodeMetrics.QTDSimulatedDKGInvocations.Inc()
						}
					} else if n.config.MetricsEnabled {
						// Defer observation until initMetrics() creates
						// nodeMetrics. Captured by closure; replayed once.
						n.pendingDKGObservation = func(m *metrics.NodeMetrics) {
							if m == nil {
								return
							}
							m.QTDDKGDuration.Observe(dkgDuration)
							if dkgFailed {
								m.QTDDKGFailedTotal.Inc()
							}
							if simulatedDKG {
								m.QTDSimulatedDKGInvocations.Inc()
							}
						}
					}
					if err != nil {
						nodeLog.Error("TSS DKG failed: %v", err)
					} else {
						nodeLog.Info("TSS DKG completed: generated %d key shares, group public key size=%d", len(shares), len(n.tssManager.GroupPublicKey()))
						if n.config.TSSKeyShareFile != "" {
							if err := n.persistTSSKeyState(); err != nil {
								nodeLog.Error("Failed to persist encrypted TSS state: %v", err)
							}
						}
						if n.config.TSSGroupKeyFile != "" {
							if data, err := n.tssManager.ExportGroupPublicKey(); err == nil {
								if err := os.WriteFile(n.config.TSSGroupKeyFile, data, 0600); err != nil {
									nodeLog.Error("Failed to write TSS group key to %s: %v", n.config.TSSGroupKeyFile, err)
								} else {
									nodeLog.Info("TSS group public key exported to %s", n.config.TSSGroupKeyFile)
								}
							}
						}
					}
				}
			}
		}
	}

	// RPC-M1 (R8 2026-07-19 FIX): Fail-closed guard. If TSS was explicitly
	// configured (operator set any of: tssDistributedMode=true,
	// tssKeyShareFile!=empty, tssGroupKeyFile!=empty) but the
	// initialization above did not produce a working TSSManager with either
	// threshold shares OR a group public key, return an error instead of
	// silently continuing in degraded mode. Without this guard the node
	// would start up, accept RPC traffic, and silently fall back to
	// non-TSS signing — defeating the post-quantum threshold signature
	// guarantees the chain is supposed to provide. The four init steps
	// above (NewTSSManager, ImportKeySharesEncrypted, ImportGroupPublicKey,
	// DKG) each log their own error message; this guard converts those
	// logged errors into a hard startup failure so operators cannot miss
	// the failure via monitoring of error logs alone.
	//
	// NOTE: TSSThreshold/TSSTotalShares are intentionally NOT included in
	// the "tssRequired" check because they are set by config defaults
	// (config.go: tssThreshold=2, tssTotalShares=3) on every network
	// regardless of operator intent. Including them would fail-close
	// legitimate dev/test nodes that don't actually want TSS active.
	// Only explicit opt-in signals (distributed mode OR file paths) count.
	tssRequired := n.config.TSSDistributedMode ||
		n.config.TSSKeyShareFile != "" ||
		n.config.TSSGroupKeyFile != ""
	if tssRequired {
		if n.tssManager == nil {
			return fmt.Errorf("RPC-M1: TSS initialization required (tssDistributedMode=%v, "+
				"tssKeyShareFile=%q, tssGroupKeyFile=%q) "+
				"but TSSManager creation failed — refusing to start in degraded mode",
				n.config.TSSDistributedMode, n.config.TSSKeyShareFile, n.config.TSSGroupKeyFile)
		}
		if !n.tssManager.HasThreshold() && !n.tssManager.HasGroupPublicKey() {
			// TSS-R7-08 (2026-09): distributed DKG runs in the background after
			// startServices (peer mesh + blockProducer must be ready first).
			// While it is pending, having no shares/group key yet is EXPECTED,
			// not a fail-closed condition. The background task will populate the
			// group key on completion; until then the node runs without threshold
			// signing (liveness continues, finality waits for the group key).
			if n.dkgPending {
				nodeLog.Info("RPC-M1: TSS shares/group key not loaded yet — distributed DKG " +
					"is pending (runs in background after peer mesh forms); allowing startup")
			} else {
				return fmt.Errorf("RPC-M1: TSS initialization required but no threshold shares "+
					"(shareCount=%d, threshold=%d) and no group public key loaded — refusing "+
					"to start in degraded mode",
					n.tssManager.ShareCount(), n.config.TSSThreshold)
			}
		}
	}

	// TSS- (2026-07-16): Warn loudly when local TSS mode is active
	// with TotalShares > 1 on any network. The mainnet hard guard in
	// Config.Validate() blocks this combination on mainnet unless
	// QAU_ALLOW_UNSAFE_LOCAL_TSS=1 is set; this log surfaces the residual
	// risk for non-mainnet deployments that opt in.
	if n.tssManager != nil &&
		!n.config.TSSDistributedMode &&
		n.config.TSSTotalShares > 1 {
		nodeLog.Warn("[SECURITY] [WARNING] TSS- TSS is running in local single-node-all-shares mode " +
			"(tssDistributedMode=false, tssTotalShares > 1). This provides NO threshold security — " +
			"it is cryptographically equivalent to single-key signing. Use tssDistributedMode=true for " +
			"real threshold signing. This configuration is blocked on mainnet by Config.Validate().")
	}

	// D-32 (2026-11-08): startup detector for the local all-shares QTD sealing
	// path (run-4 P0-1 recurrence). Detection ONLY — it must not change any
	// behavior or refuse startup.
	//
	// The condition reads the shares ACTUALLY loaded into this process
	// (ShareCount), not the configured tssTotalShares: an imported share file
	// may hold one share or the full set, and only the loaded count decides
	// whether a single node can produce every threshold signature by itself.
	// The tri-state switch (QTDLocalAllSharesActivation) then decides what that
	// means: absent resolves to the mainnet default (refusal armed), 0 is the
	// rollback (WARN per seal), and max uint64 is the permanent opt-out. This
	// ERROR makes the condition visible at startup regardless of the value.
	if n.tssManager != nil &&
		!n.config.TSSDistributedMode &&
		n.tssManager.ShareCount() > 1 {
		nodeLog.Error("[SECURITY] D-32: local all-shares QTD sealing configuration detected "+
			"(tssDistributedMode=false, shareCount=%d, threshold=%d, qtdLocalAllSharesActivation resolved=%d). "+
			"A single node holds every threshold share, so the t-of-n and 2/3 stake-weight gates "+
			"degrade to a self-declaration; on mainnet the refusal is armed by default (resolved=1), "+
			"while 0 (rollback) or max uint64 (permanent off) keep the WARN-only path. "+
			"This message is detection only and does not change behavior.",
			n.tssManager.ShareCount(), n.tssManager.Threshold(), n.config.localAllSharesActivationEffective())
	}

	// Register MultiSig API handlers
	n.multisigStore = multisig.NewMultisigStateStore()
	multisigAPI := rpc.NewMultisigAPI(n.multisigStore, &stateReaderAdapter{n}, n.stateDB)
	// AUDIT (2026) KEYS-FIX: Wire chain info so proposal hashes
	// bind to the actual chain ID, enabling cross-chain replay protection.
	multisigAPI.SetChainInfo(&chainInfoAdapter{n})
	multisigAPI.RegisterHandlers(n.rpcServer)
	nodeLog.Info("MultiSig API handlers registered")

	// Register TSS API handlers for QTD threshold signing
	if n.tssManager != nil {
		tssAPI := rpc.NewTSSAPI(n.tssManager)
		tssAPI.RegisterHandlers(n.rpcServer)
		nodeLog.Info("TSS API handlers registered")

		// Initialize distributed signer if distributed mode is enabled
		if n.config.TSSDistributedMode {
			n.distributedSigner = tss.NewDistributedSigner(n.tssManager)
			nodeLog.Info("TSS distributed mode ENABLED — P2P multi-party signing active (threshold=%d, shares=%d)",
				n.tssManager.Threshold(), n.tssManager.TotalShares())

		}
	}

	// Register Proof API (eth_getProof - Verkle Trie Merkle proof).
	proofAPI := rpc.NewProofAPI(
		&blockReaderAdapter{n.blockStore, n.stateDB, n.config.MaxGasLimit, n},
		&stateReaderAdapter{n},
	)
	proofAPI.RegisterHandlers(n.rpcServer)
	nodeLog.Info("Proof API handlers registered")

	// Register Debug API (debug_traceTransaction/traceCall/traceBlock*).
	// All debug_trace* methods are admin-gated inside RegisterHandlers.
	debugAPI := rpc.NewDebugAPI(
		&blockReaderAdapter{n.blockStore, n.stateDB, n.config.MaxGasLimit, n},
		&stateReaderAdapter{n},
		contractCaller,
		&chainInfoAdapter{n},
	)
	debugAPI.RegisterHandlers(n.rpcServer)
	nodeLog.Info("Debug API handlers registered")

	// Register Blob API (eth_blobBaseFee/eth_getBlobSidecar/eth_sendBlobTransaction).
	blobAPI := rpc.NewBlobAPI(
		&blockReaderAdapter{n.blockStore, n.stateDB, n.config.MaxGasLimit, n},
		&txPoolAdapter{n.txPool, n},
		&chainInfoAdapter{n},
	)
	blobAPI.RegisterHandlers(n.rpcServer)
	nodeLog.Info("Blob API handlers registered")

	// Register Access List API (eth_createAccessList).
	accessListAPI := rpc.NewAccessListAPI(
		&blockReaderAdapter{n.blockStore, n.stateDB, n.config.MaxGasLimit, n},
		&stateReaderAdapter{n},
		contractCaller,
		&chainInfoAdapter{n},
	)
	accessListAPI.RegisterHandlers(n.rpcServer)
	nodeLog.Info("Access List API handlers registered")

	// Register Light Client API handlers if light client was initialized
	if n.lightClientAPI != nil {
		n.lightClientAPI.RegisterHandlers(n.rpcServer)
		nodeLog.Info("Light Client API handlers registered")
	}

	// Register Bridge API handlers (P3, disabled by default)
	if n.bridge != nil {
		// R35-P3-BRIDGE-01 (2026-07-30): Pass assetLockManager as refunder so
		// the admin-only qau_bridgeRefundFailedLock RPC is available for
		// emergency manual refunds when the relayer cannot complete them.
		bridgeAPI := rpc.NewBridgeAPI(n.bridge, n.bridgeConfig, n.assetLockManager)
		bridgeAPI.SetAuthReplayStore(replayStore)
		bridgeAPI.RegisterHandlers(n.rpcServer)
		nodeLog.Info("Bridge API handlers registered")
	}

	// Register Rollup API handlers (P3, disabled by default)
	if n.rollupEngine != nil {
		rollupAPI := rpc.NewRollupAPI(n.rollupEngine)
		rollupAPI.RegisterHandlers(n.rpcServer)
		nodeLog.Info("Rollup API handlers registered")
	}

	// Register Quantum API handlers (P3, disabled by default)
	// Always registered so methods return "not available" instead of "method not found"
	// when individual subsystems are disabled.
	quantumAPI := rpc.NewQuantumAPI(n.mpcManager, n.zkVerifier, n.keyRotationMgr, n.qrng)
	quantumAPI.RegisterHandlers(n.rpcServer)
	nodeLog.Info("Quantum API handlers registered")

	// P1-3 (2026-07-14): Register Shard API handlers (P3, disabled by default).
	// Always registered so qau_shard* methods return "not available" instead of
	// "method not found" when sharding is disabled. manager may be nil.
	shardAPI := rpc.NewShardAPI(n.shardManager)
	shardAPI.RegisterHandlers(n.rpcServer)
	nodeLog.Info("Shard API handlers registered")

	// Register Randomness API handlers (per-epoch VRF accumulator, read-only).
	// Always registered so the methods return a structured error instead of
	// "method not found" when the source is not ready.
	randomnessAPI := rpc.NewRandomnessAPI(&randomnessSourceAdapter{node: n})
	// Per-method RPC metrics: n.nodeMetrics is created lazily by initMetrics,
	// so the observer resolves it at call time and is a no-op until then.
	randomnessAPI.SetMetricsObserver(func(method string, d time.Duration, failed bool) {
		if n.nodeMetrics == nil {
			return
		}
		n.nodeMetrics.RPCRequestsTotal.WithLabelValues(method).Inc()
		n.nodeMetrics.RPCRequestDuration.WithLabelValues(method).Observe(d.Seconds())
		if failed {
			n.nodeMetrics.RPCErrorsTotal.WithLabelValues(method).Inc()
		}
	})
	randomnessAPI.RegisterHandlers(n.rpcServer)
	nodeLog.Info("Randomness API handlers registered")

	// audit-fix R5-H1: wire AuthManager and RateLimiter into RPC server pipeline
	// SECURITY: Authentication must be enabled in production when RPC is network-accessible.
	// Even if rpcAuthEnabled=false in config, we force it on for non-localhost RPC.
	//
	// AUDIT (2026) R4-API-02 FIX: The "force authentication" security net
	// previously only inspected RPCAddr with a hardcoded string comparison,
	// ignoring WSAddr and the GraphQL address (QAU_GRAPHQL_ADDR env var).
	// An operator who binds RPC to 127.0.0.1 but WS to 0.0.0.0 could bypass
	// the auth enforcement entirely — sensitive admin methods (admin_*,
	// debug_*, personal_*) became reachable without authentication over WS.
	// Fix: check ALL listener addresses (RPC, WS, GraphQL) and force auth on
	// if ANY is non-loopback. Also replaced the fragile string comparison
	// (which only matched "127.0.0.1:8545", "localhost:8545", ":8545") with
	// isNonLoopbackAddr(), which correctly handles the full IPv4/IPv6 loopback
	// ranges, 0.0.0.0/[::] wildcards, and hostname forms.
	var rateLimiter *rpc.RateLimiter
	rpcIsRemote := isNonLoopbackAddr(n.config.RPCAddr)
	if !rpcIsRemote && n.config.WSEnabled && isNonLoopbackAddr(n.config.WSAddr) {
		rpcIsRemote = true
		nodeLog.Error("SECURITY: WebSocket address %s is non-loopback — treating node as network-exposed", n.config.WSAddr)
	}
	if !rpcIsRemote {
		// AUDIT R4-API-02: GraphQL address is read from QAU_GRAPHQL_ADDR
		// env var (default "127.0.0.1:8547", "off" disables). If it's bound
		// to a non-loopback interface, the same admin methods are reachable
		// without auth via the GraphQL HTTP endpoint.
		if graphqlAddr := os.Getenv("QAU_GRAPHQL_ADDR"); graphqlAddr != "" && graphqlAddr != "off" {
			if isNonLoopbackAddr(graphqlAddr) {
				rpcIsRemote = true
				nodeLog.Error("SECURITY: GraphQL address %s is non-loopback — treating node as network-exposed", graphqlAddr)
			}
		}
	}
	devModeWithRemoteAccess := n.config.DevMode && rpcIsRemote && !n.config.RPCForceDisableAuth

	// AUDIT (2026) H-01 FIX: rpcForceDisableAuth combined with a
	// network-exposed listener previously disabled ALL authentication,
	// leaving admin methods (debug_rollbackChainToHeight,
	// personal_importRawKey, personal_unlockAccount, ...) reachable by any
	// remote caller — a chain-level compromise from a single config flag.
	// The escape hatch is now honored ONLY when every listener is bound to
	// loopback. With any non-loopback listener we force auth ON regardless
	// of the flag and log a DANGER notice.
	forceDisableWithRemoteAccess := n.config.RPCForceDisableAuth && rpcIsRemote

	// R90-PROXY-IP: resolve the trusted-proxy policy once and inject it into
	// both the auth manager and the rate limiter. Without this every request
	// arriving through a reverse proxy is attributed to the proxy's own address
	// (see resolveRPCTrustedProxies for why that breaks per-IP limiting and the
	// brute-force lockout). A malformed entry is fatal for the RPC listener
	// rather than silently ignored.
	trustedProxies, tpErr := resolveRPCTrustedProxies(n.config.RPCTrustedProxies, os.Getenv(rpcTrustedProxiesEnv))
	if tpErr != nil {
		return fmt.Errorf("invalid RPC trusted proxies: %w", tpErr)
	}
	// Wire the resolved list into the Server as well so contextKeyClientIP
	// (filter ownership scopes, audit logs, IP auto-pinning) matches the
	// client IP attributed by the auth manager and rate limiter.
	n.rpcServer.SetTrustedProxies(trustedProxies)
	if len(trustedProxies) > 0 {
		nodeLog.Info("RPC client-IP attribution trusts X-Forwarded-For from %d proxy entr(ies): %s",
			len(trustedProxies), strings.Join(trustedProxies, ","))
	} else if !rpcIsRemote && n.config.RPCAuthEnabled && !n.config.DevMode {
		nodeLog.Info("RPC trusted proxies not configured: per-IP rate limiting uses the direct peer address. " +
			"If a reverse proxy fronts this node, set rpcTrustedProxies (or QAU_RPC_TRUSTED_PROXIES) to the proxy address " +
			"so limits apply per real client instead of per proxy.")
	}
	// R107-LOCAL-FANOUT (2026-09-04): validate the per-IP exemption list before it
	// reaches the limiter. Fail fast with a clear message instead of silently
	// dropping a typo'd entry (which would look like "the exemption does nothing").
	if err := validateRateLimitExemptIPs(n.config.RateLimitExemptIPs); err != nil {
		return fmt.Errorf("invalid RPC rate-limit exempt IPs: %w", err)
	}
	if len(n.config.RateLimitExemptIPs) > 0 {
		if len(trustedProxies) > 0 {
			// Both set: the exemption is matched against the *attributed* client IP,
			// so a proxied deployment that exempts the proxy address would exempt
			// every client behind it. Warn loudly rather than refuse — the operator
			// may legitimately be exempting a separate co-located service.
			nodeLog.Warn("RPC rate-limit exemptions active alongside trusted proxies (%s): make sure the exempt entries are NOT the proxy address, or per-IP limiting is effectively off for all proxied clients",
				strings.Join(n.config.RateLimitExemptIPs, ","))
		}
		nodeLog.Info("RPC per-IP rate limiting exempts %d entr(ies): %s (global and per-method limits still apply)",
			len(n.config.RateLimitExemptIPs), strings.Join(n.config.RateLimitExemptIPs, ","))
	}
	newAuthMgr := func() *rpc.AuthManager {
		return rpc.NewAuthManager(newRPCAuthConfig(n.config, trustedProxies))
	}
	newRateLimiter := func() *rpc.RateLimiter {
		return rpc.NewRateLimiter(newRPCRateLimitConfig(n.config, trustedProxies))
	}

	if forceDisableWithRemoteAccess {
		nodeLog.Error("DANGER: rpcForceDisableAuth is set while a listener is network-exposed (RPC=%s, WS=%s) — ignoring the flag and forcing auth ON", n.config.RPCAddr, n.config.WSAddr)
		nodeLog.Error("SECURITY: rpcForceDisableAuth is only honored when ALL listeners (RPC/WS/GraphQL) are bound to loopback addresses")
		n.authManager = newAuthMgr()
		rateLimiter = newRateLimiter()
		rateLimiter.Start()
		n.rpcServer.SetRateLimiter(rateLimiter)
	} else if devModeWithRemoteAccess {
		nodeLog.Error("DANGER: DevMode enabled with a listener accessible from non-localhost address (RPC=%s, WS=%s) - refusing to disable auth", n.config.RPCAddr, n.config.WSAddr)
		nodeLog.Error("SECURITY: Enabling authentication even in DevMode because a listener is network-exposed")
		n.authManager = newAuthMgr()
		rateLimiter = newRateLimiter()
		rateLimiter.Start()
		n.rpcServer.SetRateLimiter(rateLimiter)
	} else if !n.config.RPCAuthEnabled && !n.config.DevMode && rpcIsRemote {
		// Production mode with remote listener but auth disabled — force auth ON
		nodeLog.Error("SECURITY: A listener is network-accessible (RPC=%s, WS=%s) but auth is disabled — forcing auth ON", n.config.RPCAddr, n.config.WSAddr)
		nodeLog.Error("To disable auth, bind all listeners to 127.0.0.1 (rpcForceDisableAuth is only honored for loopback-only deployments)")
		n.authManager = newAuthMgr()
		rateLimiter = newRateLimiter()
		rateLimiter.Start()
		n.rpcServer.SetRateLimiter(rateLimiter)
	} else if n.config.DevMode || !n.config.RPCAuthEnabled {
		// VOXY-F3 FIX (2026-12-12): the disabled-auth admin gate now fails
		// closed (rpc.ValidateAdminRequest returns ErrAuthRequired unless
		// the explicit allow_unauthenticated_admin opt-in is set). The
		// opt-in is refused on production networks (mainnet) at startup —
		// fail-closed rather than warning-only, mirroring the
		// rpcForceDisableWithRemoteAccess policy above.
		if err := validateAdminBypassPolicy(n.config.AllowUnauthenticatedAdmin, n.chainID); err != nil {
			return err
		}
		authCfg := &rpc.AuthConfig{
			Enabled:                   false,
			AllowUnauthenticatedAdmin: n.config.AllowUnauthenticatedAdmin,
		}
		n.authManager = rpc.NewAuthManager(authCfg)
		if n.config.DevMode {
			nodeLog.Info("Dev mode: authentication and rate limiting disabled (localhost RPC only)")
		} else {
			nodeLog.Warn("RPC auth disabled by config (rpcAuthEnabled=false) — admin-gated methods fail closed unless allowUnauthenticatedAdmin is set (local development only)")
		}
	} else {
		n.authManager = newAuthMgr()
		rateLimiter = newRateLimiter()
		rateLimiter.Start()
		n.rpcServer.SetRateLimiter(rateLimiter)
	}
	// audit-fix M6-3: keep a reference to the active rate limiter so config
	// hot-reload can update its limits in place (nil when rate limiting is off).
	n.rateLimiter = rateLimiter
	n.rpcServer.SetAuthManager(n.authManager)
	// R25: share the persistent replay store with the HMAC nonce cache so a
	// node restart cannot reopen the replay window for accepted signatures.
	if n.authManager != nil && n.authReplayStore != nil {
		n.authManager.SetAuthReplayStore(n.authReplayStore)
	}
	// R6-security: ChainID validation is handled in the RPC request pipeline via chainInfo.NetworkID()

	// API-key persistence + runtime key management (admin-gated RPC).
	// Keys live in <dataDir>/apikeys.json so issued keys survive restarts.
	n.wireAPIKeyPersistence()
	if n.authManager != nil {
		rpc.NewAdminKeyAPI(n.authManager).RegisterHandlers(n.rpcServer)
		nodeLog.Info("Admin key management RPC registered")
	}

	// Start RPC server in background
	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		defer func() {
			if r := recover(); r != nil {
				nodeLog.Error("RPC server goroutine panic: %v", r)
			}
		}()
		nodeLog.Info("Starting RPC server on %s...", n.config.RPCAddr)
		// audit-fix R5-M1: use TLS when cert and key are configured
		var err error
		if n.config.RPCTLSCertFile != "" && n.config.RPCTLSKeyFile != "" {
			nodeLog.Info("Starting RPC server with TLS")
			err = n.rpcServer.StartTLS(n.config.RPCAddr, n.config.RPCTLSCertFile, n.config.RPCTLSKeyFile)
		} else {
			nodeLog.Warn("RPC server starting WITHOUT TLS - ensure it is only reachable via a TLS-terminating reverse proxy or loopback interface")
			err = n.rpcServer.Start(n.config.RPCAddr)
		}
		if err != nil {
			nodeLog.Error("Failed to start RPC server: %v", err)
			// audit-fix R3-L2: stop the rateLimiter cleanup goroutine to
			// prevent a leak when the server fails to start.
			if rateLimiter != nil {
				rateLimiter.Stop()
			}
			n.rpcServer = nil
		} else {
			nodeLog.Info("RPC server started successfully on %s", n.config.RPCAddr)
		}
	}()

	// Initialize WebSocket server if enabled
	if n.config.WSEnabled {
		// P2P-CONF-FIX (2026-10-02): an empty WSAddr would reach the
		// listener without a port (observed binding ":80" from a legacy
		// localnet config). Treat an empty address as misconfiguration:
		// skip the WS server instead of binding a well-known port.
		if n.config.WSAddr == "" {
			nodeLog.Warn("WebSocket enabled but wsAddr is empty — skipping WS server (set wsAddr in config)")
			n.config.WSEnabled = false
		}
	}

	if n.config.WSEnabled {
		n.wsServer = rpc.NewWebSocketServer(n.rpcServer)
		// RPC-H2 FIX (2026-07-19): if WS TLS cert/key are configured, switch
		// the listener to wss://. Otherwise log a warning that the public WS
		// endpoint must be fronted by a TLS-terminating reverse proxy.
		if n.config.WSTLSCertFile != "" && n.config.WSTLSKeyFile != "" {
			cert, err := tls.LoadX509KeyPair(n.config.WSTLSCertFile, n.config.WSTLSKeyFile)
			if err != nil {
				nodeLog.Error("Failed to load WebSocket TLS cert/key (%s, %s): %v — falling back to plaintext ws://",
					n.config.WSTLSCertFile, n.config.WSTLSKeyFile, err)
			} else {
				n.wsServer.SetTLSConfig(&tls.Config{
					Certificates: []tls.Certificate{cert},
					MinVersion:   tls.VersionTLS12,
				})
				nodeLog.Info("WebSocket server TLS enabled (wss://) using cert %s", n.config.WSTLSCertFile)
			}
		} else {
			nodeLog.Warn("WebSocket server starting WITHOUT TLS - ensure it is only reachable via a TLS-terminating reverse proxy or loopback interface")
		}
		// FIX: Add waitgroup tracking and panic recovery
		// for WebSocket server goroutine. Previously this goroutine was not
		// tracked by n.wg, meaning Node.Stop() would not wait for it to
		// shut down, potentially causing resource leaks or race conditions
		// during shutdown.
		n.wg.Add(1)
		go func() {
			defer n.wg.Done()
			defer func() {
				if r := recover(); r != nil {
					nodeLog.Error("WebSocket server goroutine panic: %v", r)
				}
			}()
			if err := n.wsServer.Start(n.config.WSAddr); err != nil {
				nodeLog.Error("Failed to start WebSocket server: %v", err)
			}
		}()
		nodeLog.Info("WebSocket server starting on %s", n.config.WSAddr)

		// newRandomness event source: push each newly finalized epoch's
		// randomness to WS subscribers. Polled (not hooking consensus
		// callbacks) so it works identically on sealer and pure-sync nodes
		// and never holds a consensus lock while broadcasting.
		n.wg.Add(1)
		go n.randomnessFinalityPollLoop(n.wsServer)
	}

	return nil
}

// randomnessFinalityPollInterval is how often the node checks QPOS finality
// to push newRandomness events. Well below the epoch duration (~6.4 min), so
// push latency is negligible against the finality cadence.
const randomnessFinalityPollInterval = 5 * time.Second

// randomnessFinalityPollLoop polls QPOS finality and notifies the WebSocket
// server's newRandomness subscribers whenever the finalized epoch advances.
// It terminates with the node context and is wg-tracked (Node.Stop waits).
//
// QR-03 (R2 audit): the per-epoch cursor advances only across epochs that
// were actually processed — a gap epoch (no block carries it) is skipped
// permanently via the errEpochNotSealed sentinel, while a transient error
// leaves the cursor at the failed epoch so the next tick retries it instead
// of silently dropping its event.
func (n *Node) randomnessFinalityPollLoop(wsServer *rpc.WebSocketServer) {
	defer n.wg.Done()
	defer func() {
		if r := recover(); r != nil {
			nodeLog.Error("randomnessFinalityPollLoop: top-level panic recovered (loop terminated): %v", r)
		}
	}()

	lastEpoch := uint64(0)
	started := false
	ticker := time.NewTicker(randomnessFinalityPollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-n.ctx.Done():
			return
		case <-ticker.C:
		}
		func() {
			// Per-tick recover (same policy as nodeMetricsUpdateLoop): a nil
			// block producer during startup/shutdown must not kill the loop.
			defer func() {
				if r := recover(); r != nil {
					nodeLog.Error("randomnessFinalityPollLoop: tick panic recovered: %v", r)
				}
			}()
			if n.blockProducer == nil || n.blockProducer.QPOS() == nil {
				return
			}
			fe := n.blockProducer.QPOS().GetFinalizedEpoch()
			// The "epoch 0 is not finalized" policy mirrors
			// qau_randomnessLatest (see randomness_api.go).
			if fe == 0 || (started && fe <= lastEpoch) {
				return
			}
			// On the first observation, do not replay history: only epochs
			// that finalize after this node started are pushed.
			if !started {
				started = true
				lastEpoch = fe
				return
			}
			// QR-03 (R2 audit): track actual progress instead of blindly
			// advancing lastEpoch to fe. errEpochNotSealed means no block
			// carries the epoch — permanent, so no event will ever exist for
			// it and the cursor advances past it. Any other error is
			// transient (storage/decode): the cursor stays at the failed
			// epoch and the next tick retries it and everything after,
			// instead of silently dropping those events.
			processed := lastEpoch
			for e := lastEpoch + 1; e <= fe; e++ {
				rec, err := (&randomnessSourceAdapter{node: n}).EpochRandomness(e)
				if err != nil {
					if errors.Is(err, errEpochNotSealed) {
						// No block carries this epoch: skip it permanently.
						nodeLog.Warn("randomnessFinalityPollLoop: epoch %d carries no randomness event: %v", e, err)
						processed = e
						continue
					}
					// Transient failure: leave the cursor at e-1 and retry on
					// the next tick.
					nodeLog.Warn("randomnessFinalityPollLoop: epoch %d randomness unavailable, will retry: %v", e, err)
					break
				}
				wsServer.NotifyEpochRandomness(rec.Epoch, formatRandomnessHex(rec.Accumulator), formatRandomnessHex(rec.BlockHash), rec.BoundaryBlock)
				processed = e
			}
			lastEpoch = processed
		}()
	}
}

// formatRandomnessHex renders a hash as 0x-prefixed lowercase hex, matching
// the qau_randomness* wire format.
func formatRandomnessHex(h types.Hash) string {
	return "0x" + hex.EncodeToString(h[:])
}

// bridgeSyncCommitteeToLightClient bridges the sync committee from QPOS to the
// light client's HeaderSyncer, enabling light clients to verify block headers
// using sync committee signatures.
func (n *Node) bridgeSyncCommitteeToLightClient(qpos *consensus.QPOS) {
	if qpos == nil || n.headerSyncer == nil {
		return
	}

	sc := qpos.GetSyncCommittee()
	if sc == nil {
		return
	}

	vs := qpos.GetValidatorSet()
	if vs == nil {
		return
	}

	// Convert validator indices to Dilithium3 public keys for light client verification.
	pubKeys := make([][]byte, 0, len(sc.ValidatorIndices))
	for _, idx := range sc.ValidatorIndices {
		v := vs.GetValidatorByIndex(idx)
		if v != nil && len(v.PublicKeyBytes) > 0 {
			pubKeys = append(pubKeys, v.PublicKeyBytes)
		}
	}

	if len(pubKeys) == 0 {
		return
	}

	info := &lightclient.SyncCommitteeInfo{
		Period:           sc.Period,
		ValidatorPubKeys: pubKeys,
		AggregatePubKey:  sc.AggregatePubKey,
	}
	n.headerSyncer.UpdateSyncCommittee(info)
}

// unstakeWithdrawActivationHeight returns the first block height at which the
// consensus-side unstake ledger (GHSA-75m6-p68m-v953) is active. An explicit
// Config.UnstakeWithdrawActivationHeight overrides the network default from
// params; 0 falls back to the default for the node's chain ID.
func (n *Node) unstakeWithdrawActivationHeight() uint64 {
	if n.config != nil && n.config.UnstakeWithdrawActivationHeight != 0 {
		return n.config.UnstakeWithdrawActivationHeight
	}
	return params.UnstakeWithdrawActivationHeight(n.chainID)
}

// initSyncer initializes the block syncer
func (n *Node) initSyncer() error {
	n.syncer = NewSyncer(n.p2pHost, n.blockStore, n.stateDB, n.blockValidator, n.config.NetworkID)
	n.syncer.SetCheckpointManager(n.checkpointManager)
	// AUDIT run-4 REG-03 (ported from node 8245a07): apply the configurable
	// advertised-height plausibility bounds (0 keeps the defaults baked into
	// NewSyncer).
	n.syncer.SetStatusHeightBounds(
		time.Duration(n.config.StatusHeightMaxDriftSec)*time.Second,
		time.Duration(n.config.StatusHeightMinBlockIntervalSec)*time.Second,
	)
	// ETHEREUM-PARITY SYNC (2026-08-13): --sync.mode=full re-executes every
	// block during sync instead of the store-then-rebuild fast path.
	// R62×R38-SNAP-PIVOT-MARKER: a fail-closed state reset at boot (pivot
	// marker verification failed) also forces full sync so the re-applied
	// genesis replays every block instead of re-entering snap.
	n.syncer.SetFullSyncMode(n.config.SyncMode == "full" || n.forceFullSyncAfterStateReset)
	// AUDIT (2026) R4-ZK-03: Inject the shared persistent privacy store
	// so nullifiers survive across executor instances during block sync.
	// The store is created once in initPrivacyStore and shared with all
	// executor call sites to avoid BoltDB file lock conflicts.
	if n.privacyStore != nil {
		n.syncer.SetPrivacyStore(n.privacyStore)
	}
	// AUDIT (2026) R4-ECON-06: Inject the multisig wallet store so the
	// executor verifies member signatures during block sync/validation.
	if n.multisigStore != nil {
		n.syncer.SetMultisigStore(n.multisigStore)
	}
	// GHSA-75m6-p68m-v953: withdraw_unstake execution during sync/validation
	// uses the same unstake ledger activation height as block production.
	n.syncer.SetUnstakeWithdrawActivationHeight(n.unstakeWithdrawActivationHeight())
	// GHSA-qxc5-mcj7-wpwv: sync/validation uses the same QVM SSTORE refund
	// activation height as block production.
	n.syncer.SetQVMRefundFixActivationHeight(n.config.QVMRefundFixActivationHeight)
	n.syncer.SetChainIDActivationHeight(n.config.ChainIDActivationHeight)
	n.syncer.SetPermanentSlashActivationHeight(n.config.PermanentSlashActivationHeight)
	// TSS: Set validator address for auto-discovery (peers auto-register Address→PeerID mapping)
	if n.blockProducer != nil {
		n.syncer.SetValidatorAddress(n.blockProducer.ValidatorAddr())
		// TSS-R7-09 (2026-09): also give the syncer the validator signing key +
		// public key so its status broadcasts are SIGNED. The host only registers
		// the validator↔PeerID mapping from a status with a valid pubkey+signature;
		// without a signed status the mapping stays empty and TSS/DKG sender
		// validation rejects every message (root cause of DKG "have 0 commitments").
		if vk := n.blockProducer.ValidatorKey(); vk != nil {
			if pub, perr := vk.PublicKeySafe(); perr == nil && pub != nil {
				n.syncer.SetValidatorSigner(vk, pub.Bytes())
			}
		}
		// Link QPOS so applyBlockInternal can replicate epoch reward application.
		// Without this, the validator's stateRoot never matches the proposer's
		// at epoch boundaries (block_producer.go applies rewards that validators
		// must also apply).
		if qpos := n.blockProducer.QPOS(); qpos != nil {
			n.syncer.SetQPOS(qpos)
		}
	}
	// CRITICAL FIX: Set txPool reference so the syncer can clean up
	// confirmed transactions and update state when processing blocks
	// received from other validators.
	n.syncer.SetTxPool(n.txPool)
	n.syncer.SetCommitRevealManager(n.commitRevealManager)
	// R87-STATE-TRUST (2026-08-29): feed every state-root comparison into the
	// trust tracker so a sustained divergence disables block production.
	n.syncer.SetOnStateRootResult(func(height uint64, matched bool) {
		if matched {
			n.recordStateRootMatch()
			return
		}
		n.recordStateRootMismatch(height)
	})
	// R119-STATE-TRUST-AUTOHEAL (2026-12-21): a GENUINE verified root match
	// (recomputed root == canonical header root) after a hard break proves the
	// local state equals the canonical chain again and re-enables production.
	// The R63 canonical-trust accept path does not fire this hook.
	n.syncer.SetOnStateVerifiedMatch(func(height uint64) {
		n.clearStateTrustAfterVerifiedMatch(height)
	})
	// R63-STATE-TRUST (2026-11-13): when the R63 canonical-trust path accepts
	// a header root our derivation cannot reproduce, gate production (the
	// node keeps following). A verified rebuild re-enables it.
	n.syncer.SetOnStateDerivationResult(func(diverged bool, detail string) {
		if diverged {
			n.markStateDerivationDiverged(detail)
			return
		}
		n.clearStateDerivationDiverged()
	})
	// M4-F5: an unusable state index (Verkle tree update failed) means no
	// valid root can be derived — stop producing instead of retrying.
	n.syncer.SetOnStateFatal(func(detail string) {
		n.markStateTrustBroken(detail)
	})
	// M4-F6: a single height that exhausted its bounded retry budget is
	// unrecoverable in-process; stop producing and let an operator rebuild.
	n.syncer.SetOnStateRootRetryExhausted(func(height uint64, attempts int) {
		n.markStateTrustBrokenAt(height, fmt.Sprintf("M4-F6: state-root mismatch retry limit reached at height %d after %d attempts", height, attempts))
	})
	// SNAP-ORPHAN-FIX (F6): the fail-closed heal for a rebuild escalation that
	// could not reproduce the canonical root. The M4-F6 callback above already
	// gated production (hard trust break); this heal repairs SYNC in-process:
	// wipe the unverifiable state, re-apply genesis, and re-execute every
	// stored block from height 0 (full replay, blocks are kept — the
	// arithmetic equivalent of a full re-sync without the network download).
	// Production stays gated per R87 (a hard break clears only on restart)
	// even when the heal verifies.
	n.syncer.SetOnStateRebuildFailedAfterBreaker(func(height uint64, attempts int) {
		nodeLog.Error("F6-HEAL: the post-breaker rebuild at height %d failed — wiping the unverifiable state, re-applying genesis, and full-replaying the stored chain (blocks kept; production stays gated per R87 until restart)",
			height)
		if n.stateDB == nil {
			nodeLog.Error("F6-HEAL: no state DB — cannot run the in-process heal")
			return
		}
		if err := n.stateDB.WipeAllState(); err != nil {
			nodeLog.Error("F6-HEAL: failed to wipe the unverifiable state — halting rather than replaying over it: %v", err)
			return
		}
		if err := n.applyGenesisAllocations(); err != nil {
			nodeLog.Error("F6-HEAL: failed to re-apply genesis after the wipe — the node cannot rebuild state in-process: %v", err)
			return
		}
		n.syncer.RestartStateFromGenesis()
	})
	// M4-F6: apply the operator-configured retry budget (0 keeps the default).
	n.syncer.SetStateRootRetryLimit(n.config.StateRootMismatchRetryLimit)
	// M4 hardening: above this height a block whose header stateRoot disagrees
	// with the node's own re-execution is rejected (0 = disabled).
	n.syncer.SetStateRootEnforcementHeight(n.config.StateRootEnforcementActivationHeight)
	// R97g: operator-configured lenient posture for RPC/follower nodes whose
	// network carries proposer-stamped roots a clean replay cannot reproduce
	// (the documented M4 derivation discrepancy). Log mismatches, follow the
	// canonical chain, and keep the posture after sync completes.
	if n.config.StateRootLenient {
		n.syncer.SetStrictStateRoot(false)
		n.syncer.SetStateRootLenientByConfig()
		nodeLog.Warn("stateRootLenient=true: live state-root mismatches will be LOGGED, not rejected (RPC/follower posture; sync-completion strict backstop suppressed by operator config)")
	}
	n.syncer.SetOnForkRollback(func(forkHeight uint64) {
		// R118-ETH-LIVENESS: a fork rollback can replace recent blocks whose
		// headers carried the epoch attestation censuses; drop cached
		// evidence so the next election re-reads the canonical boundary
		// headers.
		if r := n.livenessResolver.Load(); r != nil {
			r.Invalidate()
		}
		// R131-BLOCK-SIG: rolled-back blocks may carry ValidatorKey ops;
		// replay the registry from the canonical chain once caught up.
		n.validatorKeysResyncPending.Store(true)
		// R121-STAKING-CKPT-FORK (2026-12-21): a fork rollback can replace a
		// block the staking scan checkpoint is anchored to; repair (truncate +
		// re-anchor) in the background so a later boot does not fall back to a
		// full-genesis rescan.
		go n.repairStakingScanCheckpointAfterFork(forkHeight)
		n.syncBufMu.Lock()
		// During cascade: only evict blocks at or above forkHeight.
		// Blocks below forkHeight are still valid and should be kept
		// to avoid re-requesting them from the network (which adds
		// ~10s round-trip per fork level during deep reorgs).
		kept := 0
		evicted := 0
		filtered := make([]*encoding.Block, 0, len(n.syncBuf))
		for _, blk := range n.syncBuf {
			if blk.Header.Height < forkHeight {
				filtered = append(filtered, blk)
				kept++
			} else {
				evicted++
			}
		}
		n.syncBuf = filtered
		n.syncBufRebuildAccounting()
		n.syncBufMu.Unlock()
		nodeLog.Info("OnForkRollback: evicted %d blocks at/above forkHeight=%d, kept %d blocks below",
			evicted, forkHeight, kept)

		// SECURITY: Roll back stateDB to ensure state consistency after fork.
		// Without this, DeleteBlocksFromHeight only removes block records but
		// leaves committed state (balances, contract storage) unchanged.
		//
		// R87-STATE-TRUST: a FAILED rollback used to log ERROR and
		// continue. By then the syncer had already deleted the abandoned blocks,
		// so the node was left with chain history for one branch and account
		// state for another — permanently, with no path back. Treat it as a
		// hard trust break: keep following the network, but stop producing
		// blocks so local divergence
		// is never pushed onto peers.
		if n.stateDB != nil {
			// R6-03 (2026-10-21 sixth-round audit): a rollback rewrites committed
			// accounts while the live StateDB still journals whatever frame is in
			// flight, so it must own that frame. ProcessBlock invokes this callback
			// outside applyBlockInternal's frame and syncHealthLoop runs on its own,
			// so acquiring here cannot self-deadlock; it only waits for an import
			// that is genuinely in progress.
			err := n.stateDB.WithExecutionFrame(func() error {
				return n.stateDB.RollbackToHeight(forkHeight)
			})
			if err != nil {
				// SNAP-SKELETON-DEFECT FIX (2026-11-19): a fresh (or freshly
				// restarted) node has NO in-memory before-images, so M4-F3
				// refuses to roll back committed state (ErrRollbackHistory-
				// Unavailable). This is the deterministic-recovery case, not a
				// hard-failure case: the syncer has already truncated the
				// abandoned store segment and cleared its buffers, so the peer
				// chain is authoritative from forkHeight onward. Record the
				// failed rollback so ProcessBlock stops repeating the
				// destructive acceptance dance at this height (the mainnet
				// 42-cycle OOM loop), and keep following the peer chain —
				// rebuildState replays from the state baseline at sync
				// completion. Production stays disabled via the state-trust
				// break below: a node that cannot rewind its state must not
				// propose from it.
				if errors.Is(err, state.ErrRollbackHistoryUnavailable) {
					attempts := n.syncer.noteForkStateRollbackUnavailable(forkHeight)
					nodeLog.Warn("OnForkRollback: state rollback to %d unavailable (no in-memory before-images — fresh node or post-restart, attempt %d). "+
						"Deterministic recovery: the peer chain is authoritative from height %d; sync continues from the truncated tip and state is rebuilt from the baseline at sync completion.",
						forkHeight, attempts, forkHeight)
				} else {
					nodeLog.Error("OnForkRollback: failed to roll back stateDB to height %d: %v", forkHeight, err)
				}
				n.markStateTrustBrokenAt(forkHeight, fmt.Sprintf(
					"fork rollback to height %d failed: %v — chain history was already "+
						"truncated, so local account state belongs to the abandoned branch",
					forkHeight, err))
			} else {
				reconcileQPOSStakePenaltiesFromState(func() *consensus.QPOS {
					if n.blockProducer != nil {
						return n.blockProducer.QPOS()
					}
					return nil
				}(), n.stateDB)
				nodeLog.Info("OnForkRollback: stateDB rolled back to height %d successfully", forkHeight)
			}
		}

		// R55-FORKFIX (2026-08-07): Clear the QPOS VRF accumulator entries for
		// every epoch at/above the fork. Without this, the epochVRFAccumulator
		// map keeps values read from the ABANDONED fork's block headers, which
		// shifts the future-epoch proposer shuffle seed → this node elects a
		// different proposer than its peers → strict verifiers reject its blocks
		// → it rolls back again → a permanent fork divergence loop.
		//
		// The boundary is the epoch of the last KEPT canonical block
		// (forkHeight-1): fork blocks (>= forkHeight) all belong to epochs >=
		// that + 1. Clearing is safe because SetEpochVRFAccumulator re-populates
		// these deterministically from the re-synced canonical chain headers.
		if n.blockProducer != nil {
			if qpos := n.blockProducer.QPOS(); qpos != nil {
				clearFrom := uint64(0)
				if forkHeight > 0 {
					if kept, err := n.blockStore.GetBlockByHeight(forkHeight - 1); err == nil && kept != nil {
						clearFrom = kept.Header.Epoch + 1
					}
				}
				qpos.ClearEpochVRFAccumulatorsFrom(clearFrom)
				nodeLog.Info("OnForkRollback: cleared VRF accumulators for epochs >= %d (forkHeight=%d)", clearFrom, forkHeight)
			}
		}
	})
	n.syncer.SetOnGenesisReplace(func(newGenesis *encoding.Block) {
		n.mu.Lock()
		n.genesisBlock = newGenesis
		n.currentBlock = newGenesis
		n.mu.Unlock()
		genesisHash := block.ComputeBlockHash(newGenesis.Header)
		nodeLog.Info("OnGenesisReplace: updated genesisBlock and currentBlock, hash=%x height=%d", genesisHash[:8], newGenesis.Header.Height)
	})
	n.syncer.SetOnStateDBVerified(func(height uint64) {
		n.mu.Lock()
		if n.syncer != nil {
			if sdb := n.syncer.StateDB(); sdb != nil {
				n.stateDB = sdb
			}
		}
		n.mu.Unlock()
		nodeLog.Info("OnStateDBVerified: node.stateDB synced to verified height %d", height)
	})
	n.syncQueue = make(chan *encoding.Block, 2000)
	// R33 NODE-06 FIX (2026-07-28): syncBuf initial capacity reduced from
	// 2000 to 200. The overflow threshold (lines ~5779/5797) was also reduced
	// from 2000 to 200. The previous 2000 threshold allowed ~2000 blocks
	// (~40MB at 20KB/block) to accumulate before eviction, causing memory
	// pressure and delaying deadlock detection. The spec (project memory)
	// mandates clearing syncBuf when len > 200 to prevent deadlock.
	n.syncBuf = make([]*encoding.Block, 0, 200)
	// R115-SYNCBUF-BOUND: receiving-side dedup set + byte budget (see field
	// comment). 256MB mirrors the r113 per-peer send cap.
	n.syncBufSet = make(map[string]struct{}, 256)
	n.syncBufByHeight = make(map[uint64][]int, 256)
	n.syncBufBytes = 0
	n.maxSyncBufBytes = 256 << 20
	n.syncBufSignal = make(chan struct{}, 1)
	n.startTime = time.Now()

	// Snap Sync Manager — incremental state synchronization for fast node
	// bootstrapping. The P2P host already registers snap protocol handlers
	// (handleSnapProtocol in p2p/host.go) that feed snapCh/snapReqCh; the
	// manager coordinates the multi-phase snap sync flow on top of the syncer.
	n.snapSyncer = NewSnapSyncManager(n.syncer, DefaultSnapSyncConfig())

	// ETHEREUM-PARITY SYNC (2026-08-13): serving side of the extended sync
	// protocol. Previously snapReqCh had NO consumer, so peers requesting
	// snap state never got an answer. SnapServer consumes the channel and
	// serves accounts/storage/bytecode/headers/receipts from committed data.
	n.snapServer = NewSnapServer(n.p2pHost, n.blockStore, n.stateDB)

	// R33 P3-05 FIX (2026-07-28): Warn if the node is starting sync without
	// a trusted checkpoint anchor. Fresh-syncing nodes have NO weak
	// subjectivity protection until they observe their first finalized
	// checkpoint from peers — an attacker controlling the network between
	// the node and honest peers could feed a fabricated chain. In production
	// deployments, operators SHOULD set a trusted checkpoint via the
	// qau_setTrustedCheckpoint RPC (or the --trusted-checkpoint CLI flag,
	// if/when wired) before starting sync from scratch. The warning is
	// informational, not a hard block, because:
	//   1. Testnet/devnet nodes legitimately start without a checkpoint.
	//   2. Forcing a hard error would break first-time mainnet bootstrapping
	//      (no checkpoint exists yet at genesis).
	//   3. The CheckWeakSubjectivity() guard in checkpoint.go still kicks in
	//      once a checkpoint is observed.
	// Operators running production nodes SHOULD treat this warning as a
	// reminder to configure a trusted checkpoint sourced out-of-band.
	if n.checkpointManager != nil {
		if n.checkpointManager.GetTrustedCheckpoint() == nil &&
			n.checkpointManager.GetLatestCheckpoint() == nil {
			nodeLog.Warn("R33 P3-05: node starting without a trusted checkpoint — " +
				"weak subjectivity protection is INACTIVE until the first finalized " +
				"checkpoint is observed from peers. For production deployments, " +
				"configure a trusted checkpoint via qau_setTrustedCheckpoint RPC " +
				"before starting sync from scratch.")
		}
	}

	return n.syncer.Start()
}

// initHA initializes high availability components
func (n *Node) initHA() error {
	// Register shutdown hooks in priority order (lower priority runs first)
	if n.shutdownHandler != nil {
		// Priority 1: Stop accepting new requests
		n.shutdownHandler.RegisterHook(ha.ShutdownHook{
			Name:     "stop-accepting-requests",
			Priority: 1,
			Fn: func(ctx context.Context) error {
				// Mark as not ready to stop receiving new requests
				if n.healthServer != nil {
					n.healthServer.SetReady(false)
				}
				return nil
			},
		})

		// Priority 2: Drain in-flight requests
		n.shutdownHandler.RegisterHook(ha.ShutdownHook{
			Name:     "drain-requests",
			Priority: 2,
			Fn: func(ctx context.Context) error {
				// Give time for in-flight requests to complete
				// audit-fix HIGH-2: Use time.NewTimer instead of time.After to prevent memory leak
				timer := time.NewTimer(2 * time.Second)
				defer timer.Stop()
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-timer.C:
					return nil
				}
			},
		})

		// Priority 3: Stop syncer
		n.shutdownHandler.RegisterHook(ha.ShutdownHook{
			Name:     "stop-syncer",
			Priority: 3,
			Fn: func(ctx context.Context) error {
				if n.syncer != nil {
					n.syncer.Stop()
				}
				return nil
			},
		})

		// Priority 4: Stop P2P network
		n.shutdownHandler.RegisterHook(ha.ShutdownHook{
			Name:     "stop-p2p",
			Priority: 4,
			Fn: func(ctx context.Context) error {
				if n.p2pHost != nil {
					n.p2pHost.Stop()
				}
				return nil
			},
		})

		// Priority 5: Flush pending data
		n.shutdownHandler.RegisterHook(ha.ShutdownHook{
			Name:     "flush-data",
			Priority: 5,
			Fn:       n.flushStateForShutdown,
		})
	}

	// Register subsystems with recovery manager
	if n.recoveryManager != nil {
		// Register P2P subsystem
		n.recoveryManager.RegisterSubsystem(&ha.SubsystemConfig{
			Name: "p2p",
			Start: func(ctx context.Context) error {
				if n.p2pHost != nil {
					return n.p2pHost.Start()
				}
				return nil
			},
			Stop: func(ctx context.Context) error {
				if n.p2pHost != nil {
					n.p2pHost.Stop()
				}
				return nil
			},
			HealthCheck: func(ctx context.Context) error {
				if n.p2pHost == nil {
					return errors.New("p2p host not initialized")
				}
				// Don't fail health check just because we have no peers
				// This is normal during startup or when running as a single node
				return nil
			},
			CircuitBreaker: &ha.CircuitBreakerConfig{
				Name:             "p2p",
				FailureThreshold: 5,
				SuccessThreshold: 3,
				Timeout:          30 * time.Second,
			},
		})

		// Register syncer subsystem
		n.recoveryManager.RegisterSubsystem(&ha.SubsystemConfig{
			Name: "syncer",
			Start: func(ctx context.Context) error {
				if n.syncer != nil {
					return n.syncer.Start()
				}
				return nil
			},
			Stop: func(ctx context.Context) error {
				if n.syncer != nil {
					n.syncer.Stop()
				}
				return nil
			},
			HealthCheck: func(ctx context.Context) error {
				// Syncer health check - verify it's running
				return nil
			},
		})

		// Mark subsystems as running
		n.recoveryManager.SetSubsystemRunning("p2p")
		n.recoveryManager.SetSubsystemRunning("syncer")

		// Start recovery manager
		if err := n.recoveryManager.Start(); err != nil {
			return fmt.Errorf("failed to start recovery manager: %w", err)
		}
	}

	// Register health checkers
	if n.healthServer != nil {
		// P2P health checker
		n.healthServer.RegisterHealthChecker(func(ctx context.Context) ha.ComponentHealth {
			if n.p2pHost == nil {
				return ha.ComponentHealth{
					Name:    "p2p",
					Status:  ha.StatusUnhealthy,
					Message: "P2P host not initialized",
				}
			}
			peers := n.p2pHost.Peers()
			if len(peers) == 0 {
				return ha.ComponentHealth{
					Name:    "p2p",
					Status:  ha.StatusDegraded,
					Message: "No peers connected",
				}
			}
			return ha.ComponentHealth{
				Name:   "p2p",
				Status: ha.StatusHealthy,
				Details: map[string]string{
					"peer_count": fmt.Sprintf("%d", len(peers)),
				},
			}
		})

		// Block store health checker
		n.healthServer.RegisterHealthChecker(func(ctx context.Context) ha.ComponentHealth {
			if n.blockStore == nil {
				return ha.ComponentHealth{
					Name:    "blockstore",
					Status:  ha.StatusUnhealthy,
					Message: "Block store not initialized",
				}
			}
			height, err := n.blockStore.GetLatestHeight()
			if err != nil {
				return ha.ComponentHealth{
					Name:    "blockstore",
					Status:  ha.StatusDegraded,
					Message: fmt.Sprintf("Failed to get latest height: %v", err),
				}
			}
			return ha.ComponentHealth{
				Name:   "blockstore",
				Status: ha.StatusHealthy,
				Details: map[string]string{
					"latest_height": fmt.Sprintf("%d", height),
				},
			}
		})

		// Readiness checker - check if synced
		n.healthServer.RegisterReadinessChecker(func(ctx context.Context) ha.ReadinessCheck {
			// For now, just check if we have a current block
			if n.currentBlock == nil {
				return ha.ReadinessCheck{
					Name:   "sync",
					Ready:  false,
					Reason: "No current block",
				}
			}
			return ha.ReadinessCheck{
				Name:  "sync",
				Ready: true,
			}
		})

		// Start health server in background
		n.wg.Add(1)
		go func() {
			defer n.wg.Done()
			defer func() {
				if r := recover(); r != nil {
					nodeLog.Error("Health server goroutine panic: %v", r)
				}
			}()
			if err := n.healthServer.Start(); err != nil {
				// Log error but don't fail - health server is optional
			}
		}()
	}

	return nil
}

// initMetrics initializes and starts the metrics server
func (n *Node) initMetrics() error {
	if !n.config.MetricsEnabled {
		return nil
	}

	// R7-OBS-2 (2026-07-18): Initialize node metrics. TSS DKG (inside
	// initRPC, which runs BEFORE initMetrics) canNOT lazily call
	// NewNodeMetrics() itself because the global Prometheus registry
	// would panic on duplicate registration when later test cases in
	// the same binary re-invoke initMetrics. Instead, initRPC captures
	// the DKG observation in n.pendingDKGObservation (a closure) and we
	// replay it here, after nodeMetrics is safely created exactly once.
	if n.nodeMetrics == nil {
		n.nodeMetrics = metrics.NewNodeMetrics()
		n.nodeMetrics.SetVersion("1.0.0", "dev")
	}
	// Replay any pending DKG observation captured by initRPC.
	if n.pendingDKGObservation != nil {
		n.pendingDKGObservation(n.nodeMetrics)
		n.pendingDKGObservation = nil // one-shot, release closure refs
	}

	// R7-OBS-2 (2026-07-18): Wire TSS metric provider so the alert manager
	// can evaluate DKG startup health rules (tss_dkg_duration_high,
	// tss_dkg_failed_total). Safe to call even if DKG already ran — the
	// provider exposes the same n.nodeMetrics instance to alert rules.
	metrics.Global().SetTSSMetricProvider(n.nodeMetrics)

	// Create metrics server configuration
	metricsConfig := &metrics.ServerConfig{
		Addr:           n.config.MetricsAddr,
		Path:           n.config.MetricsPath,
		ReadTimeout:    10 * time.Second,
		WriteTimeout:   10 * time.Second,
		UpdateInterval: 15 * time.Second,
		AlertInterval:  30 * time.Second,
		EnableAlerts:   true,
	}

	// Initialize metrics server
	metricsGlobal := metrics.Global()
	metricsGlobal.SetLabel("node_name", n.config.Name)
	metricsGlobal.SetLabel("node_id", n.config.NodeID)
	metricsGlobal.SetLabel("network_id", fmt.Sprintf("%d", n.config.NetworkID))

	// Create and start metrics server
	n.metricsServer = metrics.NewServer(metricsConfig, metricsGlobal)

	// Start periodic updates of Prometheus native metrics
	// R34 P2-01 FIX (2026-07-29): Add n.wg.Add(1) so n.wg.Wait() in Stop()
	// waits for this goroutine. Previously this was the only goroutine
	// launched without wg tracking, so a shutdown in flight could release
	// resources (e.g., metrics server) while the loop was still reading
	// them.
	n.wg.Add(1)
	go n.nodeMetricsUpdateLoop()

	return n.metricsServer.Start()
}

// nodeMetricsUpdateLoop periodically refreshes Prometheus native metrics
func (n *Node) nodeMetricsUpdateLoop() {
	// R34 P2-01 FIX (2026-07-29): match the n.wg.Add(1) in startMetrics.
	defer n.wg.Done()
	// R33 NODE-03 FIX (2026-07-28): top-level panic recovery ensures a single
	// unrecovered panic cannot kill the metrics goroutine permanently, which
	// would leave the node without Prometheus metrics reporting. A panic in
	// updateNodeMetrics (e.g., nil pointer on a concurrently-shutdown
	// subsystem) would otherwise terminate the loop silently.
	defer func() {
		if r := recover(); r != nil {
			nodeLog.Error("nodeMetricsUpdateLoop: top-level panic recovered (loop terminated): %v", r)
		}
	}()

	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-n.ctx.Done():
			return
		case <-ticker.C:
		}
		// R33 NODE-03 FIX: per-tick recover so a panic in updateNodeMetrics
		// (e.g., nil blockStore during concurrent shutdown, nil RPC server
		// during init) does not terminate the entire metrics loop. The next
		// tick will retry.
		func() {
			defer func() {
				if r := recover(); r != nil {
					nodeLog.Error("nodeMetricsUpdateLoop: tick panic recovered (continuing): %v", r)
				}
			}()
			n.updateNodeMetrics()
		}()
	}
}

// updateNodeMetrics reads node state and updates Prometheus native metrics
func (n *Node) updateNodeMetrics() {
	if n.nodeMetrics == nil {
		return
	}

	// Update blockchain metrics
	n.mu.RLock()
	currentHeight := uint64(0)
	if n.currentBlock != nil {
		currentHeight = n.currentBlock.Header.Height
	}
	n.mu.RUnlock()
	n.nodeMetrics.BlockHeight.Set(float64(currentHeight))

	// Update block-size metric (bytes from latest block)
	if n.blockStore != nil && currentHeight > 0 {
		if blk, err := n.blockStore.GetBlockByHeight(currentHeight); err == nil && blk != nil {
			if blkData, encErr := encoding.MarshalBlock(blk); encErr == nil {
				n.nodeMetrics.BlockSize.Set(float64(len(blkData)))
			}
		}
	}

	// Update P2P metrics
	if n.p2pHost != nil {
		n.nodeMetrics.PeerCount.Set(float64(n.p2pHost.PeerCount()))
	}

	// Update tx-pool metrics
	if n.txPool != nil {
		n.nodeMetrics.PendingTxns.Set(float64(n.txPool.GetPendingCount()))
	}

	// Update consensus metrics
	if n.blockProducer != nil && n.blockProducer.QPOS() != nil {
		qpos := n.blockProducer.QPOS()
		n.nodeMetrics.SlotNumber.Set(float64(qpos.GetCurrentSlot()))
		n.nodeMetrics.EpochNumber.Set(float64(qpos.GetCurrentEpoch()))

		if vs := qpos.GetValidatorSet(); vs != nil {
			total := vs.ValidatorCount()
			n.nodeMetrics.Validators.Set(float64(total))
		}
	}

	// Update validator-manager metrics
	if n.validatorManager != nil {
		total := n.validatorManager.ValidatorCount()
		active := n.validatorManager.ActiveValidatorCount()
		n.nodeMetrics.Validators.Set(float64(total))
		n.nodeMetrics.OnlineValidators.Set(float64(active))
	}

	// P3-T1 (2026-07-15): Refresh Ministry Prometheus metrics (snapshot
	// all six ministries' GetStatus() into gauges/counters). Nil-safe —
	// no-op when ministryRegistry or its metrics are not configured.
	if n.ministryRegistry != nil {
		n.ministryRegistry.RefreshMetrics()
	}

	// Update system metrics
	n.nodeMetrics.UpdateSystemMetrics()
}

// initAlerting initializes the security alerting system
func (n *Node) initAlerting() error {
	if !n.config.AlertingConfig.Enabled {
		return nil
	}

	configPath := n.config.AlertingConfig.ConfigFile
	if configPath == "" {
		// P3-NODE-03 FIX (R30, 2026-07-27): resolve from env var before
		// falling back to the relative default so the node does not
		// depend on CWD when AlertingConfig.ConfigFile is unset.
		configPath = resolvePathEnv("QAU_ALERTING_CONFIG_FILE", "configs/alerting.json")
	}

	manager, err := alerting.CreateAlertManager(configPath)
	if err != nil {
		// Log warning but continue with default manager
		nodeLog.Warn("Failed to load alerting config from %s: %v", configPath, err)
		manager = alerting.NewAlertManager(alerting.DefaultAlertConfig())
	}

	n.alertManager = manager
	n.alertManager.Start()

	nodeLog.Info("Security alerting system initialized")
	return nil
}

// AlertManager returns the alert manager for sending security alerts
func (n *Node) AlertManager() *alerting.AlertManager {
	return n.alertManager
}

// SendSecurityAlert sends a security alert through the alerting system
func (n *Node) SendSecurityAlert(alertType string, severity alerting.Severity, title, message string, details map[string]any) error {
	if n.alertManager == nil {
		return nil
	}

	alert := &alerting.Alert{
		Type:     alertType,
		Severity: severity,
		Title:    title,
		Message:  message,
		Source:   n.config.Name,
		Details:  details,
	}

	return n.alertManager.SendAlert(alert)
}

// initP3Features initializes all P3 (Phase 3) optional subsystems:
//   - Cross-chain Bridge           (QAU_ENABLE_BRIDGE=1)
//   - L2 Rollup engine             (QAU_ENABLE_ROLLUP=1)
//   - Sharding                     (QAU_ENABLE_SHARDING=1)
//   - Quantum MPC manager          (QAU_ENABLE_QUANTUM_MPC=1)
//   - ZKP verifier                 (QAU_ENABLE_ZKP=1)
//   - Key rotation manager         (QAU_ENABLE_KEY_ROTATION=1)
//   - Quantum RNG                  (QAU_ENABLE_QRNG=1)
//
// Every subsystem is disabled by default. Initialization failures are
// non-fatal (the node logs a warning and continues without the feature),
// except for the L2 rollup: when the operator explicitly enables it, a
// failure to start aborts node startup instead of silently running without
// the rollup (R2-08).
func (n *Node) initP3Features() error {
	// Cross-chain Bridge
	if os.Getenv("QAU_ENABLE_BRIDGE") == "1" {
		if err := n.initBridge(); err != nil {
			nodeLog.Warn("Bridge initialization failed: %v", err)
		}
	}

	// L2 Rollup
	if os.Getenv("QAU_ENABLE_ROLLUP") == "1" {
		if err := n.initRollup(); err != nil {
			// R2-08: fail fast. A node that silently runs without an
			// operator-enabled rollup can mislead monitoring into treating
			// rollup-backed assets as live.
			nodeLog.Error("Rollup initialization failed, aborting startup: %v", err)
			return fmt.Errorf("rollup initialization failed: %w", err)
		}
	}

	// Sharding
	if os.Getenv("QAU_ENABLE_SHARDING") == "1" {
		if err := n.initSharding(); err != nil {
			nodeLog.Warn("Sharding initialization failed: %v", err)
		}
	}

	// Quantum MPC manager — for TSS key generation ceremonies
	if os.Getenv("QAU_ENABLE_QUANTUM_MPC") == "1" {
		cfg := quantum.DefaultMPCConfig()
		n.mpcManager = quantum.NewMPCManager(cfg)
		nodeLog.Info("Quantum MPC manager initialized (threshold=%d, totalParties=%d)",
			cfg.Threshold, cfg.TotalParties)
	}

	// ZKP verifier — for privacy transaction verification.
	// No circuits are registered by default; they must be provisioned
	// separately before proofs can be verified.
	if os.Getenv("QAU_ENABLE_ZKP") == "1" {
		n.zkVerifier = quantum.NewZKVerifier()
		nodeLog.Info("ZKP verifier initialized (no circuits registered by default)")
	}

	// Key rotation manager — for validator quantum key lifecycle management
	if os.Getenv("QAU_ENABLE_KEY_ROTATION") == "1" {
		mgr, err := quantum.NewKeyRotationManager(quantum.DefaultRotationPolicy())
		if err != nil {
			nodeLog.Warn("Key rotation manager initialization failed: %v", err)
		} else {
			n.keyRotationMgr = mgr
			nodeLog.Info("Quantum key rotation manager initialized")
		}
	}

	// QRNG — quantum random number generator for consensus randomness
	if os.Getenv("QAU_ENABLE_QRNG") == "1" {
		q, err := qrng.New(qrng.DefaultQRNGConfig())
		if err != nil {
			nodeLog.Warn("QRNG initialization failed: %v", err)
		} else {
			n.qrng = q
			nodeLog.Info("QRNG entropy pool initialized (admin RPC only; consensus randomness derives from the on-chain VRF accumulator)")
		}
	}

	return nil
}

// initBridge creates and starts the cross-chain bridge and message relayer.
//
// P0-3 FIX (2026-07-13): Previously this used DefaultBridgeConfig() with an
// empty NodeURLs map, resulting in zero chain adapters registered. Bridge
// startup succeeded but every SubmitMessage/ProcessMessage call failed with
// "no adapter found for source/target chain". Now the bridge config is loaded
// from the node config file's "bridge" section (n.config.Bridge) and falls
// back to DefaultBridgeConfig() only when that section is absent.
//
// Environment variable overrides (highest priority):
//   - QAU_BRIDGE_INITIALIZER_ADDRESS: overrides InitializerAddress
//   - QAU_BRIDGE_NODE_URLS: comma-separated "chainID=URL" pairs, e.g.
//     "quantaureum=http://localhost:8545,ethereum=http://localhost:8546"
//   - QAU_BRIDGE_CONTRACT_ADDRESSES: comma-separated "chainID=addr" pairs
func (n *Node) initBridge() error {
	cfg := n.buildBridgeConfig()
	n.bridgeConfig = cfg

	b := bridge.NewQuantumBridge(cfg)
	n.bridge = b

	// The relayer constructor requires the concrete *QuantumBridge type.
	if qb, ok := b.(*bridge.QuantumBridge); ok {
		n.bridgeRelayer = bridge.NewMessageRelayer(bridge.DefaultRelayerConfig(), qb)
	}

	// P0-6 FIX (2026-07-13): Open the persistent message store BEFORE
	// Initialize(), because Initialize() bootstraps usedNonces and
	// finalizedIDs from the store to prevent replay attacks across
	// restarts. Without this, a node restart would clear the nonce set
	// and allow an attacker to replay previously-seen messages.
	//
	// Store path: <DataDir>/bridge/messages.db (independent of qaudb's data.db
	// so bridge state is isolated and can be backed up/wiped separately).
	//
	// Failure to open the store is fatal: if we continued without persistence,
	// the bridge would silently degrade to in-memory mode and lose replay
	// protection on restart. Fail fast so operators notice.
	storePath := filepath.Join(n.config.DataDir, "bridge", "messages.db")
	store, err := bridge.NewBoltMessageStore(storePath)
	if err != nil {
		return fmt.Errorf("bridge message store open %s: %w", storePath, err)
	}
	n.bridgeStore = store
	if qb, ok := b.(*bridge.QuantumBridge); ok {
		qb.SetStore(store)
		nodeLog.Info("Bridge message store opened at %s", storePath)
	}

	if err := b.Initialize(n.ctx); err != nil {
		return fmt.Errorf("bridge initialize: %w", err)
	}
	if err := b.Start(n.ctx); err != nil {
		return fmt.Errorf("bridge start: %w", err)
	}

	// P3-2 (2026-07-15): Wire the BridgeMetricProvider into the global
	// Metrics instance so the AlertManager can evaluate the 5 bridge alert
	// rules (message processing stopped, failed messages high, quorum lost,
	// L1 anchor lag high, relayer disconnected).
	if qb, ok := b.(*bridge.QuantumBridge); ok {
		metrics.Global().SetBridgeMetricProvider(qb.Metrics())
		nodeLog.Info("Bridge Prometheus metrics enabled (qau_bridge_* namespace) + 5 alert rules")
	}

	if n.bridgeRelayer != nil {
		if err := n.bridgeRelayer.Start(n.ctx); err != nil {
			nodeLog.Warn("Bridge relayer start failed: %v", err)
		}
	}

	// P0-3 DoD ②: log how many adapters were registered so operators can
	// detect misconfiguration (zero adapters = bridge is non-functional).
	adapterCount := 0
	if qb, ok := b.(*bridge.QuantumBridge); ok {
		adapterCount = qb.AdapterCount()
	}
	if adapterCount == 0 {
		nodeLog.Warn("Cross-chain bridge started with 0 adapters — SubmitMessage will fail. " +
			"Configure 'bridge.nodeUrls' in the node config file or set QAU_BRIDGE_NODE_URLS env var.")
	} else {
		nodeLog.Info("Cross-chain bridge enabled and started (adapters=%d, chains registered)", adapterCount)
	}

	// P1-2 FIX (2026-07-13): Create AssetLockManager for the lock→confirm→mint→
	// burn→unlock lifecycle. Without this, the BridgeAPI /lock endpoints are
	// non-functional and cross-chain asset locks cannot be managed.
	//
	// R41-BRIDGE-07 (2026-08-03) FIX: inject the operator-admin trust root
	// at construction (NewAssetLockManager initialAdmin). The trust root
	// comes from n.config.Bridge.OperatorAdminAddress (JSON config) with a
	// QAU_BRIDGE_OPERATOR_ADMIN_ADDRESS env-var override (mirrors the
	// InitializerAddress / GovernanceAddress override pattern used a few
	// lines below for the adapters). When left empty, the
	// AssetLockManager starts fail-closed — equivalent to the historical
	// behavior (operatorAdmin stayed zero → SetAuthorizedOperatorsAuthorized
	// was never reachable) — but now the trust root is explicit and is
	// auditable at startup.
	if qb, ok := b.(*bridge.QuantumBridge); ok {
		opAdminAddr := types.Address{}
		// Env var override takes precedence (same precedence rule applied
		// to InitializerAddress / GovernanceAddress a few lines below).
		if envOp := os.Getenv("QAU_BRIDGE_OPERATOR_ADMIN_ADDRESS"); envOp != "" {
			if parsed, err := types.ParseHexAddress(envOp); err == nil {
				opAdminAddr = parsed
			} else {
				nodeLog.Error("QAU_BRIDGE_OPERATOR_ADMIN_ADDRESS invalid hex address %q: %v (continuing with operator admin unset → AssetLockManager fail-closed)", envOp, err)
			}
		} else if cfgOp := n.config.Bridge.OperatorAdminAddress; cfgOp != "" {
			if parsed, err := types.ParseHexAddress(cfgOp); err == nil {
				opAdminAddr = parsed
			} else {
				nodeLog.Error("bridge.operatorAdminAddress in config is not a valid hex address %q: %v (continuing with operator admin unset → AssetLockManager fail-closed)", cfgOp, err)
			}
		}
		n.assetLockManager = bridge.NewAssetLockManager(qb, opAdminAddr)
		if opAdminAddr == (types.Address{}) {
			nodeLog.Warn("Bridge AssetLockManager initialized with operatorAdmin=zero (fail-closed; set bridge.operatorAdminAddress to enable qau_bridgeRefundFailedLock)")
		} else {
			nodeLog.Info("Bridge AssetLockManager initialized (operatorAdmin=%x)", opAdminAddr[:8])
		}
	}

	// P1-3 + P1-4 FIX (2026-07-13): Set governance address and register event
	// signatures on all adapters. Adapters fail-closed by default — an empty
	// event signature allowlist rejects ALL cross-chain events. The startup
	// sequence is:
	//   1. SetGovernanceAddress (caller = initializer address)
	//   2. SetBootstrapMode(true) (caller = governance address)
	//   3. RegisterEventSignature for each standard event (caller = governance)
	//   4. SetBootstrapMode(false) (caller = governance — fail-closed again)
	// After this, only registered event signatures are accepted.
	if qb, ok := b.(*bridge.QuantumBridge); ok {
		n.initBridgeGovernance(qb)
	}

	return nil
}

// buildBridgeConfig constructs a bridge.BridgeConfig from the node config file's
// "bridge" section, applying environment variable overrides on top.
//
// P0-3 FIX (2026-07-13): When the config file has no "bridge" section, this
// returns DefaultBridgeConfig() (which has empty NodeURLs → zero adapters).
// This preserves backward compatibility for nodes that don't use the bridge.
func (n *Node) buildBridgeConfig() *bridge.BridgeConfig {
	// Start from defaults so unset fields get sane values.
	cfg := bridge.DefaultBridgeConfig()

	bc := n.config.Bridge

	// NodeURLs: copy from config (skipping empty URLs), then apply env override.
	// P0-3: Empty URLs are skipped so config files can use "" as a placeholder
	// for chains that aren't configured yet. Without this, bridge.Initialize()
	// would return an error on the first empty URL.
	if len(bc.NodeURLs) > 0 {
		cfg.NodeURLs = make(map[bridge.ChainID]string, len(bc.NodeURLs))
		for chainID, url := range bc.NodeURLs {
			if url == "" {
				continue // skip placeholder entries
			}
			cfg.NodeURLs[bridge.ChainID(chainID)] = url
		}
	}
	if envURLs := os.Getenv("QAU_BRIDGE_NODE_URLS"); envURLs != "" {
		cfg.NodeURLs = parseChainURLPairs(envURLs, cfg.NodeURLs)
	}

	// BridgeContractAddresses: copy from config (only for chains with a URL),
	// then apply env override.
	if len(bc.BridgeContractAddresses) > 0 {
		cfg.BridgeContractAddresses = make(map[bridge.ChainID]string, len(bc.BridgeContractAddresses))
		for chainID, addr := range bc.BridgeContractAddresses {
			// Only include contract addresses for chains that have a node URL.
			if _, hasURL := cfg.NodeURLs[bridge.ChainID(chainID)]; !hasURL {
				continue
			}
			cfg.BridgeContractAddresses[bridge.ChainID(chainID)] = addr
		}
	}
	if envAddrs := os.Getenv("QAU_BRIDGE_CONTRACT_ADDRESSES"); envAddrs != "" {
		cfg.BridgeContractAddresses = parseChainURLPairs(envAddrs, cfg.BridgeContractAddresses)
	}

	// Scalar fields: config value overrides default, env override is highest.
	if bc.GasLimit > 0 {
		cfg.GasLimit = bc.GasLimit
	}
	if bc.ConfirmationsRequired > 0 {
		cfg.ConfirmationsRequired = bc.ConfirmationsRequired
	}
	if bc.MessageExpiration > 0 {
		cfg.MessageExpiration = bc.MessageExpiration
	}
	if bc.PollingInterval > 0 {
		cfg.PollingInterval = time.Duration(bc.PollingInterval) * time.Second
	}
	if bc.MaxRetries > 0 {
		cfg.MaxRetries = bc.MaxRetries
	}
	if bc.InitializerAddress != "" {
		cfg.InitializerAddress = bc.InitializerAddress
	}
	if envInit := os.Getenv("QAU_BRIDGE_INITIALIZER_ADDRESS"); envInit != "" {
		cfg.InitializerAddress = envInit
	}

	return cfg
}

// parseChainURLPairs parses a comma-separated list of "chainID=value" pairs
// into a map, merging into the provided base map (which may be nil).
// Example: "quantaureum=http://localhost:8545,ethereum=http://localhost:8546"
func parseChainURLPairs(pairs string, base map[bridge.ChainID]string) map[bridge.ChainID]string {
	result := base
	if result == nil {
		result = make(map[bridge.ChainID]string)
	}
	for _, pair := range strings.Split(pairs, ",") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		idx := strings.Index(pair, "=")
		if idx <= 0 || idx == len(pair)-1 {
			nodeLog.Warn("QAU_BRIDGE_*: skipping malformed pair %q (expected chainID=value)", pair)
			continue
		}
		chainID := strings.TrimSpace(pair[:idx])
		value := strings.TrimSpace(pair[idx+1:])
		if chainID == "" || value == "" {
			nodeLog.Warn("QAU_BRIDGE_*: skipping empty chainID or value in pair %q", pair)
			continue
		}
		result[bridge.ChainID(chainID)] = value
	}
	return result
}

// checkMemoryL1AnchorPolicy enforces F-18 and audit H-01: the node only ships
// an in-memory L1Anchor implementation, which does not commit batch data to
// L1. On mainnet the in-memory anchor is forbidden outright — the fraud-proof
// challenge window would have no on-chain commitment and no L1 finality
// guarantee, and no operator flag can accept that on the value chain. On other
// non-devnet networks the rollup must not start unless the operator explicitly
// accepts the degraded mode via QAU_ALLOW_MEMORY_L1_ANCHOR=1 (in that mode the
// commitments are journaled to disk so they survive process restarts). Devnet
// keeps the permissive behavior so local development needs no extra flags.
func checkMemoryL1AnchorPolicy(networkID uint64, allowMemoryAnchorEnv string) error {
	if networkID == DevnetNetworkID {
		return nil
	}
	if networkID == MainnetNetworkID {
		return fmt.Errorf("rollup: memory L1 anchor is FORBIDDEN on mainnet (network %d): anchors would not be committed to L1, leaving the challenge window without an on-chain commitment or L1 finality guarantee; wire a real rollup.L1Anchor implementation before enabling rollup on mainnet (F-18, audit H-01)", networkID)
	}
	if allowMemoryAnchorEnv == "1" {
		return nil
	}
	return fmt.Errorf("rollup: memory L1 anchor is not permitted on network %d (non-devnet): anchors would not be committed to L1, leaving the challenge window without an on-chain commitment; wire a real rollup.L1Anchor or set QAU_ALLOW_MEMORY_L1_ANCHOR=1 to explicitly accept in-memory anchors (F-18)", networkID)
}

// checkBridgeHeaderVerificationPolicy enforces R4-02: on mainnet the bridge
// must not run with an external-chain sync committee verifier that has no
// committee loaded. Such a verifier accepts any QAU-format header without
// sync committee data as a "pre-committee" block, so cross-chain messages are
// anchored only by the block-hash/reorg check — a header from a minority fork
// of the external chain would pass. Signature verification therefore has to be
// either active or an explicit, auditable operator decision. Non-mainnet
// networks keep the degraded behavior so test bridges still start.
func checkBridgeHeaderVerificationPolicy(networkID uint64, committeeReady bool, allowDegradedEnv string) error {
	if committeeReady {
		return nil
	}
	if networkID != MainnetNetworkID {
		return nil
	}
	if allowDegradedEnv == "1" {
		return nil
	}
	return fmt.Errorf("bridge: external-chain sync committee has no members on mainnet (networkId=%d): sync committee signature "+
		"verification of external-chain headers is inactive, so only block-hash/reorg checks run — a header from a non-canonical "+
		"external chain fork would be accepted. Wire an external-chain committee feed, or set "+
		"QAU_ALLOW_DEGRADED_BRIDGE_HEADER_VERIFICATION=1 to explicitly accept hash-only verification (R4-02)", networkID)
}

// initRollup creates and starts the L2 rollup engine.
func (n *Node) initRollup() error {
	if err := checkMemoryL1AnchorPolicy(n.config.NetworkID, os.Getenv("QAU_ALLOW_MEMORY_L1_ANCHOR")); err != nil {
		nodeLog.Error("Rollup refuses to start: %v", err)
		return err
	}

	cfg := rollup.DefaultRollupConfig()
	// AUDIT L-09 (ported from node 8245a07): the P3-RL-05 sequencer-election
	// gate activation epoch is a governance decision carried by config. The
	// default (0, unset) keeps the gate inert so election stays byte-identical
	// to the pre-wiring behavior.
	cfg.MinVRFEpochActivation = n.config.RollupMinVRFEpochActivation

	// RLLP- (2026-07-16): Set BridgeAddress so processBatchLocked burns
	// withdrawal value from L2 supply (deducts from sender without crediting
	// the bridge account). This maintains the L2 supply invariant: every L1
	// release corresponds 1:1 to an L2 burn, preventing double-spending.
	// Uses the same derivation as l2BridgeAddress below.
	l2BridgeAddress := cfg.L1BridgeAddress
	if l2BridgeAddress == (types.Address{}) {
		// Fallback: derive a deterministic bridge address if config is zero.
		// This is a development convenience — production MUST set L1BridgeAddress.
		l2BridgeAddress = types.Address{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
			0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
			0xff, 0xff, 0xff, 0xff}
	}
	cfg.BridgeAddress = l2BridgeAddress

	engine, err := rollup.NewRollupEngine(cfg)
	if err != nil {
		return fmt.Errorf("rollup engine: %w", err)
	}
	n.rollupEngine = engine

	// AUDIT (2026) BRDG-06 FIX: Wire the QVM executor so L2 contract
	// calls are actually executed instead of silently treated as simple
	// transfers. Without this, tx.Data is ignored and contract interactions
	// on L2 are non-functional.
	// R43-QVM-BYTECODE-01: same devnet gating for the L2 rollup engine's
	// executor (chainID 1334 = L2 devnet tolerates unknown opcodes).
	rollupExec := qvm.NewExecutor()
	if n.chainID == 1333 || n.chainID == 1334 {
		rollupExec.SetDevnetValidation(true)
	}
	engine.SetExecutor(rollupExec)

	// W-P1-1 FIX (2026-07-13): Inject signature verifiers to unblock the
	// fail-closed L2 transaction channel and fraud proof channel. Without
	// these, the sequencer rejects ALL L2 transactions (requireTxSig=true)
	// and the FraudProver rejects ALL fraud proofs (requireSigVerifier=true).
	// The verifiers are shared with the txpool's SigningVerifier for cache
	// efficiency (verified L1 tx signatures are cache hits on L2).
	//
	// Design: L2 transactions/fraud proofs carry the sender's Dilithium3
	// public key inline (RollupTransaction.PublicKey / FraudProof.ChallengerPubKey)
	// because L2 accounts' pubkeys are not stored on L1. The adapter verifies:
	//   1. pubKey derives to the claimed From/Challenger address
	//   2. signature is a valid Dilithium3 signature over the signing hash
	if n.txPool != nil {
		if tv, ok := n.txPool.Validator(); ok {
			if sv := tv.GetSigningVerifier(); sv != nil {
				txVerifier := &rollupTxSigVerifier{sv: sv}
				engine.SetTxSignatureVerifier(txVerifier)

				fpVerifier := &rollupFraudProofSigVerifier{sv: sv}
				engine.SetFraudProofVerifier(fpVerifier)

				nodeLog.Info("Rollup signature verifiers injected (tx + fraud proof, shared SigningVerifier)")
			} else {
				nodeLog.Warn("Rollup verifier injection skipped: txpool SigningVerifier is nil — " +
					"L2 transactions and fraud proofs will be rejected (fail-closed)")
			}
		} else {
			nodeLog.Warn("Rollup verifier injection skipped: txpool has no validator — " +
				"L2 transactions and fraud proofs will be rejected (fail-closed)")
		}
	} else {
		nodeLog.Warn("Rollup verifier injection skipped: txPool is nil — " +
			"L2 transactions and fraud proofs will be rejected (fail-closed)")
	}

	// W-P1-1 FIX: Wire BatchLookup and FraudProver so fraud proof verification
	// can retrieve batch data and so BatchManager can forward proofs to the prover.
	fp := engine.GetFraudProver()
	bm := engine.GetBatchManager()
	if fp != nil && bm != nil {
		fp.SetBatchLookup(bm)
		bm.SetFraudProver(fp)
		nodeLog.Info("Rollup FraudProver wired to BatchManager (lookup + prover)")
	}

	// W-P1-3 FIX (2026-07-13): Inject persistence so L2 state survives node
	// restarts. Uses a dedicated bbolt database at <DataDir>/rollup/l2.db,
	// independent from the L1 chain database. Without this, all L2 account
	// balances, batch history, and fraud proofs are lost on restart.
	rollupDbPath := filepath.Join(n.config.DataDir, "rollup", "l2.db")
	rollupDB, err := db.NewBoltDB(rollupDbPath)
	if err != nil {
		nodeLog.Warn("Rollup persistence disabled (db open failed: %v) — L2 state will not survive restart", err)
	} else {
		persistence := rollup.NewPersistence(rollupDB)
		engine.SetPersistence(persistence)
		nodeLog.Info("Rollup persistence enabled (db=%s)", rollupDbPath)
	}

	// W-P1-4 FIX (2026-07-13): Inject L1 anchor so batches are anchored to L1.
	// Uses the in-memory implementation with challenge period = 100 L1 blocks
	// (~20 minutes at 12s block time). Production should replace this with a
	// real L1 contract submission implementation (see rollup/l1_anchor.go
	// L1Anchor interface).
	// F-18 / audit H-01: checkMemoryL1AnchorPolicy above guarantees that on a
	// non-devnet network we only reach this point when the operator explicitly
	// opted in via QAU_ALLOW_MEMORY_L1_ANCHOR=1 (mainnet is refused outright).
	// In that degraded mode every commitment is journaled to a checksummed
	// JSONL file so a process restart replays the challenge-window evidence
	// instead of losing it.
	// The L1 current height is synced from the blockchain on each new block.
	const defaultChallengeBlocks = 100
	var l1Anchor rollup.L1Anchor
	if n.config.NetworkID != DevnetNetworkID {
		journalPath := filepath.Join(n.config.DataDir, "rollup", "anchor_commitments.jsonl")
		anchor, jErr := rollup.NewMemoryL1AnchorWithJournal(defaultChallengeBlocks, journalPath)
		if jErr != nil {
			return fmt.Errorf("rollup: refusing to start with an unusable anchor commitment journal: %w", jErr)
		}
		l1Anchor = anchor
		// Audit H-01: make the degraded mode impossible to miss. There is NO
		// L1 finality guarantee in this mode: batch data is not committed to
		// L1, so the fraud-proof challenge window is backed only by this
		// node's local journal.
		nodeLog.Warn("DEGRADED MODE: rollup L1 anchor is IN-MEMORY on non-devnet network %d — anchors are NOT committed to L1, "+
			"so the challenge window has NO on-chain commitment and NO L1 finality guarantee "+
			"(explicitly allowed via QAU_ALLOW_MEMORY_L1_ANCHOR=1, F-18). Commitments are journaled to %s for restart recovery; "+
			"wire a real rollup.L1Anchor for production.", n.config.NetworkID, journalPath)
	} else {
		l1Anchor = rollup.NewMemoryL1Anchor(defaultChallengeBlocks)
	}
	engine.SetL1Anchor(l1Anchor)
	engine.GetBatchManager().SetL1ChallengeBlocks(defaultChallengeBlocks)
	nodeLog.Info("Rollup L1 anchor enabled (challengeBlocks=%d)", defaultChallengeBlocks)

	// W-P1-6 FIX (2026-07-13), Phase 3 (2026-07-14): Wire the L1↔L2 bridge.
	// When the rollup database is available, use bboltL1Bridge so deposits,
	// processed withdrawals, liquidity, and finalized state roots survive
	// restarts. Otherwise fall back to MemoryL1Bridge (state lost on restart).
	// Production should eventually replace this with a real L1 QASM contract
	// binding (see rollup/bridge.go L1Bridge interface).
	var l1Bridge rollup.L1Bridge
	if rollupDB != nil {
		bb, bErr := rollup.NewBboltL1Bridge(rollupDB)
		if bErr != nil {
			nodeLog.Warn("BboltL1Bridge init failed: %v — falling back to MemoryL1Bridge", bErr)
			l1Bridge = rollup.NewMemoryL1Bridge()
		} else {
			l1Bridge = bb
			nodeLog.Info("Rollup L1Bridge persistence enabled")
		}
	} else {
		l1Bridge = rollup.NewMemoryL1Bridge()
	}
	// Use the configured BridgeAddress (derived above, RLLP-) as the L2
	// withdrawal target. Users send L2 txs with To == this address to trigger
	// a withdrawal. This MUST match cfg.BridgeAddress so processBatchLocked
	// burns withdrawal value consistently with what the L2Bridge processes.
	l2Bridge := rollup.NewL2Bridge(l1Bridge, engine.GetStateManager(), cfg.BridgeAddress)
	// R41-ROLLUP-02 (2026-08-03) FIX: wire the finality machinery BEFORE
	// registering l2Bridge as the withdrawal processor.
	//   * SetL1HeightReader: L2Bridge's ConfirmDeposit / AvailableDelete
	//     paths (see rollup/bridge.go:562, 664) use l1HeightReader to
	//     compute L1 confirmation depth. Without it the field stays nil
	//     and any "requiredDepositConfirmations > 0" check is skipped,
	//     so deposits mint to L2 immediately with NO L1 finality wait —
	//     a single L1 reorg would print wrapped QAU on L2 that has no L1
	//     counterpart. We use the L1Anchor as the height source since it
	//     already tracks L1 height for the batch finalization path and
	//     satisfies the L1HeightReader interface (GetCurrentHeight).
	//   * SetRequiredDepositConfirmations: 64 L1 blocks (~13 min on the
	//     12-second consensus) is the same canon used by major L2 rollups
	//     and the value the production-readiness doc (production-
	//     readiness/05-rollup.md) calls out as the mainnet target.
	//     Devnet keeps 0 for fast tests (see RollupConfig.RequiredDeposit-
	//     Confirmations in DefaultRollupConfig).
	if l1Anchor != nil {
		l2Bridge.SetL1HeightReader(l1Anchor)
	} else if n.config != nil && n.config.NetworkID == MainnetNetworkID {
		// AUDIT (2026) FIX: fail-closed on mainnet. Without an
		// l1Anchor the L2 bridge has no L1 height source, so
		// requiredDepositConfirmations checks are skipped and deposits mint
		// wrapped QAU on L2 immediately — a single L1 reorg would print L2
		// tokens with no L1 counterpart. Refuse to enable the rollup bridge
		// on mainnet in that state instead of degrading to the devnet
		// zero-confirmation behavior.
		return fmt.Errorf("rollup: refusing to enable L2 bridge on mainnet without l1Anchor — deposits would mint with NO L1 finality tracking (audit 2026-08-17 M-04)")
	} else {
		nodeLog.Warn("Rollup L2Bridge finality disabled: l1Anchor is nil — deposits will mint with NO L1 finality wait (R41-ROLLUP-02)")
	}
	const mainnetRequiredDepositConfirmations = 64
	requiredConfirmations := uint64(0) // devnet default — bypass for tests
	if n.config != nil && n.config.NetworkID == MainnetNetworkID {
		requiredConfirmations = mainnetRequiredDepositConfirmations
	}
	l2Bridge.SetRequiredDepositConfirmations(requiredConfirmations)
	nodeLog.Info("Rollup L2Bridge finality wired (l1HeightReader=%v, requiredDepositConfirmations=%d)",
		l1Anchor != nil, requiredConfirmations)

	engine.SetWithdrawalProcessor(l2Bridge)
	nodeLog.Info("Rollup L1↔L2 bridge enabled (bridgeAddr=%x)", cfg.BridgeAddress[:8])

	// R41-ROLLUP-03 (2026-08-03) FIX: lock the FraudProver into production
	// mode on mainnet. LockProductionMode is a one-way latch: once set,
	// SetRequireSignatureVerifier(false) is rejected (see
	// rollup/fraud_proof.go:120-148). The FraudProver defaults to
	// requireSignatureVerifier=true, but WITHOUT the lock any code path
	// that obtains the FraudProver reference (RPC handler, plugin,
	// restart-time reconfig) could call SetRequireSignatureVerifier(false)
	// and disable L2 fraud-proof signature verification at runtime —
	// undoing the RLLP- fail-closed guarantee. We only lock on
	// mainnet so devnet/testnet can still toggle the verifier for testing.
	if n.config != nil && n.config.NetworkID == MainnetNetworkID && fp != nil {
		fp.LockProductionMode()
		nodeLog.Info("Rollup FraudProver production mode LOCKED (RLLP- / R41-ROLLUP-03)")
	}

	// W-P3-1 FIX (2026-07-14): Inject Prometheus metrics. Metrics auto-register
	// with the default Prometheus registry and are exposed via the existing
	// /metrics/prometheus endpoint (metrics/server.go). All 10 rollup metrics
	// (status, batches, txs, pending, durations, fraud proofs, L1 anchor lag)
	// become scrapeable by Prometheus.
	//
	// W-P3-2/W-P3-3 (2026-07-14): Also wire the RollupMetricProvider into the
	// global Metrics instance so the AlertManager can evaluate the 6 rollup
	// alert rules (engine stopped, consecutive failures, L1 anchor lag, fraud
	// proofs, pending backlog, batchLoop panics).
	rollupMetrics := rollup.NewRollupMetrics()
	engine.SetMetrics(rollupMetrics)
	metrics.Global().SetRollupMetricProvider(rollupMetrics)
	nodeLog.Info("Rollup Prometheus metrics enabled (12 metrics, qau_rollup_* namespace) + 6 alert rules")

	// W-P1-7 FIX (2026-07-15): Decentralized sequencer election. Wires the
	// QPOS validator set into the rollup sequencer elector so batch
	// production rotates across validators per epoch (PoS sequencer election,
	// Plan B). The elector uses epoch % len(validators) to pick the sequencer,
	// synchronized with QPOS epoch boundaries. Failover triggers after
	// SequencerTimeout (default 3) missed batch cycles.
	//
	// When blockProducer/QPOS is unavailable (e.g. dev mode without consensus),
	// the elector stays nil and the engine falls back to legacy single-sequencer
	// mode (any node builds batches) — matching pre-W-P1-7 behavior.
	if n.blockProducer != nil && n.blockProducer.QPOS() != nil {
		qpos := n.blockProducer.QPOS()
		adapter := &qposSequencerAdapter{qpos: qpos}
		elector := rollup.NewQPOSSequencerElector(adapter)
		// AUDIT L-09 (run-19 wiring completion): carry the activation epoch
		// from config into the elector.
		//
		// AUDIT FIX (node/rollup-minvrfepoch-zero): the config is applied
		// UNCONDITIONALLY. Previously a zero/unset value skipped
		// SetMinVRFEpoch entirely, so the shipped default left the
		// predictable keccak256(epoch) % n bootstrap fallback unbounded.
		// The elector now treats 0 as "gate from genesis" (fail closed on a
		// zero VRF seed) and requires the explicit rollup.MinVRFEpochDisabled
		// sentinel for the legacy behavior — mirroring the TxChainID
		// enforcement convention.
		activation := n.config.RollupMinVRFEpochActivation
		elector.SetMinVRFEpoch(activation)
		switch activation {
		case rollup.MinVRFEpochDisabled:
			nodeLog.Warn("Rollup sequencer election: VRF gate DISABLED (rollupMinVRFEpochActivation=maxuint64) — " +
				"zero-seed epochs use the predictable keccak256(epoch) %% n fallback; set a bounded bootstrap epoch for production (P3-RL-05)")
		case 0:
			nodeLog.Info("Rollup sequencer election: VRF gate active from genesis (P3-RL-05) — " +
				"epochs without a VRF seed defer sequencer election instead of using the predictable fallback")
		default:
			nodeLog.Info("Rollup sequencer election: VRF gate activates at epoch %d (P3-RL-05)", activation)
		}
		engine.SetSequencerElector(elector)

		// Set the local validator address so the engine knows whether this
		// node is the current sequencer. Without this, the engine operates in
		// legacy mode (always builds batches).
		validatorAddr := n.blockProducer.ValidatorAddr()
		if validatorAddr != (types.Address{}) {
			engine.SetLocalAddress(validatorAddr)
			nodeLog.Info("Rollup sequencer elector enabled (decentralized, QPOS-backed, localAddr=%x)",
				validatorAddr[:8])
		} else {
			nodeLog.Warn("Rollup sequencer elector enabled but local validator address is zero — " +
				"engine will operate in legacy mode (always builds batches)")
		}
	} else {
		nodeLog.Warn("Rollup sequencer elector disabled (blockProducer or QPOS is nil) — " +
			"engine operates in legacy single-sequencer mode")
	}

	if err := engine.Start(); err != nil {
		return fmt.Errorf("rollup start: %w", err)
	}

	nodeLog.Info("L2 Rollup engine enabled and started (chainID=%d, L1ChainID=%d)",
		cfg.ChainID, cfg.L1ChainID)
	return nil
}

// initSharding creates and configures the shard manager, ending the sharding
// subsystem's 100% island status.
//
// P1-5 (2026-07-14): wires the ShardManager (consensus/shard.go) into the
// node startup path. The manager is constructed with three production-grade
// dependencies implemented during P0:
//   - MainChainCommitterImpl (P0-2): persists shard commitments to a dedicated
//     bbolt database, with GetLatestSlot backed by QPOS.GetCurrentSlot.
//   - ShardStateStore (P0-3): persists blocks/receipts/spent markers/nonces
//     so HIGH-17 replay protection survives node restarts.
//   - ShardQPOSAdapter (P0-5): verifies shard proposer election by delegating
//     to QPOS.GetProposerForSlot (1:1 height→slot mapping by default).
//
// P1-6 (2026-07-14): Parameters are loaded from n.config.Sharding
// (ShardingNodeConfig). The subsystem is enabled via QAU_ENABLE_SHARDING=1
// env var; config fields tune operation once enabled.
//
// The state store and election verifier are stored on the Node (not on
// ShardManager) because they are per-ShardChain dependencies: P1-2 (block
// production loop) will inject them into each newly-created ShardChain via
// SetStateStore / SetElectionVerifier after CreateShard.
//
// Env: QAU_ENABLE_SHARDING=1 enables this subsystem. Default: disabled.
// Failure is non-fatal — the node continues without sharding.
func (n *Node) initSharding() error {
	if n.blockStore == nil {
		return fmt.Errorf("sharding requires blockStore (nil)")
	}
	if n.blockProducer == nil || n.blockProducer.QPOS() == nil {
		return fmt.Errorf("sharding requires QPOS consensus (blockProducer or qpos is nil)")
	}
	qpos := n.blockProducer.QPOS()

	// Open a dedicated shard database, isolated from L1 (matches rollup pattern
	// at <DataDir>/rollup/l2.db). Both MainChainCommitterImpl and ShardStateStore
	// use distinct key prefixes, so they safely coexist in the same DB.
	shardDbPath := filepath.Join(n.config.DataDir, "shard", "state.db")
	if err := os.MkdirAll(filepath.Dir(shardDbPath), 0755); err != nil {
		return fmt.Errorf("shard db dir create (%s): %w", filepath.Dir(shardDbPath), err)
	}
	shardDB, err := db.NewBoltDB(shardDbPath)
	if err != nil {
		return fmt.Errorf("shard db open (%s): %w", shardDbPath, err)
	}

	// P0-2: MainChainCommitter production implementation. The slot callback
	// lets ShardManager stamp commitments with the current main-chain slot.
	committer := consensus.NewMainChainCommitter(shardDB, qpos.GetCurrentSlot)

	// P0-3: ShardStateStore for persistence. Without this, HIGH-17 replay
	// protection (spentReceipts, senderNonces) is lost on restart.
	stateStore := consensus.NewShardStateStore(shardDB)

	// P0-5: ShardQPOSAdapter for proposer election verification.
	// P1-6: SlotResolverMode configures the height→slot mapping.
	//   "" / "1:1" — default, shard height N → main slot N (nil resolver)
	//   "linear"   — slot = height * MaxCount + shardID; needs per-shard adapter,
	//                not supported with a single shared adapter. Fall back to
	//                1:1 and log a warning. P1-2 will create per-shard adapters
	//                when implementing the block production loop.
	shardCfg := n.config.Sharding
	var slotResolver func(height uint64) uint64
	switch strings.ToLower(shardCfg.SlotResolverMode) {
	case "", "1:1":
		// nil → ShardQPOSAdapter uses 1:1 (height == slot)
	case "linear":
		nodeLog.Warn("Sharding SlotResolverMode=%q requires per-shard adapter (P1-2); falling back to 1:1",
			shardCfg.SlotResolverMode)
	default:
		nodeLog.Warn("Sharding SlotResolverMode=%q unknown; using 1:1 default", shardCfg.SlotResolverMode)
	}
	electionVerifier := consensus.NewShardQPOSAdapter(qpos, slotResolver)

	// Construct ShardManager with the committer. Per-shard dependencies
	// (stateStore, electionVerifier) are stored on Node for P1-2 to inject
	// after CreateShard.
	n.shardManager = consensus.NewShardManager(committer)
	n.shardStateStore = stateStore
	n.shardElectionVerifier = electionVerifier

	// P1-4 (2026-07-14): Inject stateStore + authorizer so validator
	// assignments are persisted to the shared database and ReassignValidators
	// is gated by consensus authorization. The system caller is the zero
	// address (convention for system transactions initiated by the block
	// builder, not by any external account).
	n.shardManager.SetStateStore(stateStore)
	n.shardManager.SetAuthorizer(consensus.NewSystemShardAuthorizer(types.Address{}))

	// SHRD- (2026-07-17): On mainnet, require a real stateDB for shard
	// activation and commitment. This prevents placeholder state roots
	// (content-derived hashes that don't commit to actual state transitions)
	// from being anchored on the main chain. Testnet/devnet keep the
	// placeholder behavior so sharding can be exercised before per-shard
	// Verkle trie integration is complete.
	if n.config.NetworkID == MainnetNetworkID {
		n.shardManager.SetRequireRealStateRoot(true)
	}

	// AUDIT (2026) R4-GOV-04 FIX: Wire the ShardManager as the commitment
	// authenticator so MainChainCommitterImpl rejects any commitment that
	// does not carry a valid proposer signature matching the canonical shard
	// block. Without this, anyone reaching the commit path could persist
	// arbitrary (StateRoot, BlockHash) for any (shardID, height) and have
	// it "verify" successfully via byte comparison alone. ShardManager
	// implements CommitmentAuthenticator via AuthenticateCommitment, which
	// re-fetches the canonical block and verifies the block signature
	// against the proposer's registered Dilithium3 public key.
	committer.SetAuthenticator(n.shardManager)

	// P1-4: Restore assignments from the database so this node reads the same
	// assignment table as every other node. Errors are non-fatal — an empty
	// store (fresh start) simply means no assignments to load.
	if err := n.shardManager.LoadAssignments(); err != nil {
		nodeLog.Warn("ShardManager LoadAssignments failed (non-fatal, starting with empty table): %v", err)
	}

	// R19-F2 (2026-10-28): restore each loaded shard's chain state (blocks,
	// commitments, receipts, spent markers, sender nonces) from the store.
	// The write side existed since P0-3 but nothing ever read it back, so
	// HIGH-17 replay protection was silently lost on every restart. Failures
	// are logged per shard and non-fatal for the same reason as above — a
	// fresh store simply has nothing to restore — but a PARTIAL restore of a
	// shard aborts that shard's restore (RestoreFromStore fails closed) so a
	// half-restored chain is never treated as complete.
	for _, chain := range n.shardManager.GetActiveShards() {
		if err := chain.RestoreFromStore(); err != nil {
			if errors.Is(err, consensus.ErrStateStoreNotConfigured) {
				continue
			}
			nodeLog.Warn("shard %d state restore failed (replay protection may be incomplete): %v",
				chain.ShardID(), err)
		}
	}

	nodeLog.Info("ShardManager enabled (db=%s, committer=persisted, electionVerifier=QPOS-backed, stateStore=persisted, "+
		"authorizer=system-caller, assignments=loaded, "+
		"maxCount=%d, blockSize=%d, interval=%ds, minValidators=%d, slotResolver=%q)",
		shardDbPath,
		shardCfg.EffectiveMaxCount(), shardCfg.EffectiveBlockSize(),
		shardCfg.EffectiveInterval(), shardCfg.EffectiveMinValidators(),
		shardCfg.SlotResolverMode)
	return nil
}

// replayBlocksToRestoreState replays all historical blocks to restore state
// This is called on node startup to rebuild the state from genesis
// replayCommitInterval is how often the boot-time state replay checkpoints
// its state to disk (see replayBlocksToRestoreState). Checkpointing bounds the
// replay's in-memory dirty state so a full-chain restoration completes on
// production-sized chains instead of stalling under GC pressure.
const replayCommitInterval = 1

// m4ReplayCheckpoint commits the boot replay's state at height (a checkpoint)
// and logs the committed root against the canonical header so a bisecting
// operator can bound the first divergent block.
func (n *Node) m4ReplayCheckpoint(height uint64, blk *encoding.Block) error {
	if height%replayCommitInterval != 0 {
		return nil
	}
	if _, err := n.stateDB.CommitWithBlock(height); err != nil {
		return fmt.Errorf("failed to commit replayed state at checkpoint height %d: %w", height, err)
	}
	ckptRoot := n.stateDB.Root()
	nodeLog.Info("Replay checkpoint: state committed at height %d computed=%x header=%x match=%v",
		height, ckptRoot[:8], blk.Header.StateRoot[:8], ckptRoot == blk.Header.StateRoot)
	return nil
}

func (n *Node) replayBlocksToRestoreState() error {
	if n.blockStore == nil || n.stateDB == nil {
		nodeLog.Info("Skipping state replay: blockStore=%v, stateDB=%v", n.blockStore != nil, n.stateDB != nil)
		return nil
	}

	// R5-03 (2026-10-21 fifth-round audit): take the instance-wide execution
	// frame for the whole replay, as the syncer's applyBlockInternal does
	// (R4-07 contract C1: one execution frame per live StateDB at a time).
	// Today this runs from initState before the RPC servers start, so there is
	// no concurrent speculative frame to collide with — but the replay
	// Executes and Commits on the live state, and any future caller that wires
	// it up as a runtime maintenance action would otherwise silently reproduce
	// R4-07 (a concurrent eth_call reverting mid-replay would drop journal
	// entries of transactions already applied). Blocking variant: state
	// restoration must not skip a transition.
	releaseExecution := n.stateDB.BeginExecution()
	defer releaseExecution()

	latestHeight, err := n.blockStore.GetLatestHeight()
	if err != nil || latestHeight == 0 {
		nodeLog.Info("No blocks to replay for state restoration")
		return nil
	}

	nodeLog.Info("🔄 Replaying %d blocks to restore state...", latestHeight)

	// R120-REPLAY-REWARDS: replay runs inside initState, BEFORE blockProducer
	// (and thus its QPOS) exists in startServices. Build a throwaway QPOS
	// from the same genesis validator set that initValidatorSet will use
	// later, purely for deterministic epoch-reward derivation — it is
	// discarded when the replay ends. ApplyEpochRewards only reads the
	// validator set and computes from the header-embedded census, so a
	// genesis-built engine produces byte-identical rewards to the live one.
	var replayQPOS *consensus.QPOS
	if n.genesis != nil && len(n.genesis.Validators) > 0 {
		var validators []*consensus.Validator
		for _, gv := range n.genesis.Validators {
			addr, err := parseAddressString(gv.Address)
			if err != nil {
				continue
			}
			stake, ok := new(big.Int).SetString(gv.Stake, 10)
			if !ok {
				stake = big.NewInt(1000000)
			}
			validators = append(validators, &consensus.Validator{Address: addr, Stake: stake, Active: true})
		}
		if vs, err := consensus.NewValidatorSet(validators); err == nil {
			if q, qerr := consensus.NewQPOS(vs); qerr == nil {
				replayQPOS = q
			}
		}
	}
	if replayQPOS == nil {
		nodeLog.Warn("R120: replay could not build a QPOS from genesis — epoch rewards will NOT be applied during replay (state will diverge from proposers)")
	} else {
		nodeLog.Info("R120: replay-local QPOS ready for epoch reward application")
	}

	// Create executor for transaction execution.
	// AUDIT (2026) R4-ZK-03: Use the shared persistent privacy store
	// (initialized in initPrivacyStore) so nullifiers survive across
	// executor instances and node restarts.
	var executor *txpool.TxExecutor
	if n.privacyStore != nil {
		executor = txpool.NewTxExecutorWithStore(n.privacyStore)
	} else {
		executor = txpool.NewTxExecutor()
	}
	// AUDIT (2026) R4-ECON-06: Wire the multisig wallet lookup so the
	// executor verifies member signatures against the real wallet config.
	if n.multisigStore != nil {
		executor.SetMultisigWalletLookup(&multisigWalletLookupAdapter{store: n.multisigStore})
	}
	// GHSA-75m6-p68m-v953: replay with the same unstake ledger activation
	// height as live execution so historical blocks keep their original state
	// root and post-activation withdraws execute identically on restart.
	executor.SetUnstakeLedgerActivationHeight(n.unstakeWithdrawActivationHeight())
	// GHSA-qxc5-mcj7-wpwv: replay applies the same QVM SSTORE refund
	// activation height as live execution.
	executor.SetQVMRefundFixActivationHeight(n.config.QVMRefundFixActivationHeight)
	// GHSA-xwvp C-03: replay uses the consensus StateDB permanent-slash marker
	// applied per block from header evidence; no node-local slashing-record
	// lookup is installed.
	stateAdapter := &stateDBAdapter{stateDB: n.stateDB}

	totalTxs := 0
	successTxs := 0
	replayedHeights := uint64(0)

	// R10-01 (2026-10-21 tenth-round audit): a single unreadable height is fatal
	// to the replay. The audit-fix R2-L4 tolerance it replaces skipped any block it
	// could not read and aborted only after ten misses in a row, so an isolated gap
	// yielded a state missing that block's transitions — which was then committed
	// and announced as "State restored". A state built that way can never match the
	// head, and the node had no way to find out.
	var gapHeight uint64
	var tipStateRoot types.Hash
	var haveTip bool

	// Replay each block in order
	for height := uint64(1); height <= latestHeight; height++ {
		blk, err := n.blockStore.GetBlockByHeight(height)
		if err != nil || blk == nil || blk.Header == nil {
			gapHeight = height
			nodeLog.Error("R10-01: block %d of %d is unreadable during state replay (err=%v) — aborting, the replay cannot reproduce the chain head",
				height, latestHeight, err)
			break
		}
		replayedHeights++
		if height == latestHeight {
			tipStateRoot = blk.Header.StateRoot
			haveTip = true
		}

		// GHSA-xwvp C-03: apply block-header permanent-slash evidence before
		// rewards and transactions, matching producer/sync ordering.
		if len(blk.Header.PermanentSlashEvidence) > 0 {
			lookup := validatorManagerPubKeyLookup(n.validatorManager)
			if err := applyPermanentSlashEvidenceToState(blk.Header, n.stateDB, n.config.PermanentSlashActivationHeight, lookup); err != nil {
				return fmt.Errorf("replay block %d: %w", height, err)
			}
		}

		// R120-REPLAY-REWARDS (2026-10-20): epoch rewards MUST be applied
		// before the empty-block skip. The epoch-boundary block is usually
		// EMPTY (rewards are header-embedded, not transactions), so the old
		// skip discarded every epoch boundary and the replayed state never
		// credited any epoch reward. A node restored this way computes state
		// roots that differ from every proposer's root by the accumulated
		// reward delta — permanently. Observed on a production sealer whose
		// live tip showed a constant computed-vs-header root mismatch and a
		// R87-STATE-TRUST production lockout after the resync-era mismatch
		// streak (32). Same derivation as the syncer path by construction:
		// both call ApplyEpochRewards.
		if replayQPOS != nil {
			// GHSA-vgrq-2x72-7m5h: a boundary block whose header census fails
			// signature verification cannot be reproduced — abort the replay
			// fail-closed instead of committing a divergent state.
			if err := ApplyEpochRewards(replayQPOS, n.stateDB, blk); err != nil {
				return err
			}
		}

		// M4 follow-up: empty blocks must reach the checkpoint too — they are
		// the overwhelming majority on this chain, and skipping them here is
		// exactly why the checkpoint (and its bounded-memory commit) almost
		// never fired.
		if len(blk.Transactions) == 0 {
			if err := n.m4ReplayCheckpoint(height, blk); err != nil {
				return err
			}
			continue
		}

		// Create block context
		blockHashes := make(map[uint64]types.Hash)
		for i := uint64(0); i < 256 && height > i; i++ {
			hash, err := n.blockStore.GetBlockHash(height - i)
			if err == nil {
				blockHashes[height-i] = hash
			}
		}

		blockCtx := &txpool.BlockContext{
			BlockHash:   blk.Header.ParentHash,
			BlockNumber: height,
			Timestamp:   blk.Header.Timestamp,
			Coinbase:    blk.Header.ProposerAddr,
			GasLimit:    n.config.MaxGasLimit,
			// M4 follow-up (R4-ECON-01 parity): the boot-time state replay must
			// price transactions EXACTLY like the producer and the sync
			// validator path (syncer.applyBlockInternal). Without the header's
			// base fee the executor falls back to effectiveGasPrice =
			// tx.GasPrice — no EIP-1559 burn and the full amount to the
			// coinbase — so every tx-carrying block restores sender/coinbase
			// balances that differ from the canonical chain. That is a
			// deterministic state-root divergence on the replay path: the
			// restored state can never match the canonical header root, which
			// is precisely the M4 "rebuild keeps mismatching" shape.
			BaseFee:     blk.Header.BaseFee,
			ChainID:     executionChainID(n.config.ChainIDActivationHeight, height, n.chainID),
			BlockHashes: blockHashes,
		}

		// Execute each transaction
		blockReceipts := make([]*encoding.StoredReceipt, 0, len(blk.Transactions))
		blkHash := block.ComputeBlockHash(blk)
		for i, tx := range blk.Transactions {
			totalTxs++
			receipt := executor.Execute(tx, stateAdapter, blockCtx)
			if receipt.Status == 1 {
				successTxs++
			}
			// Cache actual gasUsed for receipt queries (bounded; see
			// recordReceiptGasUsed)
			n.recordReceiptGasUsed(tx.Hash(), receipt.GasUsed)

			// R35-P0-09 FIX: collect receipts for persistent storage
			sr := &encoding.StoredReceipt{
				TxHash:      receipt.TxHash,
				BlockHash:   blkHash,
				BlockNumber: height,
				TxIndex:     uint32(i), //nolint:gosec,G115
				Status:      receipt.Status,
				GasUsed:     receipt.GasUsed,
				Error:       receipt.Error,
				Logs:        make([]*encoding.StoredLog, 0, len(receipt.Logs)),
			}
			for _, lg := range receipt.Logs {
				if lg == nil {
					continue
				}
				sr.Logs = append(sr.Logs, &encoding.StoredLog{
					Address: lg.Address,
					Topics:  lg.Topics,
					Data:    lg.Data,
				})
			}
			blockReceipts = append(blockReceipts, sr)
		}
		// R35-P0-09 FIX: persist replayed receipts so they survive restart
		if n.blockStore != nil && len(blockReceipts) > 0 {
			if err := n.blockStore.StoreReceipts(blockReceipts); err != nil {
				nodeLog.Warn("R35-P0-09: failed to persist receipts during replay for block %d: %v", height, err)
			}
		}

		// M4 follow-up: commit periodically so the replay's in-memory dirty
		// state (accounts, Verkle tree, caches) stays bounded on long chains.
		// The replay used to hold EVERY block's mutations in memory with a
		// single end-of-replay commit, which does not scale: on a 400k+-block
		// chain the replay crawls to a halt well before the tip (GC pressure
		// over an ever-growing uncommitted heap), leaving the node wedged
		// mid-restoration. A checkpoint commit persists a consistent state at
		// that height; a crash mid-replay simply resumes from the last
		// checkpoint on the next boot, and R10-01 still verifies the final
		// root against the tip header, so a partial replay is never trusted.
		if err := n.m4ReplayCheckpoint(height, blk); err != nil {
			return err
		}

		// Log progress every 1000 blocks
		if height%1000 == 0 {
			nodeLog.Info("Replayed %d/%d blocks...", height, latestHeight)
		}
	}

	// Commit final state. CommitWithBlock (not the heightless Commit) records
	// the restored height as the state's committed height, so the restart
	// baseline logic sees the replay actually reached the tip.
	if _, err := n.stateDB.CommitWithBlock(latestHeight); err != nil {
		return fmt.Errorf("failed to commit replayed state: %w", err)
	}

	// R10-01 acceptance: the whole point of a boot-time replay is to end with the
	// state the chain head claims. The rest of this package already treats that
	// comparison as the definition of a trustworthy state (the rebuild path checks
	// the computed root against the header before it validates, and the
	// persisted-state anchor only calls MarkStateVerified when the two match), so
	// the replay is the last site that used to be allowed to skip it.
	if gapHeight != 0 {
		return fmt.Errorf("R10-01: state replay incomplete: height %d of [1,%d] unreadable (replayed %d blocks)",
			gapHeight, latestHeight, replayedHeights)
	}
	if !haveTip {
		return fmt.Errorf("R10-01: state replay never read the tip block %d — nothing to verify the restored root against", latestHeight)
	}
	computed := n.stateDB.Root()
	if computed == (types.Hash{}) {
		return fmt.Errorf("R10-01: restored state root is the zero hash at tip %d — the replay produced nothing verifiable", latestHeight)
	}
	if tipStateRoot == (types.Hash{}) {
		return fmt.Errorf("R10-01: tip block %d carries no StateRoot — restored root %x cannot be verified against it",
			latestHeight, computed[:8])
	}
	if computed != tipStateRoot {
		if n.config.ReplayTrustMode == "self" {
			// Operator-declared untrusted header roots (replayTrustMode=self):
			// the integrity checks above passed (full range, tip read, non-zero
			// root), so trust the replayed execution state instead of the
			// proposer-stamped tip header and boot verified. Loud, counted.
			nodeLog.Warn("R10-01: restored state root %x != tip block %d header StateRoot %x — replayTrustMode=self: operator-declared untrusted header roots; trusting the replayed execution state (replayed %d/%d blocks, %d/%d transactions successful)",
				computed[:8], latestHeight, tipStateRoot[:8], replayedHeights, latestHeight, successTxs, totalTxs)
		} else {
			return fmt.Errorf("R10-01: restored state root %x != tip block %d header StateRoot %x — state is NOT verified",
				computed[:8], latestHeight, tipStateRoot[:8])
		}
	}
	n.stateRestoreVerified = true
	n.stateRestoreVerifiedHeight = latestHeight

	nodeLog.Info("✅ State restored and verified against the chain head: replayed %d/%d blocks, %d/%d transactions successful, root %x matches tip block %d",
		replayedHeights, latestHeight, successTxs, totalTxs, computed[:8], latestHeight)

	return nil
}

// syncStakingFromChain syncs staking data from on-chain transactions.
//
// R86-STAKING-SCAN-CHECKPOINT: when a trustworthy scan checkpoint exists (the
// chain still hashes to its anchor), only the blocks above it are read and its
// transactions are replayed together with the freshly collected ones through
// the same block-ordered replay a full scan uses — so the rebuilt staking
// state is identical to a full scan of the same tip while touching a fraction
// of the blocks. A missing, corrupt, or non-matching checkpoint falls back to
// the full genesis scan.
func (n *Node) syncStakingFromChain() error {
	if n.blockStore == nil || n.stakingManager == nil {
		nodeLog.Info("Skipping staking sync: blockStore=%v, stakingManager=%v", n.blockStore != nil, n.stakingManager != nil)
		return nil
	}

	nodeLog.Info("Syncing staking data from chain...")

	// Get latest block height
	latestHeight, _ := n.blockStore.GetLatestHeight()
	if latestHeight == 0 {
		nodeLog.Info("No blocks to sync staking from")
		return nil
	}

	// Contract addresses
	stakingContract := economics.StakingContractAddress
	unstakeContract := economics.UnstakeContractAddress
	rewardsContract := economics.RewardsContractAddress

	nodeLog.Info("Staking contract: %x", stakingContract[:])
	nodeLog.Info("Unstake contract: %x", unstakeContract[:])
	nodeLog.Info("Rewards contract: %x", rewardsContract[:])

	// R86: one scan at a time — the periodic checkpoint advancer skips while
	// this scan runs, and a concurrent resync cannot interleave with it.
	n.stakingScanMu.Lock()
	defer n.stakingScanMu.Unlock()

	// Resume from the checkpoint when the chain still confirms it; otherwise
	// scan the whole chain (fresh node, corrupt/stale checkpoint, rewound or
	// reorged chain).
	var base *stakingScanCheckpoint
	var stakes, unstakes, rewards, withdraws []stakingScanRecord
	scanFrom := uint64(1)
	if cp := n.loadValidatedStakingScanCheckpoint(latestHeight); cp != nil {
		base = cp
		stakes = append(stakes, cp.Stakes...)
		unstakes = append(unstakes, cp.Unstakes...)
		rewards = append(rewards, cp.Rewards...)
		withdraws = append(withdraws, cp.Withdraws...)
		scanFrom = cp.LastHeight + 1
		if scanFrom > latestHeight {
			nodeLog.Info("Staking scan checkpoint covers the chain tip at height %d (%d stake, %d unstake, %d reward, %d withdraw txs); no blocks to rescan",
				cp.LastHeight, len(stakes), len(unstakes), len(rewards), len(withdraws))
		} else {
			nodeLog.Info("Staking scan checkpoint trusted at height %d (%d stake, %d unstake, %d reward, %d withdraw txs); scanning %d blocks [%d..%d]",
				cp.LastHeight, len(stakes), len(unstakes), len(rewards), len(withdraws), latestHeight-scanFrom+1, scanFrom, latestHeight)
		}
	} else {
		nodeLog.Info("No usable staking scan checkpoint; scanning %d blocks for staking transactions...", latestHeight)
	}

	scan := n.scanStakingTransactions(scanFrom, latestHeight)
	stakes = append(stakes, scan.stakes...)
	unstakes = append(unstakes, scan.unstakes...)
	rewards = append(rewards, scan.rewards...)
	withdraws = append(withdraws, scan.withdraws...)

	nodeLog.Info("Found %d stake, %d unstake, %d reward, %d withdraw transactions (read %d blocks in [%d..%d])",
		len(stakes), len(unstakes), len(rewards), len(withdraws), scan.blocksRead, scanFrom, latestHeight)

	// Replay everything in block order (genesis stakes first) — see
	// applyStakingScanResults. The old phase order (all stakes, then all
	// unstakes) diverged from live processing because an unstake is capped at
	// the stake that exists at its own block height.
	if err := n.applyStakingScanResults(stakes, unstakes, rewards, withdraws); err != nil {
		// GHSA-j5w9: the replay re-derives the execution-receipt gate for
		// every record; a record that no longer verifies against the store
		// means the checkpoint cache cannot be trusted — discard it so the
		// next pass re-derives everything from the blocks themselves.
		n.removeStakingScanCheckpoint()
		return err
	}

	// R86: persist the checkpoint only after the pipeline succeeded, so a
	// checkpoint never advertises a range the node has not fully applied.
	// GHSA-j5w9: when the scan stopped at the receipt frontier, the saved
	// checkpoint covers [1..frontier] — the fully gated, fully applied range —
	// and the tail above it is replayed by a later pass.
	n.maybeSaveStakingScanCheckpoint(base, scan)

	if scan.receiptsIncomplete {
		return fmt.Errorf("%w: scan stopped at height %d of %d",
			errStakingReceiptsPending, scan.contiguousThrough, latestHeight)
	}

	nodeLog.Info("Synced staking data, total staked: %s, contract balance: %s",
		n.stakingManager.GetTotalStaked().String(),
		n.stakingManager.GetContractBalance().String())

	return nil
}

// applyStakingScanResults replays the collected staking transactions through
// the staking manager in block order. It first re-derives the execution-
// receipt gate for every record, then resets all staking state
// (SyncFromChain with no transactions performs exactly the reset the old
// phased pipeline relied on), re-adds the genesis validators' stakes (they
// predate block 1, matching the live node's init-time injection order), and
// then replays every collected operation — stake, unstake, reward claim — in
// the order the transactions appeared in the chain: ascending block height,
// and within a block the scanner's collection order (Seq).
//
// Each operation goes through the exact function the live block-processing
// path (syncStakingFromBlock) uses — AddStakeFromTx / ProcessUnstakeFromTx /
// ProcessRewardClaimFromTx — because the sequencing is observable:
// ProcessUnstakeFromTx caps the unstake at the CURRENT stake, so applying all
// stakes before all unstakes (the pre-fix phased pipeline) let an unstake
// consume stake that did not exist at its block height, leaving rebuilt nodes
// with different stake balances and validator activity than continuously
// running nodes (GHSA-8r75-98wg-h57w).
//
// GHSA-j5w9-9p4p-64p2: every record is first re-derived through the
// execution-receipt gate (stakingRecordGate), the same rule the live mirror
// applies. This is the single choke point that keeps the rescan ledger
// identical to the live mirror: only successfully executed transactions are
// replayed, a record whose receipt reports failure is dropped, and a record
// whose receipt cannot be verified fails the rescan (fail-closed) so a stale
// or corrupted checkpoint can never mint or drop weight on its own. The gate
// filters BEFORE mergeStakingScanOps, so the (BlockHeight, Seq) ordering the
// replay relies on is computed over the gated, surviving records only.
//
// Both the full scan and the checkpoint resume path go through here, so their
// results are identical for the same transaction set, and identical to a node
// that processed the same blocks live.
func (n *Node) applyStakingScanResults(stakes, unstakes, rewards, withdraws []stakingScanRecord) error {
	stakes, err := n.filterReceiptGatedRecords(stakes, "stake")
	if err != nil {
		return err
	}
	unstakes, err = n.filterReceiptGatedRecords(unstakes, "unstake")
	if err != nil {
		return err
	}
	rewards, err = n.filterReceiptGatedRecords(rewards, "reward")
	if err != nil {
		return err
	}
	withdraws, err = n.filterReceiptGatedRecords(withdraws, "withdraw")
	if err != nil {
		return err
	}

	// Reset the staking manager: the scan rebuilds everything from the chain,
	// so stale state (a previous scan's stakes, unstake requests, reward
	// events) must not survive into the replay. SyncFromChain with no
	// transactions performs exactly this reset and nothing else.
	if err := n.stakingManager.SyncFromChain(nil); err != nil {
		return err
	}

	// Re-add genesis validators' stakes BEFORE the replay. The live node
	// injects them at init time, before any block is processed, so unstakes
	// and reward claims inside the chain must observe them here too. Stake()
	// adds to existing stakes; after the reset the map is empty, so no
	// duplication is possible. Use MinCommission (100 = 1%) to pass the
	// commission validation check, same as the live init injection.
	if n.genesis != nil {
		for _, v := range n.genesis.Validators {
			addr, addrErr := parseAddressString(v.Address)
			if addrErr != nil {
				continue
			}
			stake := parseStake(v.Stake)
			if smErr := n.stakingManager.Stake(addr, stake, 100, 0); smErr != nil {
				nodeLog.Warn("Failed to re-add genesis stake after sync: addr=%x, err=%v", addr[:8], smErr)
			}
		}
	}

	// Replay every collected operation in chain order, mirroring the live
	// per-transaction handling.
	for _, op := range mergeStakingScanOps(stakes, unstakes, rewards, withdraws) {
		rec := op.record
		tx := rec.chainTransaction()
		switch op.kind {
		case stakingScanOpStake:
			// Live path: AddStakeFromTx first; validator registration only
			// when the stake was actually applied.
			if err := n.stakingManager.AddStakeFromTx(tx.From, tx.Value, rec.BlockHeight); err != nil {
				nodeLog.Warn("failed to add stake tx at block %d: %v", rec.BlockHeight, err)
			} else {
				n.registerStakingValidatorFromRecord(rec)
			}
		case stakingScanOpUnstake:
			unstakeAmount := tx.Value
			if unstakeAmount == nil {
				unstakeAmount = big.NewInt(0)
			}
			if err := n.stakingManager.ProcessUnstakeFromTx(tx.From, unstakeAmount, rec.BlockHeight); err != nil {
				nodeLog.Warn("failed to process unstake tx: %v", err)
			} else {
				// Mirror the unstake into the consensus validator set exactly
				// as the live path does (R79-UNSTAKE-VSET).
				n.syncValidatorSetAfterUnstake(tx.From)
			}
		case stakingScanOpReward:
			if _, err := n.stakingManager.ProcessRewardClaimFromTx(tx.From, rec.BlockHeight); err != nil {
				nodeLog.Warn("failed to process reward claim tx: %v", err)
			}
		case stakingScanOpWithdraw:
			// GHSA-75m6-p68m-v953: consume the matured request exactly as the
			// live mirror does for a Status=1 withdraw receipt. A missing or
			// not-yet-mature request means this record disagrees with the
			// replay order; keep the divergence visible in the logs (the live
			// executor fails such a withdraw closed, so a valid chain never
			// reaches this branch with an invalid request).
			if _, err := n.stakingManager.CompleteUnstakeFromTx(tx.From, rec.BlockHeight); err != nil {
				nodeLog.Warn("failed to complete unstake request from withdraw tx at block %d: %v", rec.BlockHeight, err)
			}
		}
	}

	return nil
}

// registerStakingValidatorFromRecord mirrors the original scan's inline
// ValidatorManager registration for one stake transaction.
func (n *Node) registerStakingValidatorFromRecord(rec stakingScanRecord) {
	from, err := types.ParseHexAddress(rec.From)
	if err != nil {
		return
	}
	if n.validatorManager == nil {
		return
	}
	if !n.validatorManager.IsValidator(from) {
		if len(rec.PublicKey) == 0 {
			return
		}
		pubKey, pkErr := crypto.PublicKeyFromBytes(rec.PublicKey)
		if pkErr != nil {
			nodeLog.Warn("Failed to parse validator public key from stake tx at block %d: addr=%x, err=%v",
				rec.BlockHeight, from[:8], pkErr)
			return
		}
		value := rec.bigIntValue()
		commission := uint32(100) // 1% default
		if vmErr := n.validatorManager.AddValidator(from, from, pubKey, value, commission, rec.BlockHeight); vmErr != nil {
			nodeLog.Warn("Failed to add validator to ValidatorManager at block %d: addr=%x, err=%v",
				rec.BlockHeight, from[:8], vmErr)
			return
		}
		stakeStr := "0"
		if value != nil {
			stakeStr = value.String()
		}
		nodeLog.Info("🔐 Validator registered in ValidatorManager from chain sync: addr=%x, stake=%s, height=%d",
			from[:8], stakeStr, rec.BlockHeight)
	}
	info, giErr := n.validatorManager.GetValidator(from)
	if giErr != nil || info == nil || info.Active || info.ActivationPending {
		return
	}
	// First-time admission or re-stake of an inactive validator. When the
	// activation queue was enabled at this record's block epoch, schedule the
	// 4-epoch delay instead of activating immediately. The due activation is
	// applied after replay by syncQPOSValidatorsFromStaking (startup/rescan)
	// or by the per-block sweep (live).
	regEpoch, epochOK := n.stakingRecordBlockEpoch(rec.BlockHeight)
	if epochOK && n.validatorQueueEnabledAt(regEpoch) {
		activationEpoch := regEpoch + consensus.ValidatorActivationDelay
		if saErr := n.validatorManager.ScheduleActivation(from, activationEpoch); saErr != nil {
			nodeLog.Warn("Failed to schedule validator activation from chain sync: addr=%x, err=%v",
				from[:8], saErr)
		} else {
			nodeLog.Info("⏳ Validator queued for activation from chain sync: addr=%x height=%d activationEpoch=%d",
				from[:8], rec.BlockHeight, activationEpoch)
		}
		return
	}
	if !epochOK && n.validatorQueueActivationEpoch() > 0 {
		nodeLog.Warn("Staking record block %d unavailable for epoch lookup; falling back to legacy immediate activation: addr=%x",
			rec.BlockHeight, from[:8])
	}
	if saErr := n.validatorManager.ActivateStakingValidator(from); saErr != nil {
		nodeLog.Warn("Failed to activate validator from chain sync: addr=%x, err=%v",
			from[:8], saErr)
	} else {
		nodeLog.Info("✅ Validator activated in ValidatorManager from chain sync: addr=%x height=%d",
			from[:8], rec.BlockHeight)
	}
}

// filterReceiptGatedRecords re-derives the GHSA-j5w9 execution-receipt gate
// for a batch of scan records and keeps only the ones whose persisted receipt
// reports a successful execution (Status=1). Records whose receipt is missing
// or whose stored tx hash is malformed return errStakingReceiptsPending so
// the caller fails the rescan closed instead of replaying unverified input.
func (n *Node) filterReceiptGatedRecords(recs []stakingScanRecord, kind string) ([]stakingScanRecord, error) {
	kept := make([]stakingScanRecord, 0, len(recs))
	for _, rec := range recs {
		applied, ready := n.stakingRecordGate(rec.TxHash)
		if !ready {
			return nil, fmt.Errorf("%w: %s record at height %d from %s",
				errStakingReceiptsPending, kind, rec.BlockHeight, rec.From)
		}
		if !applied {
			nodeLog.Warn("Dropping %s scan record at height %d from %s: execution receipt reports failure",
				kind, rec.BlockHeight, rec.From)
			continue
		}
		kept = append(kept, rec)
	}
	return kept, nil
}

// startStakingPersistence periodically saves the staking state to a JSON file
// so that qau_stake-based staking data survives node restarts.
func (n *Node) startStakingPersistence(stakingFile string) {
	if n.stakingManager == nil {
		return
	}

	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		// R33 P3-12 FIX (2026-07-28): Add panic recovery to prevent silent
		// goroutine death on unexpected panics.
		defer func() {
			if r := recover(); r != nil {
				nodeLog.Error("panic in startStakingPersistence: %v", r)
			}
		}()

		for {
			select {
			case <-ticker.C:
				if err := n.stakingManager.SaveToFile(stakingFile); err != nil {
					nodeLog.Warn("failed to persist staking data: %v", err)
				}
			case <-n.ctx.Done():
				// Final save on shutdown
				if err := n.stakingManager.SaveToFile(stakingFile); err != nil {
					nodeLog.Warn("failed to persist staking data on shutdown: %v", err)
				}
				return
			}
		}
	}()
}

// startGovernanceHeightSync periodically pushes the node's current block
// height to the governance manager so that cleanupLoop's R14-LOW auto-expire
// branch can mark proposals that have passed EndHeight as Expired. Without
// this call, GetCurrentHeight stays at 0 and auto-expiry is silently
// skipped (backward-compatible fallback).
//
// R4-RES: same ticker pattern as startStakingPersistence (30s tick,
// ctx.Done, recover, wg.Add/Done).
func (n *Node) startGovernanceHeightSync() {
	if n.governanceManager == nil {
		return
	}

	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		defer func() {
			if r := recover(); r != nil {
				nodeLog.Error("panic in startGovernanceHeightSync: %v", r)
			}
		}()

		for {
			select {
			case <-ticker.C:
				n.governanceManager.SetCurrentHeight(n.CurrentHeight())
			case <-n.ctx.Done():
				n.governanceManager.SetCurrentHeight(n.CurrentHeight())
				return
			}
		}
	}()
}

// maxAppliedStakingBlocks bounds the R81 dedupe memory (~32 bytes per entry).
const maxAppliedStakingBlocks = 4096

// maxReceiptCacheEntries bounds the in-memory receipt gas cache (~48 bytes
// per entry including map overhead ≈ 200KB at the cap).
const maxReceiptCacheEntries = 4096

// recordReceiptGasUsed stores a receipt's gas used in the in-memory receipt
// cache, FIFO-evicting the oldest entry once the cache exceeds
// maxReceiptCacheEntries. The cache is a hot-path convenience only: the
// authoritative receipts are durable in the block store (R35-P0-09), so
// eviction loses nothing. Unbounded, the cache retained one entry per
// executed transaction for the whole process lifetime — a full replay of a
// multi-hundred-thousand-block chain accumulated hundreds of thousands of
// entries of dead weight.
func (n *Node) recordReceiptGasUsed(txHash types.Hash, gasUsed uint64) {
	n.receiptCacheMu.Lock()
	defer n.receiptCacheMu.Unlock()
	if n.receiptCache == nil {
		n.receiptCache = make(map[types.Hash]uint64)
	}
	if _, exists := n.receiptCache[txHash]; !exists {
		n.receiptCacheOrder = append(n.receiptCacheOrder, txHash)
	}
	n.receiptCache[txHash] = gasUsed
	for len(n.receiptCacheOrder) > maxReceiptCacheEntries {
		evict := n.receiptCacheOrder[0]
		n.receiptCacheOrder = n.receiptCacheOrder[1:]
		delete(n.receiptCache, evict)
	}
}

// markStakingBlockApplied records that this block's staking side effects were
// applied and reports whether it is the FIRST time. Dedupe is by block hash,
// not by height or tx hash: a reorg that replaces height H with a different
// block must be applied, while the same block arriving through a second code
// path must not.
//
// R81-STAKING-DEDUPE (2026-08-28).
func (n *Node) markStakingBlockApplied(hash types.Hash) bool {
	n.appliedStakingBlocksMu.Lock()
	defer n.appliedStakingBlocksMu.Unlock()
	if n.appliedStakingBlocks == nil {
		n.appliedStakingBlocks = make(map[types.Hash]struct{}, maxAppliedStakingBlocks)
	}
	if _, seen := n.appliedStakingBlocks[hash]; seen {
		return false
	}
	n.appliedStakingBlocks[hash] = struct{}{}
	n.appliedStakingOrder = append(n.appliedStakingOrder, hash)
	if len(n.appliedStakingOrder) > maxAppliedStakingBlocks {
		evict := n.appliedStakingOrder[0]
		n.appliedStakingOrder = n.appliedStakingOrder[1:]
		delete(n.appliedStakingBlocks, evict)
	}
	return true
}

// syncStakingFromBlock syncs staking transactions from a single block
func (n *Node) syncStakingFromBlock(blk *encoding.Block) {
	if n.stakingManager == nil || blk == nil {
		return
	}

	// R81-STAKING-DEDUPE (2026-08-28): apply each block's staking side effects
	// at most once. AddStakeFromTx / ProcessUnstakeFromTx are cumulative, so a
	// second application inflates the stake and desynchronises the validator
	// set from the other nodes.
	if !n.markStakingBlockApplied(block.ComputeBlockHash(blk.Header)) {
		return
	}

	// Log block transaction count for staking debugging
	if len(blk.Transactions) > 0 {
		stakeCount := 0
		for _, tx := range blk.Transactions {
			if tx.Type == encoding.TxTypeStake || tx.Type == encoding.TxTypeUnstake ||
				tx.Type == encoding.TxTypeWithdrawUnstake {
				stakeCount++
			}
		}
		if stakeCount > 0 {
			nodeLog.Info("syncStakingFromBlock: block %d has %d txs (%d staking type)",
				blk.Header.Height, len(blk.Transactions), stakeCount)
		}
	}

	stakingContract := economics.StakingContractAddress
	unstakeContract := economics.UnstakeContractAddress
	rewardsContract := economics.RewardsContractAddress

	// GHSA-j5w9-9p4p-64p2 FIX: receiptsPending records that this block
	// carries a staking transaction whose execution receipt is not available
	// locally (the block has not been executed on this node yet, e.g. fast
	// sync staging). The mirror fails closed for it and the R79 rescan
	// replays it once the receipts exist.
	receiptsPending := false

	for _, tx := range blk.Transactions {
		// Determine if this is a staking/unstaking/reward transaction.
		// R38-P0-02 (2026-08-01) FIX: detection is now STRICT (AND, not OR).
		// Previously the OR fallback let a tx.Type==TxTypeStake but tx.To
		// tampered elsewhere be misclassified as a stake — AddStakeFromTx
		// accounted the funds to tx.From while the executor (R37-era)
		// had already sent them to the tampered tx.To. With canonical
		// VerifyTransactionAuthorization now enforcing TxTypeStake⇒To==contract,
		// an attacker cannot craft a stake tx whose To is wrong, so the AND
		// detector is now correct. Removing the OR fallback also drops
		// the "legacy stake tx without To field" code path which the
		// executor now refuses — there should be no such legacy txs on
		// the V2 chain after the reset.
		isStake := tx.To != nil && *tx.To == stakingContract && tx.Type == encoding.TxTypeStake
		isUnstake := tx.To != nil && *tx.To == unstakeContract && tx.Type == encoding.TxTypeUnstake
		// GHSA-75m6-p68m-v953: withdraw_unstake targets the staking contract
		// (0x...1001) with an explicit type; both conditions must hold (same
		// strict AND classifier as the scanner).
		isWithdraw := tx.To != nil && *tx.To == stakingContract && tx.Type == encoding.TxTypeWithdrawUnstake
		isReward := tx.To != nil && *tx.To == rewardsContract

		// GHSA-j5w9-9p4p-64p2 FIX (execution-receipt gate): the ledger mirror
		// applies only transactions whose execution actually succeeded. A
		// failed execution (receipt Status=0) reverted its transfer while gas
		// and nonce were still consumed — mirroring its raw value would mint
		// validator weight backed by nothing. A missing receipt means this
		// node has not executed the block locally (fast-sync staging) and
		// must not guess from raw fields: skip fail-closed and let the R79
		// rescan replay the block once the receipts exist.
		//
		// P3-7 (review round 1): the gate evaluates mirror candidates only.
		// A zero-value stake is never applied by the branch below and the
		// scan never collects one, so gating it would only queue an
		// ineffective rescan. Same positive-value predicate as the scan side.
		gateStake := isStake && tx.Value != nil && tx.Value.Sign() > 0
		if gateStake || isUnstake || isWithdraw || isReward {
			txHash := tx.Hash()
			applied, ready := n.stakingReceiptGate(txHash)
			if !ready {
				receiptsPending = true
				nodeLog.Warn("staking mirror deferred: no persisted receipt for tx %x in block %d (block not executed locally yet); R79 rescan will replay it",
					txHash[:8], blk.Header.Height)
				continue
			}
			if !applied {
				nodeLog.Info("staking mirror skipped: execution failed (receipt Status=0) for tx %x in block %d",
					txHash[:8], blk.Header.Height)
				continue
			}
		}

		// Handle staking deposits
		if isStake && tx.Value != nil && tx.Value.Sign() > 0 {
			if err := n.stakingManager.AddStakeFromTx(tx.From, tx.Value, blk.Header.Height); err != nil {
				nodeLog.Error("Failed to add stake from tx: %v", err)
			} else {
				// FIX: Use stakingManager's total stake (not tx.Value) to update QPOS.
				// AddStakeFromTx adds tx.Value to the existing stake, so the total
				// may be much larger than tx.Value. Using tx.Value here would
				// overwrite the existing QPOS stake (e.g., 30,000 QAU → 32 QAU).
				totalStake := new(big.Int).Set(tx.Value)
				if stakeInfo, err := n.stakingManager.GetStake(tx.From); err == nil {
					totalStake = stakeInfo.Amount
				}

				nodeLog.Info("💰 New stake synced: from=%x, value=%s, totalStake=%s, totalChain=%s",
					tx.From[:8], tx.Value.String(), totalStake.String(), n.stakingManager.GetTotalStaked().String())

				if n.validatorQueueEnabledAt(blk.Header.Epoch) && n.validatorManager != nil {
					n.syncStakingValidatorQueued(tx, totalStake, blk.Header)
				} else {
					// Also add to QPOS validator set so the node participates in consensus
					if n.blockProducer != nil && n.blockProducer.QPOS() != nil {
						if added := n.blockProducer.QPOS().AddStakingValidator(tx.From, totalStake); added {
							nodeLog.Info("🟢 New validator added to QPOS set: addr=%x, stake=%s",
								tx.From[:8], totalStake.String())
						} else {
							nodeLog.Info("🔄 Existing validator stake updated in QPOS: addr=%x, stake=%s",
								tx.From[:8], totalStake.String())
						}
					}

					// Register validator in ValidatorManager so blocks they produce are accepted
					// by BlockValidator (which uses ValidatorLookup to check IsValidator/GetValidatorPublicKey).
					// Registration only happens when the address is not yet known to the VM: a re-stake
					// after a full unstake leaves the address in the set (as inactive), so re-registering
					// would race with the deactivation. The QPOS key-attach below is deliberately NOT
					// gated on this — see R77-KEY-ATTACH-FIX.
					if n.validatorManager != nil && !n.validatorManager.IsValidator(tx.From) && len(tx.PublicKey) > 0 {
						pubKey, pkErr := crypto.PublicKeyFromBytes(tx.PublicKey)
						if pkErr != nil {
							nodeLog.Error("Failed to parse validator public key from staking tx: addr=%x, err=%v",
								tx.From[:8], pkErr)
						} else {
							// Use self-registration (caller == addr), same as genesis validators
							commission := uint32(100) // 1% default, same as genesis validators
							if vmErr := n.validatorManager.AddValidator(tx.From, tx.From, pubKey, totalStake, commission, blk.Header.Height); vmErr != nil {
								nodeLog.Error("Failed to add validator to ValidatorManager: addr=%x, err=%v",
									tx.From[:8], vmErr)
							} else {
								nodeLog.Info("🔐 New validator registered in ValidatorManager: addr=%x, stake=%s",
									tx.From[:8], totalStake.String())
								// Activate the ValidatorManager entry to match the QPOS
								// consensus set that AddStakingValidator just updated.
								if saErr := n.validatorManager.ActivateStakingValidator(tx.From); saErr != nil {
									nodeLog.Error("Failed to activate validator: addr=%x, err=%v",
										tx.From[:8], saErr)
								} else {
									nodeLog.Info("✅ Validator activated: addr=%x", tx.From[:8])
								}
							}
						}
					}

					// A re-stake after a full unstake reactivates a validator that
					// ValidatorManager still knows as inactive. QPOS.AddStakingValidator
					// above already re-admitted it to the consensus set, so mirror
					// the activation here instead of leaving the two layers split.
					if n.validatorManager != nil && n.validatorManager.IsValidator(tx.From) {
						if info, giErr := n.validatorManager.GetValidator(tx.From); giErr == nil && info != nil && !info.Active {
							if saErr := n.validatorManager.ActivateStakingValidator(tx.From); saErr != nil {
								nodeLog.Warn("Failed to reactivate validator in ValidatorManager: addr=%x, err=%v",
									tx.From[:8], saErr)
							} else {
								nodeLog.Info("✅ Validator reactivated in ValidatorManager: addr=%x", tx.From[:8])
							}
						}
					}

					// R77-KEY-ATTACH-FIX: mirror the on-chain identity key into the QPOS validator
					// set UNCONDITIONALLY on every staking-tx application, whether the address is a
					// fresh join or a re-add after a full unstake. The original code nested this call
					// inside the !IsValidator registration guard above, so a validator that was
					// already known to the VM (a validator's own node, or one that re-staked after a
					// full unstake that only deactivated it, not removed it) got its re-added QPOS
					// entry left keyless. A keyless active validator makes every subsequent DKG
					// epoch-roster capture fail closed ("no usable Dilithium3 identity key"),
					// permanently stalling committee growth from that epoch on. AttachValidatorPublicKey
					// is idempotent and at-most-once (an existing key wins), so calling it on an
					// already-bound entry is a safe no-op.
					if len(tx.PublicKey) > 0 {
						// Audit 2026-12-15: nil guard for SyncOnlyMode nodes,
						// where blockProducer is nil (panic on every stake tx
						// with a public key).
						if qpos := n.qposForVK(); qpos != nil {
							if qpos.AttachValidatorPublicKey(tx.From, tx.PublicKey) {
								nodeLog.Info("🔏 Validator identity key attached to QPOS set: addr=%x", tx.From[:8])
							}
						}
					} else if n.validatorManager != nil && !n.validatorManager.IsValidator(tx.From) {
						nodeLog.Warn("Staking tx has no public key, cannot register validator in ValidatorManager: addr=%x",
							tx.From[:8])
					}
				}
			}
		}

		// Handle unstake requests
		if isUnstake {
			// Value in tx represents amount to unstake (0 = unstake all)
			unstakeAmount := tx.Value
			if unstakeAmount == nil {
				unstakeAmount = big.NewInt(0)
			}
			if err := n.stakingManager.ProcessUnstakeFromTx(tx.From, unstakeAmount, blk.Header.Height); err != nil {
				nodeLog.Error("Failed to process unstake from tx: %v", err)
			} else {
				nodeLog.Info("🔓 Unstake request synced: from=%x, amount=%s",
					tx.From[:8], unstakeAmount.String())
				// R79-UNSTAKE-VSET (2026-08-28) FIX: mirror the unstake into the
				// consensus validator set. The stake branch above registers the
				// address in QPOS + ValidatorManager, but there was no symmetric
				// removal here, so an address that unstaked everything stayed an
				// ACTIVE validator in the consensus set forever. Proposer election
				// is a pure function of that set, so nodes whose sets differ
				// elect different proposers for the same slot and produce
				// competing blocks.
				n.syncValidatorSetAfterUnstake(tx.From)
			}
		}

		// Handle withdraw_unstake: only a successfully executed withdraw
		// (receipt Status=1, enforced by the gate above) consumes the request.
		// GHSA-75m6-p68m-v953.
		if isWithdraw {
			if _, err := n.stakingManager.CompleteUnstakeFromTx(tx.From, blk.Header.Height); err != nil {
				nodeLog.Error("Failed to complete unstake request from withdraw tx: %v", err)
			} else {
				nodeLog.Info("Withdraw unstake synced: from=%x, block=%d",
					tx.From[:8], blk.Header.Height)
			}
		}

		// Handle reward claims
		if isReward {
			rewards, err := n.stakingManager.ProcessRewardClaimFromTx(tx.From, blk.Header.Height)
			if err != nil {
				nodeLog.Error("Failed to process reward claim from tx: %v", err)
			} else {
				nodeLog.Info("🎁 Reward claim synced: from=%x, rewards=%s",
					tx.From[:8], rewards.String())
				// In production, this would trigger a transfer of rewards to the user
				// For now, rewards are calculated and tracked
			}
		}
	}

	// GHSA-j5w9: at least one staking transaction in this block could not be
	// gated (receipt missing — the block was staged without execution). Queue
	// the R79 rescan so the deferred side effects are replayed once the state
	// rebuild has persisted the receipts. The pending flag is cleared only by
	// a COMPLETE rescan, so nothing is lost between now and then.
	// VAL-H05 activation queue: validators whose 4-epoch delay has elapsed
	// become active deterministically when this canonical block is applied on
	// every node (producers via postCommit and followers via block import).
	n.processPendingValidatorActivations(blk.Header.Epoch)

	if receiptsPending {
		n.stakingResyncPending.Store(true)
	}
}

// FirstBlockEpoch returns the epoch of block 1 (the first non-genesis block),
// caching it after the first successful read. ok is false while the chain has
// no block 1 yet.
//
// R80-COLDSTART-DEADLOCK (2026-08-28).
func (n *Node) FirstBlockEpoch() (uint64, bool) {
	if n.firstBlockEpochKnown.Load() {
		return n.firstBlockEpoch.Load(), true
	}
	if n.blockStore == nil {
		return 0, false
	}
	blk, err := n.blockStore.GetBlockByHeight(1)
	if err != nil || blk == nil {
		return 0, false
	}
	n.firstBlockEpoch.Store(blk.Header.Epoch)
	n.firstBlockEpochKnown.Store(true)
	// R88-F: mirror into QPOS so the Executive cold-start guard can apply the
	// high-genesis exemption (epochs below the first block can never have an
	// on-chain VRF accumulator; zero-hash selection is identical on every node).
	if n.blockProducer != nil {
		if qpos := n.blockProducer.QPOS(); qpos != nil {
			qpos.SetFirstBlockEpoch(blk.Header.Epoch)
		}
	}
	return blk.Header.Epoch, true
}

// IsChainTooYoungForProposerSchedule reports whether the chain cannot possibly
// contain the epoch-2 VRF accumulator that QPOS needs to build a canonical
// proposer schedule for the given slot, because the chain's first block lives
// in epoch (slotEpoch - 1) or later.
//
// R80-COLDSTART-DEADLOCK (2026-08-28): this is the narrow window where the
// cold-start guard must be relaxed. On a mature chain the accumulator exists,
// the guard stays in force, and a restarting sealer still stands down instead
// of proposing from a fallback shuffle.
func (n *Node) IsChainTooYoungForProposerSchedule(slotEpoch uint64) bool {
	first, ok := n.FirstBlockEpoch()
	if !ok {
		// No block 1 yet: genesis-only chain, which the caller already
		// exempts via its own at-genesis check.
		return true
	}
	return slotEpoch < first+2
}

// stakingSyncBehindThreshold is how many blocks a node may lag behind the
// network and still apply staking side effects block by block. Beyond it the
// node is doing a bulk catch-up, where a single full rescan at the end
// (runPendingStakingResync) is cheaper than per-block work.
const stakingSyncBehindThreshold = 64

// stakingRescanMinIntervalSeconds is the minimum spacing between staking
// rescan attempts (GHSA-j5w9 requeue rate limit). See runPendingStakingResync.
const stakingRescanMinIntervalSeconds = 15

// isFarBehindForStakingSync reports whether this node is in a bulk catch-up
// far enough behind the network that per-block staking sync should be skipped.
//
// R79-STAKING-RESYNC (2026-08-28): deliberately NOT `syncer.IsSyncing()`.
// A syncer may report "syncing" even when a node is effectively at the
// network head. Treating that transient state as a permanent reason to
// skip staking sync would prevent skipped staking transactions from ever
// being replayed, causing validator sets to diverge.
func (n *Node) isFarBehindForStakingSync() bool {
	if n.syncer == nil {
		return false
	}
	if !n.syncer.IsSyncing() {
		return false
	}
	st := n.syncer.Status()
	return st.HighestBlock > st.CurrentBlock+stakingSyncBehindThreshold
}

// blockHasStakingTx reports whether the block carries any transaction that
// mutates staking state (stake / unstake / reward claim), i.e. whether
// skipping syncStakingFromBlock for it would lose consensus-relevant state.
//
// R79-STAKING-RESYNC (2026-08-28).
func blockHasStakingTx(blk *encoding.Block) bool {
	if blk == nil {
		return false
	}
	stakingContract := economics.StakingContractAddress
	unstakeContract := economics.UnstakeContractAddress
	rewardsContract := economics.RewardsContractAddress
	for _, tx := range blk.Transactions {
		if tx == nil {
			continue
		}
		if tx.Type == encoding.TxTypeStake || tx.Type == encoding.TxTypeUnstake ||
			tx.Type == encoding.TxTypeWithdrawUnstake {
			return true
		}
		if tx.To != nil &&
			(*tx.To == stakingContract || *tx.To == unstakeContract || *tx.To == rewardsContract) {
			return true
		}
	}
	return false
}

// runPendingStakingResync replays the whole chain's staking state once, if a
// staking transaction was skipped earlier because the syncer was active.
//
// R79-STAKING-RESYNC (2026-08-28): syncStakingFromChain is idempotent by
// construction (applyStakingScanResults resets the staking manager, re-adds
// the genesis stakes, then replays every collected operation in block order),
// so running it again mid-flight is safe. It is executed in its own goroutine
// because a full rescan walks every block, and guarded by an atomic so a burst
// of blocks cannot start several rescans at once.
func (n *Node) runPendingStakingResync() {
	if !n.stakingResyncPending.Load() {
		return
	}
	if n.isFarBehindForStakingSync() {
		return
	}
	// GHSA-j5w9: rate-limit rescan attempts. A node whose receipt frontier is
	// still behind re-queues the rescan on every block; the truncated scan
	// only reads up to the frontier, but per-block retries would still churn
	// while the state rebuild catches up. One attempt per interval is plenty
	// because the frontier only advances as the rebuild commits blocks.
	if last := n.stakingResyncLastAttempt.Load(); last != 0 &&
		time.Now().Unix()-last < stakingRescanMinIntervalSeconds {
		return
	}
	if !n.stakingResyncRunning.CompareAndSwap(false, true) {
		return
	}
	n.stakingResyncLastAttempt.Store(time.Now().Unix())
	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		defer n.stakingResyncRunning.Store(false)
		defer func() {
			if r := recover(); r != nil {
				nodeLog.Error("panic in runPendingStakingResync: %v", r)
			}
		}()
		nodeLog.Info("R79: replaying staking state from chain (staking txs were skipped during sync)")
		if err := n.syncStakingFromChain(); err != nil {
			nodeLog.Warn("R79: staking rescan failed, keeping it queued: %v", err)
			return
		}
		n.reconcileQPOSStakePenalties()
		n.syncQPOSValidatorsFromStaking()
		n.stakingResyncPending.Store(false)
		nodeLog.Info("R79: staking state replayed, total staked=%s", n.stakingManager.GetTotalStaked().String())
	}()
}

// syncValidatorSetAfterUnstake mirrors an applied unstake transaction into the
// consensus validator set (QPOS) and the ValidatorManager.
//
// R79-UNSTAKE-VSET (2026-08-28): proposer election reads the QPOS
// ValidatorSet, so that set MUST be a deterministic function of applied
// blocks on every node. The stake branch of syncStakingFromBlock registers
// new stakers (AddStakingValidator + ValidatorManager.AddValidator), but
// unstakes were only applied to the economics StakingManager. A validator
// that unstaked its whole balance therefore kept producing blocks on the
// node that had registered it, while nodes that never registered it elected
// somebody else for the same slot -> two blocks per slot -> permanent fork.
//
// Behavior:
//   - remaining stake == 0 (or the stake record is gone): remove the address
//     from the QPOS set and deactivate it in ValidatorManager.
//   - remaining stake  > 0: update the weight in both places, because
//     election is stake-weighted.
func (n *Node) syncValidatorSetAfterUnstake(addr types.Address) {
	if n.stakingManager == nil {
		return
	}

	remaining := big.NewInt(0)
	if info, err := n.stakingManager.GetStake(addr); err == nil && info != nil && info.Amount != nil {
		remaining = new(big.Int).Set(info.Amount)
	}

	var qpos *consensus.QPOS
	if n.blockProducer != nil {
		qpos = n.blockProducer.QPOS()
	}

	// GHSA-6g7f-ww4j-xvr3: a positive remainder below MinStakeAmount is dust
	// and must be treated exactly like a full unstake. Leaving it in QPOS or
	// ValidatorManager as Active would let count-based finality and bridge
	// quorums be stalled indefinitely by near-zero-stake validators.
	minStake := big.NewInt(0)
	if cfg := n.stakingManager.GetConfig(); cfg != nil && cfg.MinStakeAmount != nil {
		minStake = cfg.MinStakeAmount
	}
	belowMin := remaining.Sign() <= 0 || (minStake.Sign() > 0 && remaining.Cmp(minStake) < 0)
	if belowMin {
		if qpos != nil && qpos.RemoveStakingValidator(addr) {
			nodeLog.Info("🔻 Validator removed from QPOS set after dust/full unstake: addr=%x remaining=%s", addr[:8], remaining.String())
		}
		if n.validatorManager != nil && n.validatorManager.IsValidator(addr) {
			if n.validatorManager.CancelPendingActivation(addr) {
				nodeLog.Info("🔻 Queued validator activation cancelled after dust/full unstake: addr=%x remaining=%s", addr[:8], remaining.String())
			}
			if err := n.validatorManager.SetActive(addr, addr, false); err != nil {
				nodeLog.Warn("Failed to deactivate validator after dust/full unstake: addr=%x, err=%v", addr[:8], err)
			} else {
				nodeLog.Info("🔻 Validator deactivated in ValidatorManager after dust/full unstake: addr=%x remaining=%s", addr[:8], remaining.String())
			}
		}
		return
	}

	// A queued validator is not yet in the QPOS consensus set. A partial
	// unstake while it waits only reduces the staking ledger balance; the
	// activation sweep reads that balance when the queue delay elapses.
	if n.validatorManager != nil && n.validatorManager.IsValidator(addr) {
		if info, giErr := n.validatorManager.GetValidator(addr); giErr == nil && info != nil && info.ActivationPending {
			nodeLog.Info("⏳ Queued validator partial unstake recorded; QPOS update deferred until activation: addr=%x remaining=%s",
				addr[:8], remaining.String())
			return
		}
	}

	if qpos != nil {
		qpos.AddStakingValidator(addr, remaining)
	}
	if n.validatorManager != nil && n.validatorManager.IsValidator(addr) {
		if err := n.validatorManager.UpdateStake(addr, addr, remaining); err != nil {
			nodeLog.Warn("Failed to update validator stake after partial unstake: addr=%x, err=%v", addr[:8], err)
		}
	}
	nodeLog.Info("🔻 Validator stake reduced after unstake: addr=%x, remaining=%s", addr[:8], remaining.String())
}

// syncQPOSValidatorsFromStaking syncs all active stakers from stakingManager
// into the QPOS validator set. This is called at startup (after blockProducer
// is initialized) to ensure the consensus layer knows about all staked validators.
// It also ensures validators already in ValidatorManager are synced to QPOS.
func (n *Node) syncQPOSValidatorsFromStaking() {
	if n.stakingManager == nil || n.blockProducer == nil || n.blockProducer.QPOS() == nil {
		return
	}

	validators := n.stakingManager.GetActiveValidators()
	if len(validators) == 0 {
		return
	}

	// GHSA-6g7f-ww4j-xvr3: never hydrate below-minimum dust stakes into QPOS
	// (legacy corrupt state or stale snapshots must not regain Active status).
	minStake := big.NewInt(0)
	if cfg := n.stakingManager.GetConfig(); cfg != nil && cfg.MinStakeAmount != nil {
		minStake = cfg.MinStakeAmount
	}

	qpos := n.blockProducer.QPOS()

	// Apply queued activations that became due while the node was offline (or
	// during a chain rescan) before hydrating QPOS, so the consensus set
	// matches what a continuously running node holds at the same head.
	if n.validatorQueueActivationEpoch() > 0 && n.blockStore != nil {
		headEpoch := uint64(0)
		if latest, hErr := n.blockStore.GetLatestHeight(); hErr == nil && latest > 0 {
			if blk, bErr := n.blockStore.GetBlockByHeight(latest); bErr == nil && blk != nil && blk.Header != nil {
				headEpoch = blk.Header.Epoch
			}
		}
		if activated := n.activateDueQueuedValidators(headEpoch); len(activated) > 0 {
			nodeLog.Info("⏳ Applied %d queued validator activation(s) due at head epoch %d during QPOS hydration",
				len(activated), headEpoch)
		}
	}

	queueMode := n.validatorQueueActivationEpoch() > 0 && n.validatorManager != nil
	if queueMode {
		legacyStakers := make(map[types.Address]*big.Int)
		queueAddrs := make([]types.Address, 0)
		queueEpochs := make(map[types.Address]uint64)
		for addr, stake := range validators {
			if minStake.Sign() > 0 && stake.Cmp(minStake) < 0 {
				nodeLog.Warn("Skipping below-minimum staking validator while hydrating QPOS: addr=%x stake=%s", addr[:8], stake.String())
				continue
			}
			if info, giErr := n.validatorManager.GetValidator(addr); giErr == nil && info != nil {
				if info.ActivationPending {
					nodeLog.Info("⏳ Skipping queued-pending validator while hydrating QPOS: addr=%x activationEpoch=%d",
						addr[:8], info.ActivationEpoch)
					continue
				}
				if info.Active && info.ActivationEpoch > 0 {
					queueAddrs = append(queueAddrs, addr)
					queueEpochs[addr] = info.ActivationEpoch
					continue
				}
			}
			legacyStakers[addr] = stake
		}
		// Legacy/genesis validators first (address-sorted, existing rule), then
		// queued validators in (ActivationEpoch, address) order — identical to
		// the order live activation appended them to the QPOS ValidatorSet.
		for _, addr := range sortedStakerAddrs(legacyStakers) {
			qpos.AddStakingValidator(addr, legacyStakers[addr])
		}
		for _, addr := range sortedQueueActivatedAddrs(queueAddrs, queueEpochs) {
			qpos.AddStakingValidator(addr, validators[addr])
		}
		nodeLog.Info("🔄 Synced %d staking validators to QPOS consensus set (%d legacy, %d queued-activated)",
			len(legacyStakers)+len(queueAddrs), len(legacyStakers), len(queueAddrs))
	} else {
		// R87-VSET-ORDER: sort by address before appending. GetActiveValidators()
		// returns a map; iterating it directly made the insertion order of staked
		// validators depend on Go map layout, which differs per process start. The
		// ValidatorSet assigns consensus indices by insertion order and epoch
		// rewards credit rewards[idx] to validators[idx], so two nodes restarting
		// with different layouts would credit the same census indices to different
		// addresses — permanent state-root divergence (same class as R87-M4).
		for _, addr := range sortedStakerAddrs(validators) {
			if minStake.Sign() > 0 && validators[addr].Cmp(minStake) < 0 {
				nodeLog.Warn("Skipping below-minimum staking validator while hydrating QPOS: addr=%x stake=%s", addr[:8], validators[addr].String())
				continue
			}
			qpos.AddStakingValidator(addr, validators[addr])
		}
		nodeLog.Info("🔄 Synced %d staking validators to QPOS consensus set", len(validators))
	}

	// Also ensure all validators in Validator Manager are in QPOS (e.g., genesis validators
	// that may not have gone through the staking sync path)
	// FIX: Skip validators already in stakingManager to avoid overwriting their stake
	// with validatorManager's genesis stake (which may be 0). stakingManager takes priority.
	if n.validatorManager != nil {
		vmValidators := n.validatorManager.GetAllValidators()
		// R87-VSET-ORDER: GetAllValidators() is built by map iteration — sort it
		// too, same rationale as above.
		sort.Slice(vmValidators, func(i, j int) bool {
			return bytesLess(vmValidators[i].Address[:], vmValidators[j].Address[:])
		})
		for _, v := range vmValidators {
			if v.Active {
				if minStake.Sign() > 0 && v.Stake.Cmp(minStake) < 0 {
					nodeLog.Warn("Skipping below-minimum ValidatorManager entry while hydrating QPOS: addr=%x stake=%s", v.Address[:8], v.Stake.String())
					continue
				}
				if _, exists := validators[v.Address]; !exists {
					qpos.AddStakingValidator(v.Address, v.Stake)
				}
			}
		}
	}
}

// initBridgeValidatorNetwork injects a ValidatorNetwork (M-of-N threshold
// arbitration) into the bridge, using the current QPOS/ValidatorManager
// validator set.
//
// P0-2 BRDG-03 FIX (2026-07-13): initBridge (called in initP3Features before
// startServices) could not inject vn because blockProducer was nil. This
// method runs after startServices creates blockProducer and syncs validators.
//
// When vn is set, ProcessMessage enforces M-of-N quorum before executing
// cross-chain messages (audit HIGH-08). When trustedValidatorKeys are set,
// SubmitMessage rejects messages signed with untrusted keys (audit BRDG-01).
//
// Both injections are fail-closed: if no validators with public keys are
// found, vn is NOT injected (ProcessMessage skips quorum check) and
// trustedValidatorKeys stays empty (SubmitMessage rejects all messages).
//
// BRDG-FIX (2026-07-16): returns an error if the header verifier
// cannot be fully configured on mainnet (propagated from
// initBridgeHeaderVerifier). The caller in startServices MUST propagate
// this error to abort node startup.
func (n *Node) initBridgeValidatorNetwork() error {
	if n.bridge == nil {
		return nil
	}
	qb, ok := n.bridge.(*bridge.QuantumBridge)
	if !ok {
		return nil
	}

	// Get validator set with public keys populated.
	// validatorManager.GetValidatorSet() fills PublicKeyBytes from v.PublicKey.
	// QPOS.GetValidatorSet() may have empty PublicKeyBytes for staking-added
	// validators, so validatorManager is the authoritative source.
	if n.validatorManager == nil {
		nodeLog.Warn("Bridge vn injection skipped: validatorManager is nil")
		return nil
	}

	vmVS, err := n.validatorManager.GetValidatorSet()
	if err != nil {
		nodeLog.Warn("Bridge vn injection skipped: %v", err)
		return nil
	}
	if vmVS == nil || vmVS.ValidatorCount() == 0 {
		nodeLog.Warn("Bridge vn injection skipped: no validators in validatorManager")
		return nil
	}

	// Collect active validators with non-empty public keys.
	type valEntry struct {
		addr   types.Address
		pubKey []byte
		stake  *big.Int
	}
	var entries []valEntry
	for _, v := range vmVS.Validators() {
		if !v.Active || len(v.PublicKeyBytes) == 0 {
			continue
		}
		entries = append(entries, valEntry{
			addr:   v.Address,
			pubKey: append([]byte(nil), v.PublicKeyBytes...),
			stake:  new(big.Int).Set(v.Stake),
		})
	}
	if len(entries) == 0 {
		nodeLog.Warn("Bridge vn injection skipped: no active validators with public keys")
		return nil
	}

	// Compute BFT threshold: ceil(2/3 * N) = (2*N + 2) / 3.
	// For N=1: threshold=1 (dev mode), N=3: threshold=2, N=4: threshold=3.
	validatorCount := len(entries)
	threshold := (2*validatorCount + 2) / 3
	if threshold < 1 {
		threshold = 1
	}

	// Create ValidatorNetwork with a real Dilithium3 signature verifier.
	// R8-OBS-2 (2026-07-18): NewValidatorNetwork now returns an error
	// instead of panicking when the verifier is nil. The verifier here
	// is always non-nil (NewQuantumSignatureVerifier), so the error path
	// is defensive only.
	verifier := bridge.NewQuantumSignatureVerifier()
	vn, err := bridge.NewValidatorNetwork(threshold, n.bridgeRelayer, verifier, "")
	if err != nil {
		return fmt.Errorf("bridge: failed to create validator network: %w", err)
	}

	// Inject validators directly into the ValidatorSet (bypassing the
	// governance-caller check, which is for runtime governance operations,
	// not for startup bootstrap from on-chain state).
	vs := vn.GetValidatorSet()
	for _, e := range entries {
		bv := &bridge.BridgeValidator{
			Address:   e.addr,
			PublicKey: e.pubKey,
			Stake:     e.stake,
			Active:    true,
		}
		if err := vs.AddValidator(bv); err != nil {
			nodeLog.Warn("Bridge vn: failed to add validator %s: %v", e.addr.ToHexAddress(), err)
		}
	}

	// Inject vn into the bridge (enables ProcessMessage quorum check).
	qb.SetValidatorNetwork(vn)

	// P0-1 BRDG-01 FIX (2026-07-13): Also inject trusted validator keys
	// (was missing from initBridge, causing SubmitMessage to fail-closed
	// with "no trusted validator keys configured").
	trustedKeys := make([][]byte, 0, len(entries))
	for _, e := range entries {
		trustedKeys = append(trustedKeys, e.pubKey)
	}
	qb.SetTrustedValidatorKeys(trustedKeys)

	// Start the ValidatorNetwork (heartbeat goroutine).
	if err := vn.Start(n.ctx); err != nil {
		nodeLog.Warn("Bridge ValidatorNetwork start failed: %v", err)
	}

	nodeLog.Info("Bridge ValidatorNetwork injected: %d validators, threshold=%d (BFT 2/3+)",
		validatorCount, threshold)

	// P0-4 FIX (2026-07-13): Inject trusted public keys into adapters so
	// VerifyMessage can validate message signatures. Without this, all
	// cross-chain messages fail with "no trusted key configured".
	// Keys come from config file (bridge.validatorPublicKeyHex/relayerPublicKeyHex)
	// or env vars (QAU_BRIDGE_VALIDATOR_PUBKEY/QAU_BRIDGE_RELAYER_PUBKEY).
	n.injectBridgeTrustedKeys(qb)

	// P1-5 (2026-07-14): Inject SPV header verifier for reorg detection.
	// Must run after Initialize() (adapters registered) and after
	// n.headerSyncer is created (initLightClient). Enables cross-chain
	// message rejection when the source block was reorged away.
	// BRDG-FIX (2026-07-16): returns error on mainnet if verifier
	// is not fully configured (fail-closed at startup).
	if err := n.initBridgeHeaderVerifier(qb); err != nil {
		return err
	}
	return nil
}

// initBridgeHeaderVerifier creates and injects the SPV header verifier into
// the bridge's chain adapters.
//
// P1-5 (2026-07-14): Stage 2 of SPV header verification (BRDG-04/HIGH-12/
// HIGH-15). The verifier provides two forms of reorg protection:
//
//   - Quantaureum side: uses n.headerSyncer (lightclient.HeaderSyncer) to
//     look up the block at msg.BlockNumber in the local block store and
//     compare its hash to msg.BlockHash. A mismatch indicates the source
//     block was reorged away.
//   - External-chain side: uses a SyncCommitteeVerifier to verify Dilithium3
//     sync committee signatures on QAU-format headers fetched from the
//     external chain's RPC node. This does not verify Ethereum's BLS12-381
//     SyncAggregate; Ethereum consensus needs a dedicated BLS verifier.
//
// Nil-safe design: when n.headerSyncer is nil (light client not enabled),
// Quantaureum header verification is skipped. When the sync committee
// verifier has no committee configured, external-chain header verification
// is skipped for pre-sync-committee blocks and fails-closed for blocks that
// carry sync committee signatures.
//
// R2-15: the verifier is injected but deliberately left without a committee
// because the node has no external-chain committee feed. Until one is wired,
// external-chain headers get reorg detection only (their block hash is still
// compared against msg.BlockHash).
//
// BRDG-FIX (2026-07-16): On mainnet, strict mode is enabled and the
// verifier MUST be configured (IsEnabled && HasQuantaureumLookup &&
// HasExternalChainSyncCommittee). If not, returns an error to prevent node
// startup (fail-closed). This eliminates the fail-open path where an
// unconfigured verifier silently accepts cross-chain messages.
//
// R3-02: a non-nil sync committee verifier with an empty committee cannot
// verify signatures. Mainnet therefore checks
// IsExternalChainSyncCommitteeReady and, when false, logs an explicit
// degraded-mode warning instead of claiming that signature verification is
// active. The header hash/reorg check remains enabled.
//
// R4-02 (2026-10-21): that warning was not enough. The node always injects a
// committee-less verifier (there is no external-chain committee feed), so mainnet
// startup could never reach the signature path while strict mode still reported
// "configured". Degraded mainnet operation is now fail-closed: the node refuses
// to start unless a committee is actually loaded or the operator accepts
// hash-only verification via QAU_ALLOW_DEGRADED_BRIDGE_HEADER_VERIFICATION=1.
func (n *Node) initBridgeHeaderVerifier(qb *bridge.QuantumBridge) error {
	verifier := bridge.NewBridgeHeaderVerifier()

	// Inject Quantaureum header lookup for reorg detection.
	// n.headerSyncer is created in initLightClient() and satisfies the
	// bridge.HeaderLookup interface via GetHeaderByHeight.
	if n.headerSyncer != nil {
		verifier.SetQuantaureumHeaderLookup(n.headerSyncer)
		nodeLog.Info("Bridge header verifier: Quantaureum header lookup injected (reorg detection enabled)")
	} else {
		nodeLog.Warn("Bridge header verifier: Quantaureum header lookup not available (light client not enabled) — reorg detection disabled")
	}

	// Create and inject the external-chain sync committee verifier (QAU
	// format, Dilithium3). No committee is populated: the local QAU committee
	// is not the external chain's committee, and Ethereum BLS12-381 is not
	// supported by this verifier. External-chain headers therefore get reorg
	// detection only until a real committee feed (or BLS verifier) is wired.
	syncCommittee := lightclient.NewSyncCommitteeVerifier()
	n.bridgeSyncCommittee = syncCommittee
	verifier.SetExternalChainSyncCommittee(syncCommittee)
	nodeLog.Warn("Bridge header verifier: external-chain sync committee verifier injected without a committee feed — sync committee signature checks are INACTIVE; external-chain headers only get hash/reorg verification")

	// BRDG-FIX (2026-07-16): On mainnet, enable strict mode and
	// assert the verifier is fully configured. This is the production
	// hard guard: if the header verifier is not fully configured on
	// mainnet, the node refuses to start. Silently allowing an
	// unconfigured verifier would let an attacker suppress syncer
	// initialization to bypass SPV reorg detection entirely.
	if n.config.NetworkID == MainnetNetworkID {
		verifier.SetStrictMode(true)
		if !verifier.IsEnabled() {
			return fmt.Errorf("bridge header verifier not enabled on mainnet (networkId=%d): "+
				"both Quantaureum lookup and external-chain sync committee are nil (BRDG-)", n.config.NetworkID)
		}
		if !verifier.HasQuantaureumLookup() {
			return fmt.Errorf("bridge header verifier missing Quantaureum lookup on mainnet (networkId=%d): "+
				"light client/headerSyncer not initialized — reorg detection required (BRDG-)", n.config.NetworkID)
		}
		if !verifier.HasExternalChainSyncCommittee() {
			return fmt.Errorf("bridge header verifier missing external-chain sync committee on mainnet (networkId=%d): "+
				"sync committee verifier not injected (BRDG-)", n.config.NetworkID)
		}
		committeeReady := verifier.IsExternalChainSyncCommitteeReady()
		if err := checkBridgeHeaderVerificationPolicy(n.config.NetworkID, committeeReady,
			os.Getenv("QAU_ALLOW_DEGRADED_BRIDGE_HEADER_VERIFICATION")); err != nil {
			nodeLog.Error("Bridge header verifier refuses to start: %v", err)
			return err
		}
		if !committeeReady {
			nodeLog.Warn("Bridge header verifier: external-chain sync committee has no members on mainnet (networkId=%d): "+
				"external-chain headers are verified for block-hash/reorg only — sync committee signature verification is NOT active. "+
				"Running in explicitly accepted degraded mode (R3-02/R4-02).", n.config.NetworkID)
		} else {
			nodeLog.Info("Bridge header verifier: strict mode ENABLED on mainnet (external-chain signatures verified, fail-closed for nil syncers)")
		}
	}

	// Inject the verifier into all registered adapters.
	n.bridgeHeaderVerifier = verifier
	injected := qb.InjectHeaderVerifier(verifier)
	nodeLog.Info("Bridge header verifier injected into %d adapters", injected)
	return nil
}

// RefreshBridgeValidators updates the bridge's ValidatorNetwork and trusted
// validator key set from the current QPOS validator set.
//
// P1-6 FIX (2026-07-14): At epoch boundaries, the QPOS validator set may
// change (new validators added, validators jailed/removed, stake updated).
// This method propagates those changes to the bridge arbitration network
// so that:
//   - New validators can participate in bridge message signing
//   - Jailed/removed validators are deactivated in the bridge ValidatorSet
//   - trustedValidatorKeys reflects the current consensus set
//
// This method is called from processEpochBoundary in block_producer.go.
// It is safe to call when the bridge is disabled (no-op).
//
// VOXY-F4 FIX (2026-12-12): the early-return paths below are FAIL-SAFE but
// no longer silent. When the QPOS validator-set query fails or yields no
// active validators, the bridge trust set is RETAINED from the last
// successful sync (never reset on a query error — that could drop
// legitimate validators from arbitration mid-epoch), but the failure is
// recorded: ERROR-level audit log + the consecutive-failure counter
// (qau_bridge_validator_refresh_failures gauge). A successful refresh
// resets the counter.
func (n *Node) RefreshBridgeValidators() {
	if n.bridge == nil {
		return
	}
	qb, ok := n.bridge.(*bridge.QuantumBridge)
	if !ok {
		return
	}
	refreshGuard := newBridgeRefreshGuard(qb.Metrics())
	if n.validatorManager == nil {
		refreshGuard.recordFailure("validator manager is nil")
		return
	}

	vmVS, err := n.validatorManager.GetValidatorSet()
	if err != nil {
		refreshGuard.recordFailure(fmt.Sprintf("validator set query failed: %v", err))
		return
	}
	if vmVS == nil || vmVS.ValidatorCount() == 0 {
		refreshGuard.recordFailure("validator set is nil or empty")
		return
	}

	// Collect active validators with non-empty public keys.
	var entries []*bridge.BridgeValidator
	for _, v := range vmVS.Validators() {
		if !v.Active || len(v.PublicKeyBytes) == 0 {
			continue
		}
		entries = append(entries, &bridge.BridgeValidator{
			Address:   v.Address,
			PublicKey: append([]byte(nil), v.PublicKeyBytes...),
			Stake:     new(big.Int).Set(v.Stake),
			Active:    true,
		})
	}
	if len(entries) == 0 {
		refreshGuard.recordFailure("no active validators with public keys")
		return
	}

	// Compute BFT threshold: ceil(2/3 * N) = (2*N + 2) / 3.
	threshold := (2*len(entries) + 2) / 3
	if threshold < 1 {
		threshold = 1
	}

	result := qb.RefreshValidatorSet(entries, threshold)
	if result.Added > 0 || result.Updated > 0 || result.Deactivated > 0 {
		nodeLog.Info("Bridge validator set refreshed: added=%d updated=%d deactivated=%d threshold=%d",
			result.Added, result.Updated, result.Deactivated, result.Threshold)
	}
	// VOXY-F4: a completed refresh resets the consecutive-failure counter
	// (SyncFromQPOS result is best-effort; reaching this point means the
	// QPOS set was queried and translated successfully).
	refreshGuard.recordSuccess()
}

// injectBridgeTrustedKeys decodes hex-encoded trusted public keys from config
// or environment variables and injects them into the bridge's chain adapters.
//
// P0-4 FIX (2026-07-13): adapter.VerifyMessage requires a trusted public key
// to verify incoming cross-chain message signatures. Without injection, all
// messages are rejected with "no trusted key configured".
//
// Key sources (priority: env var > config file):
//   - QAU_BRIDGE_VALIDATOR_PUBKEY / bridge.validatorPublicKeyHex → Quantaureum adapter
//   - QAU_BRIDGE_RELAYER_PUBKEY / bridge.relayerPublicKeyHex → Ethereum/external adapter
//
// When no key is configured, injection is silently skipped (adapter remains
// in "no trusted key" state, VerifyMessage will reject all messages).
// This is fail-closed: operators must explicitly configure keys to enable
// cross-chain message verification.
func (n *Node) injectBridgeTrustedKeys(qb *bridge.QuantumBridge) {
	// Resolve validator public key (env var overrides config).
	validatorHex := n.config.Bridge.ValidatorPublicKeyHex
	if envVal := os.Getenv("QAU_BRIDGE_VALIDATOR_PUBKEY"); envVal != "" {
		validatorHex = envVal
	}

	// Resolve relayer public key (env var overrides config).
	relayerHex := n.config.Bridge.RelayerPublicKeyHex
	if envVal := os.Getenv("QAU_BRIDGE_RELAYER_PUBKEY"); envVal != "" {
		relayerHex = envVal
	}

	var validatorBytes, relayerBytes []byte
	var err error

	if validatorHex != "" {
		validatorBytes, err = hex.DecodeString(strings.TrimPrefix(validatorHex, "0x"))
		if err != nil {
			nodeLog.Warn("Bridge trusted key injection skipped: invalid validatorPublicKeyHex: %v", err)
		}
	}
	if relayerHex != "" {
		relayerBytes, err = hex.DecodeString(strings.TrimPrefix(relayerHex, "0x"))
		if err != nil {
			nodeLog.Warn("Bridge trusted key injection skipped: invalid relayerPublicKeyHex: %v", err)
		}
	}

	if len(validatorBytes) == 0 && len(relayerBytes) == 0 {
		nodeLog.Warn("Bridge trusted keys not configured — adapter VerifyMessage will reject all messages. " +
			"Set bridge.validatorPublicKeyHex/relayerPublicKeyHex in config or QAU_BRIDGE_VALIDATOR_PUBKEY/RELAYER_PUBKEY env var.")
		return
	}

	injected, errs := qb.InjectTrustedPublicKeys(validatorBytes, relayerBytes, "node/initBridge")
	for _, e := range errs {
		nodeLog.Warn("Bridge trusted key injection error: %v", e)
	}
	if injected > 0 {
		nodeLog.Info("Bridge trusted keys injected into %d adapter(s)", injected)
	}
}

// initBridgeGovernance sets the governance address on all chain adapters and
// registers the standard bridge event signatures.
//
// P1-3 + P1-4 FIX (2026-07-13): adapters fail-closed by default — without a
// governance address, SetBootstrapMode/RegisterEventSignature/SetRelayerKeys
// all reject. Without registered event signatures, WatchEvents rejects ALL
// cross-chain events. This method performs the startup bootstrap sequence:
//
//  1. SetGovernanceAddress(govAddr, caller=initializerAddr)
//  2. SetBootstrapMode(true,  caller=govAddr)
//  3. RegisterEventSignature(standardSigs, caller=govAddr)
//  4. SetBootstrapMode(false, caller=govAddr) — fail-closed again
//
// Configuration (env var overrides config file):
//   - QAU_BRIDGE_GOVERNANCE_ADDRESS / bridge.governanceAddress
//   - QAU_BRIDGE_INITIALIZER_ADDRESS / bridge.initializerAddress (already in cfg)
//
// When governance address is not configured, this method is a no-op (adapters
// remain in fail-closed state — bridge can still send messages but cannot
// receive/verify events until governance is configured).
func (n *Node) initBridgeGovernance(qb *bridge.QuantumBridge) {
	govAddr := n.config.Bridge.GovernanceAddress
	if envGov := os.Getenv("QAU_BRIDGE_GOVERNANCE_ADDRESS"); envGov != "" {
		govAddr = envGov
	}
	if govAddr == "" {
		nodeLog.Warn("Bridge governance address not configured — event signatures will not be registered. " +
			"Set bridge.governanceAddress in config or QAU_BRIDGE_GOVERNANCE_ADDRESS env var.")
		return
	}
	initializer := n.bridgeConfig.InitializerAddress
	if initializer == "" {
		nodeLog.Warn("Bridge initializer address not configured — cannot set governance address. " +
			"Set bridge.initializerAddress in config or QAU_BRIDGE_INITIALIZER_ADDRESS env var.")
		return
	}

	// Step 1: Set governance address (caller = initializer for first-time setup).
	injected, errs := qb.SetGovernanceAddressOnAdapters(govAddr, initializer)
	for _, e := range errs {
		nodeLog.Warn("Bridge governance address set error: %v", e)
	}
	if injected > 0 {
		nodeLog.Info("Bridge governance address set on %d adapter(s)", injected)
	}

	// Step 2: Enable bootstrap mode (caller = governance address).
	_, errs = qb.SetBootstrapModeOnAdapters(true, govAddr)
	for _, e := range errs {
		nodeLog.Warn("Bridge bootstrap mode enable error: %v", e)
	}

	// Step 3: Register standard event signatures (caller = governance address).
	sigHashes := bridge.StandardBridgeEventSignatures()
	injected, errs = qb.RegisterEventSignaturesOnAdapters(sigHashes, govAddr)
	for _, e := range errs {
		nodeLog.Warn("Bridge event signature registration error: %v", e)
	}
	if injected > 0 {
		nodeLog.Info("Bridge event signatures registered on %d adapter(s) (%d signatures each)",
			injected, len(sigHashes))
	}

	// Step 4: Disable bootstrap mode — fail-closed (only registered sigs accepted).
	injected, errs = qb.SetBootstrapModeOnAdapters(false, govAddr)
	for _, e := range errs {
		nodeLog.Warn("Bridge bootstrap mode disable error: %v", e)
	}
	if injected > 0 {
		nodeLog.Info("Bridge bootstrap mode disabled — event signature allowlist is now enforced")
	}
}

// ministryWorksAdapter adapts consensus.MinistryWorks to the
// bridge.MinistryWorksRecorder interface. P1-T7 (2026-07-14).
// MinistryWorks methods require a system caller for authorization —
// the adapter supplies the voting system caller automatically.
type ministryWorksAdapter struct {
	mw     *consensus.MinistryWorks
	caller types.Address
}

func (a *ministryWorksAdapter) RegisterBridge(name string, remoteChainID uint64, relayerCount int, totalLocked string) (uint64, error) {
	if a.mw == nil {
		return 0, fmt.Errorf("MinistryWorks not available")
	}
	info, err := a.mw.RegisterBridge(a.caller, name, remoteChainID, relayerCount, totalLocked)
	if err != nil {
		return 0, err
	}
	return info.ID, nil
}

func (a *ministryWorksAdapter) RecordCrossChainTx(bridgeID uint64, sourceTxHash types.Hash, amount string) (uint64, error) {
	if a.mw == nil {
		return 0, fmt.Errorf("MinistryWorks not available")
	}
	tx, err := a.mw.RecordCrossChainTx(a.caller, bridgeID, sourceTxHash, amount)
	if err != nil {
		return 0, err
	}
	return tx.ID, nil
}

// injectBridgeMinistryWorks wires MinistryWorks into the bridge for
// governance tracking of cross-chain operations.
// P1-T7 (2026-07-14): Called after MinistryRegistry is created and after
// the bridge is initialized. Since the bridge was already initialized
// (registerWithMinistry was a no-op because ministryWorks was nil), this
// method sets the recorder and manually triggers bridge registration.
func (n *Node) injectBridgeMinistryWorks(qb *bridge.QuantumBridge) {
	if n.ministryRegistry == nil || n.ministryRegistry.Works() == nil {
		return
	}
	adapter := &ministryWorksAdapter{
		mw:     n.ministryRegistry.Works(),
		caller: consensus.GetVotingSystemCaller(),
	}
	qb.SetMinistryWorks(adapter)
	// Manually trigger bridge registration since Initialize() already ran
	// (and was a no-op because ministryWorks was nil at that time).
	qb.RegisterWithMinistry()
	nodeLog.Info("MinistryWorks injected into bridge for cross-chain governance tracking")
}

// startBridgeAPI creates and starts the standalone BridgeAPI HTTP server.
//
// P1-1 FIX (2026-07-13): The bridge package includes a full HTTP API with 7
// endpoints (status, message, messages, lock, locks, relay, validators) plus
// API Key authentication and Slowloris protection. Without calling Start(),
// these endpoints are completely unavailable — users can only access the 3
// read-only RPC methods via the node's JSON-RPC port.
//
// This method is called from startServices() AFTER initBridgeValidatorNetwork(),
// because BridgeAPI requires the ValidatorNetwork for the /validators and
// /status endpoints.
//
// Configuration (env var overrides config file):
//   - QAU_BRIDGE_API_ADDR / bridge.bridgeApiAddr (e.g. "127.0.0.1:8547")
//   - QAU_BRIDGE_API_KEY / bridge.bridgeApiKey
//
// When BridgeAPIAddr is empty, the HTTP API is disabled (no-op).
func (n *Node) startBridgeAPI() {
	if n.bridge == nil {
		return
	}
	qb, ok := n.bridge.(*bridge.QuantumBridge)
	if !ok {
		return
	}

	apiAddr := n.config.Bridge.BridgeAPIAddr
	if envAddr := os.Getenv("QAU_BRIDGE_API_ADDR"); envAddr != "" {
		apiAddr = envAddr
	}
	apiKey := n.config.Bridge.BridgeAPIKey
	if envKey := os.Getenv("QAU_BRIDGE_API_KEY"); envKey != "" {
		apiKey = envKey
	}
	if apiAddr == "" {
		return // HTTP API disabled
	}
	if apiKey == "" {
		nodeLog.Warn("BridgeAPI addr configured (%s) but no API key set — refusing to start without authentication. "+
			"Set bridge.bridgeApiKey in config or QAU_BRIDGE_API_KEY env var.", apiAddr)
		return
	}

	vn := qb.GetValidatorNetwork()
	n.bridgeAPI = bridge.NewBridgeAPI(qb, n.bridgeRelayer, n.assetLockManager, vn, apiKey)
	trustedProxies := append([]string(nil), n.config.BridgeTrustedProxies...)
	if env := strings.TrimSpace(os.Getenv("QAU_BRIDGE_TRUSTED_PROXIES")); env != "" {
		trustedProxies = trustedProxies[:0]
		for _, entry := range strings.Split(env, ",") {
			if entry = strings.TrimSpace(entry); entry != "" {
				trustedProxies = append(trustedProxies, entry)
			}
		}
	}
	if len(trustedProxies) > 0 {
		n.bridgeAPI.SetTrustedProxies(trustedProxies)
	}
	if err := n.bridgeAPI.Start(apiAddr); err != nil {
		nodeLog.Warn("BridgeAPI start failed on %s: %v", apiAddr, err)
		n.bridgeAPI = nil
		return
	}
	nodeLog.Info("BridgeAPI listening on %s (7 endpoints, API key auth)", apiAddr)
}

// startServices starts background services.
// BRDG-FIX (2026-07-16): returns an error if a critical service
// (e.g., bridge header verifier on mainnet) cannot be initialized —
// the node MUST refuse to start instead of silently running in a
// fail-open configuration.
// shouldStartProducingBlocks reports whether this node must run the block
// production loop: a production sealer, i.e. validator enabled AND
// blockProducer enabled AND not sync-only. DevMode has its own branch.
//
// R94-RPCNODE-VERIFIER (2026-08-30): extracted from startServices so the
// producer-creation decision table is unit-testable without booting a Node.
func shouldStartProducingBlocks(devMode, validatorEnabled, blockProducer, syncOnlyMode bool) bool {
	return !devMode && validatorEnabled && blockProducer && !syncOnlyMode
}

// shouldCreateElectionVerifierProducer reports whether a BlockProducer must be
// constructed WITHOUT starting its production loop, purely so that QPOS and the
// validator set get initialized and wireElectionVerifier can install a
// core.ElectionVerifier on the block validator.
//
// R94-RPCNODE-VERIFIER (2026-08-30): this used to additionally require
// validatorEnabled, which silently excluded pure RPC / observer nodes
// (validatorEnabled=false, blockProducer=false). For those, n.blockProducer
// stayed nil, wireElectionVerifier no-opped, and the block validator ran with a
// nil election verifier. That is survivable ONLY while the validator is in
// syncingMode, where core/block_validator.go degrades a nil verifier to
// "skip + WARN" (R38-P1-08 conservative path). The moment initial sync finished
// and SetSyncingMode(false) ran, ValidateBlock hit its fail-closed
// `else if !devMode` branch and rejected every block with
// "election verifier not configured — proposer election verification REQUIRED
// in production". The rejection happens before ProcessBlock, so an
// observer that reaches this state cannot repair itself after initial sync.
//
// Dropping the validatorEnabled requirement makes the "6 validators + 1 public
// RPC entry point" architecture actually implementable. Semantics stay correct
// because wireElectionVerifier classifies such a node as a non-sealer and calls
// SetTrustCanonicalProposer(true) (R58-ELEC-TRUST): it follows the canonical
// chain's ProposerAddr instead of re-deriving the VRF schedule, exactly like
// geth's post-merge execution layer. Block signatures are still verified.
//
// SyncOnlyMode remains excluded: such a node has no authoritative genesis until
// it syncs one (node.go initGenesis leaves genesisBlock nil), so QPOS cannot be
// initialized here. Deployments that need a verifying observer must run with
// syncOnlyMode=false and a local genesis.json.
func shouldCreateElectionVerifierProducer(devMode, validatorEnabled, blockProducer, syncOnlyMode bool) bool {
	if devMode || syncOnlyMode {
		return false
	}
	// Anything that is not a producing sealer still needs the verifier.
	return !shouldStartProducingBlocks(devMode, validatorEnabled, blockProducer, syncOnlyMode)
}

// truncateFragmentedChain repairs a fragmented block store by deleting the
// orphaned blocks above continuousTip (R53), unless doing so would reach into
// this node's finalized history (R30, 2026-10-30).
//
// Fragmentation means the store reports blocks above a ParentHash gap: those
// orphans make the VRF rebuild cover the wrong range and the proposer election
// diverge, so they have to go. They must NOT go when the deletion would reach at
// or below the finality floor, though: the checkpoint restored from disk before
// this point would then describe a block that no longer exists, and every later
// rollback would be refused against a floor the store can no longer satisfy.
// A store fragmented below finality is beyond automatic repair, so the
// truncation is refused, production is stopped, and an operator has to re-sync
// from a finality-compatible snapshot.
//
// Returns the number of deleted blocks (0 when refused), whether the truncation
// was left undone, and the store error if any.
//
// R30 F22 (2026-10-30) FIX (auditor finding W1): the guard asks about the block
// that SURVIVES (continuousTip), which is by definition readable here, and it
// separates "this would delete finalized history" (stop producing, operator must
// re-sync) from "the surviving tip's slot cannot be established" (leave the
// store alone, but do not claim a finality violation). Folding the two together
// meant a store whose height index had holes — a main cause of fragmentation —
// was permanently declared broken and the R53 self-repair never ran again.
func (n *Node) truncateFragmentedChain(continuousTip, latestHeight uint64) (truncated int, refused bool, err error) {
	if n.blockStore == nil || continuousTip >= latestHeight {
		return 0, false, nil
	}
	nodeLog.Warn("R53 FIX: fragmented chain detected (continuousTip=%d < latestHeight=%d), truncating orphans",
		continuousTip, latestHeight)
	truncFrom := continuousTip + 1
	if continuousTip == 0 {
		truncFrom = 1
	}
	if n.syncer != nil {
		touchesFinality, checkpointSlot, proven := n.syncer.rollbackTouchesFinality(truncFrom)
		if touchesFinality && proven {
			nodeLog.Error("R53 FIX: refusing to truncate the fragmented chain from height %d: the surviving block at height %d sits below the finalized checkpoint (slot %d), so the repair would delete finalized blocks. Keeping the store as-is; re-sync from a finality-compatible snapshot instead.",
				truncFrom, continuousTip, checkpointSlot)
			n.markStateTrustBroken(fmt.Sprintf(
				"fragmented chain store reaches into finalized history (truncate from height %d, surviving block height %d, finalized checkpoint slot %d)",
				truncFrom, continuousTip, checkpointSlot))
			return 0, true, nil
		}
		if touchesFinality {
			// Not proven: nothing is known to be finalized, so trust is kept, but
			// the truncation cannot be proven safe either. Leave the store and let
			// the next pass retry once the height index is readable again.
			nodeLog.Error("R53 FIX: cannot establish the slot of the surviving block at height %d, so truncating from height %d cannot be checked against the finalized checkpoint (slot %d); leaving the fragmented store untouched and keeping production state as-is",
				continuousTip, truncFrom, checkpointSlot)
			return 0, true, nil
		}
	}
	truncated, err = n.blockStore.DeleteBlocksFromHeight(truncFrom)
	if err != nil {
		nodeLog.Error("R53 FIX: failed to truncate fragmented chain: %v (will attempt VRF rebuild on available data)", err)
		return truncated, false, err
	}
	nodeLog.Info("R53 FIX: truncated %d orphaned blocks above continuousTip=%d", truncated, continuousTip)
	return truncated, false, nil
}

// persistedVerifyDecision is the outcome of the R45-STATE-PERSIST-FIX
// restart check: whether a state loaded from persistent storage may be
// trusted up to the continuous tip without a replay.
type persistedVerifyDecision int

const (
	// persistedVerifyRootMatch: the persisted root reproduces the tip
	// header's StateRoot — the same trust IsStateReady's zero-height
	// shortcut uses; no replay needed.
	persistedVerifyRootMatch persistedVerifyDecision = iota
	// persistedVerifySelfModeTrust: roots disagree but the operator has
	// declared header roots untrusted (replayTrustMode=self) and the
	// persisted state covers the full tip — trust the execution state.
	persistedVerifySelfModeTrust
	// persistedVerifyDeferredRebuild: no proof either way — leave the
	// state unverified and let rebuildState own the repair.
	persistedVerifyDeferredRebuild
	// persistedVerifyNoTipBlock: the continuous tip cannot be loaded —
	// nothing to verify against; defer to rebuildState.
	persistedVerifyNoTipBlock
)

// decidePersistedStateVerify maps the restart-time facts to one of the four
// outcomes above. tipLoaded=false means the tip block is unavailable; in
// that case the roots are not consulted (tipRoot is a placeholder).
func decidePersistedStateVerify(computedRoot, tipRoot types.Hash, tipLoaded bool, replayTrustMode string, lastCommittedHeight, tipHeight uint64) persistedVerifyDecision {
	if !tipLoaded {
		return persistedVerifyNoTipBlock
	}
	if computedRoot == tipRoot {
		return persistedVerifyRootMatch
	}
	if replayTrustMode == "self" && lastCommittedHeight == tipHeight {
		return persistedVerifySelfModeTrust
	}
	return persistedVerifyDeferredRebuild
}

func (n *Node) startServices() error {
	// Start block producer in dev mode (unless sync-only mode is enabled)
	if n.config.DevMode && !n.config.SyncOnlyMode {
		interval := time.Duration(n.config.BlockInterval) * time.Second
		if interval == 0 {
			interval = 12 * time.Second // Default 12 second block time
		}
		n.blockProducer = NewBlockProducer(n, interval)
		if err := n.blockProducer.ValidatorKeyLoadError(); err != nil {
			return fmt.Errorf("refusing to start block production: %w", err)
		}
		if err := n.wireTSSDistributed(); err != nil {
			return err
		}
		n.blockProducer.Start()
	}

	// Start block producer in production mode if validator is enabled and blockProducer is true
	nodeLog.Info("Production mode check: DevMode=%v, ValidatorEnabled=%v, BlockProducer=%v, SyncOnlyMode=%v",
		n.config.DevMode, n.config.ValidatorEnabled, n.config.BlockProducer, n.config.SyncOnlyMode)
	if shouldStartProducingBlocks(n.config.DevMode, n.config.ValidatorEnabled, n.config.BlockProducer, n.config.SyncOnlyMode) {
		interval := time.Duration(n.config.BlockInterval) * time.Second
		if interval == 0 {
			// audit-fix R3-M2: default must match consensus.SlotDuration (12s)
			// to avoid slot number divergence between BlockProducer and QPOS.
			interval = consensus.SlotDuration
		}
		nodeLog.Info("Starting validator block producer with %v interval", interval)
		n.blockProducer = NewBlockProducer(n, interval)
		if err := n.blockProducer.ValidatorKeyLoadError(); err != nil {
			return fmt.Errorf("refusing to start block production: %w", err)
		}
		if err := n.wireTSSDistributed(); err != nil {
			return err
		}
		n.blockProducer.Start()
	} else if shouldCreateElectionVerifierProducer(n.config.DevMode, n.config.ValidatorEnabled, n.config.BlockProducer, n.config.SyncOnlyMode) {
		// Create BlockProducer for election verification only — do NOT start
		// the production loop. This initializes QPOS and the validator set so
		// wireElectionVerifier can install an ElectionVerifier, letting the
		// node validate incoming blocks without producing any.
		//
		// R94-RPCNODE-VERIFIER (2026-08-30): this branch now also covers pure
		// RPC / observer nodes (validatorEnabled=false). See
		// shouldCreateElectionVerifierProducer for why omitting them prevents
		// block validation once initial sync ends.
		interval := time.Duration(n.config.BlockInterval) * time.Second
		if interval == 0 {
			interval = consensus.SlotDuration
		}
		nodeLog.Info("Creating BlockProducer for election verification only (validatorEnabled=%v, blockProducer=%v — production loop NOT started)",
			n.config.ValidatorEnabled, n.config.BlockProducer)
		n.blockProducer = NewBlockProducer(n, interval)
		if err := n.wireTSSDistributed(); err != nil {
			return err
		}
		// Do NOT call Start() — only needed for election verifier initialization
	}

	// Link QPOS to syncer so applyBlockInternal can replicate epoch reward
	// application. initSyncer runs before blockProducer is created, so SetQPOS
	// must be called here after blockProducer initialization.
	if n.blockProducer != nil && n.syncer != nil {
		if qpos := n.blockProducer.QPOS(); qpos != nil {
			n.syncer.SetQPOS(qpos)
			nodeLog.Info("Syncer QPOS linked for epoch reward replication")
		}
	}

	// R131: restore the validator session-key registry (snapshot → chain replay).
	n.loadVKSnapshots()

	// R53 FIX (2026-08-06): Detect and truncate fragmented chain data.
	//
	// Fragmented storage can report a latest height far above its continuous
	// tip:
	// Previous fork rollbacks leave behind orphan numberPrefix mappings for
	// heights above the continuous tip. findContinuousTipLocked stops at the
	// first ParentHash gap, so it returns a much smaller height than
	// GetLatestHeight. The R52 VRF rebuild then only covers [1, continuousTip],
	// leaving the remaining VRF outputs permanently lost -> proposer election
	// diverges -> chain fork.
	//
	// R33 NOTE (2026-10-31, round-13 review; updated 2026-11-01 round 16):
	// since R32c the startup continuity scan verifies parent linkage only
	// for the LAST continuityParentWindow (64) heights — deep linkage damage
	// older than that window no longer lowers the returned tip here, so this
	// repair fires for number-index gaps and RECENT linkage damage. DEEP
	// damage (only creatable by pre-2026-08-17 write rules, long since
	// repaired on every live store by earlier restarts) is now detected
	// post-boot by startDeepIntegrityCheck, which FAILS CLOSED (production
	// stops, operator rebuilds) instead of auto-truncating a running node;
	// fork recovery remains the sync-time surface.
	//
	// Fix: Before VRF rebuild, if continuousTip < latestHeight, truncate the
	// orphaned blocks above continuousTip so the chain is consistent and VRF
	// rebuild covers the full range. This is the in-memory equivalent of what
	// "reset chain data" was doing manually, but surgical and automatic.
	if n.blockStore != nil {
		if latestHeight, err := n.blockStore.GetLatestHeight(); err == nil && latestHeight > 0 {
			continuousTip := n.blockStore.FindContinuousTip()
			if continuousTip < latestHeight {
				_, _, _ = n.truncateFragmentedChain(continuousTip, latestHeight)
			}
		}
	}

	// R52 FIX (2026-08-06): Rebuild VRF accumulator from blockStore on restart.
	//
	// ROOT CAUSE of recurring restart-time chain forks:
	// epochVRFAccumulator is pure in-memory state (consensus/block.go:561
	// initializes it as an empty map, never persisted). On restart,
	// NewBlockProducer creates a fresh QPOS with an empty
	// epochVRFAccumulator. blockInsertLoop only processes blocks from
	// [currentHeight+1, ...] (syncer.go:318 sets startHeight=currentHeight),
	// so [1, currentHeight] VRF outputs are permanently lost.
	// ApplyBlockHeader (qpos_proposer.go:590-604) deliberately does NOT
	// accumulate VRF (to avoid double-XOR with blockInsertLoop on the live
	// path), so rebuildState cannot fix this either.
	//
	// Consequence: the shuffle seed (qpos_proposer.go:473) depends on
	// epochVRFAccumulator[epoch-2]. With missing VRF outputs, the seed is
	// wrong -> proposer election diverges from main chain -> chain fork.
	// Resetting chain data "fixes" it only because it forces a full re-sync
	// from genesis (which rebuilds VRF via blockInsertLoop), but the next
	// restart reproduces the fork. This is why "reset is not a solution".
	//
	// Fix: Replay all canonical blocks [1, currentHeight] and accumulate
	// their VRF outputs BEFORE blockInsertLoop starts. Safe because:
	// 1. blockInsertLoop hasn't started yet (no double-accumulation risk)
	// 2. syncer only requests [currentHeight+1, ...] blocks (no overlap)
	// 3. AccumulateVRFOutput uses XOR (commutative, order-independent)
	// 4. QPOS is freshly created (empty accumulator, no stale state)
	// R53: now runs AFTER truncation, so continuousTip == latestHeight.
	if n.blockProducer != nil && n.blockStore != nil {
		if qpos := n.blockProducer.QPOS(); qpos != nil {
			// R58-VRF-PERSIST (2026-08-18): register the persistence callback
			// FIRST so both the R52 replay below and the live block-import
			// path (SetEpochVRFAccumulator) durably record the on-chain
			// accumulator. This is the geth-equivalent guarantee that the
			// proposer entropy is a deterministic, recoverable function of the
			// canonical chain — a restart can never boot with an empty
			// accumulator even if the replay below is skipped or interrupted.
			//
			// The callback is only ever invoked under qpos's internal lock
			// (SetEpochVRFAccumulator holds q.mu), so the debounce state below
			// needs no extra synchronization.
			//
			// R108-VRF-REPLAY-BATCH (2026-09-25): the debounce only collapses
			// REPEATED (epoch, value) pairs, and every block inside an epoch
			// carries a distinct running accumulator — so during the R52 replay
			// it never fires and each of the O(chain height) blocks cost its own
			// fsync, all of it on the synchronous startup path before the P2P
			// listener is bound. On a slow-disk host that stall never finished
			// (peers stayed 0). The replay therefore suppresses this callback and
			// accumulates into an in-memory map flushed in one batch transaction;
			// the live block-import path keeps the per-epoch debounced write.
			var lastPersistEpoch uint64
			var lastPersistAcc types.Hash
			var replayingVRF atomic.Bool
			qpos.SetVRFPersistCallback(func(epoch uint64, acc types.Hash) {
				if n.blockStore == nil || replayingVRF.Load() {
					return
				}
				if epoch == lastPersistEpoch && acc == lastPersistAcc {
					return
				}
				lastPersistEpoch, lastPersistAcc = epoch, acc
				if err := n.blockStore.PutVRFAccumulator(epoch, acc); err != nil {
					nodeLog.Error("R58-VRF-PERSIST: failed to persist epoch %d accumulator: %v", epoch, err)
				}
			})

			// R58-VRF-PERSIST: recover the last known accumulator checkpoint
			// from the block store. R88-C (2026-08-30): the persisted entries are
			// held back and CALIBRATED against the block store AFTER the R52
			// replay below — they are no longer bulk-loaded. Root cause: a
			// persisted checkpoint is a snapshot of the previous session's
			// in-memory map, whose value for an epoch is the LAST per-block
			// assignment of that session. If the previous session ended on a
			// fork that R53 later truncated, or the checkpoint predates a reorg,
			// the persisted value for an epoch may point at a block that is no
			// longer in the store at all — loading it verbatim poisons
			// acc[epoch] with fork-local entropy and diverges the proposer
			// shuffle (the R88 fork class). Calibration rule (below):
			//   - epoch ≤ the replayed tip → the replay already assigned the
			//     authoritative value; the persisted entry is DISCARDED.
			//   - epoch > the replayed tip AND blocks of that epoch survive in
			//     the store → the LAST surviving block's header value wins.
			//   - epoch > the replayed tip with NO surviving blocks → the
			//     persisted entry is DISCARDED (fail-closed: cold-start guard
			// R45 is safer than un-verifiable fork-local entropy).
			persistedAccs, persistedErr := n.blockStore.LoadVRFAccumulators()
			loadedFromPersisted := false // R111-VRF-FASTBOOT: set when the checkpoint is proven fresh
			if persistedErr != nil {
				nodeLog.Warn("R58-VRF-PERSIST: failed to load persisted VRF accumulators: %v (R52 replay will rebuild)", persistedErr)
			}

			if latestHeight, err := n.blockStore.GetLatestHeight(); err == nil && latestHeight > 0 {
				continuousTip := latestHeight
				if tip := n.blockStore.FindContinuousTip(); tip < continuousTip {
					continuousTip = tip
				}
				// R111-VRF-FASTBOOT (2026-10-17): restore from the persisted
				// accumulator checkpoint instead of replaying every block from
				// height 1 when the checkpoint provably matches the canonical
				// chain. The R52 replay is O(chain height) single-block reads;
				// on a host whose blocks.db exceeds RAM (2-core/11G validators
				// with a ~20G store) a cold-cache replay grinds for hours at
				// disk speed BEFORE the P2P listener binds, so the node appears
				// wedged with peers=0 and the chain stalls on every restart.
				//
				// Safety proof sketch (mirrors the R88-C calibration that
				// already guards this data): the persisted map was written by
				// the previous session from THIS store's canonical headers.
				// It can only be stale when the store was subsequently
				// reorganized (R53 truncation) or is newer than the persisted
				// tip. Both are detected with ONE header read each: the tip
				// block's own accumulator must equal the persisted value for
				// its epoch (a fork-truncated store fails this: R53 truncation
				// replaced that epoch's surviving tip with a block carrying a
				// different accumulator), and the tip epoch must be covered by
				// the persisted set (a store grown past the persisted session
				// fails this and the replay legitimately resumes for the tail).
				// On any mismatch we fall back to the full R52 replay — this
				// path only ever skips work, never invents state.
				if persistedErr == nil && len(persistedAccs) > 0 && n.blockStore != nil {
					if tipBlk, tErr := n.blockStore.GetBlockByHeight(continuousTip); tErr == nil && tipBlk != nil && tipBlk.Header != nil {
						tipEpoch := tipBlk.Header.Epoch
						tipAcc := tipBlk.Header.VRFAccumulator
						if persistedAcc, ok := persistedAccs[tipEpoch]; ok && persistedAcc == tipAcc {
							// R112-FASTBOOT-BATCH (2026-12-20): suppress the
							// per-epoch persist callback while bulk-restoring
							// the checkpoint. SetEpochVRFAccumulator fires
							// SetVRFPersistCallback synchronously under qpos's
							// lock, and every callback ran its own bolt Update
							// + fdatasync — one disk commit per epoch. On a
							// 34GB store (~23k epochs) that is 25-40 minutes
							// of silent single-queue grinding on the
							// synchronous startup path before the P2P listener
							// binds, so the node looks wedged with peers=0.
							// These values were JUST loaded from the store, so
							// re-persisting them verbatim is pure waste; the
							// in-memory assignment is all this path needs.
							replayingVRF.Store(true)
							for e, acc := range persistedAccs {
								if e <= tipEpoch {
									qpos.SetEpochVRFAccumulator(e, acc)
								}
							}
							replayingVRF.Store(false)
							if cleared := qpos.ClearColdStartEpochs(); cleared > 0 {
								nodeLog.Info("FIX: cleared %d stale QPOS cold-start epoch flags after R52 rebuild (chain tip=%d)", cleared, continuousTip)
							}
							nodeLog.Info("R111-VRF-FASTBOOT: restored %d epoch accumulator(s) from persisted checkpoint (tip=%d epoch=%d) — skipped %d-block replay", len(persistedAccs), continuousTip, tipEpoch, continuousTip)
							loadedFromPersisted = true
						}
					}
				}
				if !loadedFromPersisted {
					count := 0
					var lastEpoch uint64
					var lastAcc types.Hash
					// R108-VRF-REPLAY-BATCH: buffer what the replay observes and
					// persist it in a single transaction afterwards (see the callback
					// comment above). Later blocks of an epoch overwrite earlier ones,
					// so the map ends up holding the last on-chain value per epoch —
					// exactly what the per-block callback used to write.
					replayAccs := make(map[uint64]types.Hash)
					replayingVRF.Store(true)
					for h := uint64(1); h <= continuousTip; h++ {
						blk, err := n.blockStore.GetBlockByHeight(h)
						if err != nil || blk == nil {
							nodeLog.Warn("R52 FIX: failed to load block at height %d for VRF rebuild: %v", h, err)
							break
						}
						// R54-ACC (2026-08-07): Rebuild the per-epoch accumulator from
						// the ON-CHAIN header value (deterministic across nodes), not
						// by re-XOR-ing VRF outputs (path-asymmetric → fork).
						qpos.SetEpochVRFAccumulator(blk.Header.Epoch, blk.Header.VRFAccumulator)
						replayAccs[blk.Header.Epoch] = blk.Header.VRFAccumulator
						if blk.Header.Epoch >= lastEpoch {
							lastEpoch = blk.Header.Epoch
							lastAcc = blk.Header.VRFAccumulator
						}
						count++
					}
					replayingVRF.Store(false)
					if err := n.blockStore.PutVRFAccumulatorsBatch(replayAccs); err != nil {
						nodeLog.Error("R108-VRF-REPLAY-BATCH: failed to persist %d replayed epoch accumulator(s): %v", len(replayAccs), err)
					}
					nodeLog.Info("R52 FIX: Rebuilt VRF accumulator from %d canonical blocks (height 1..%d, lastOnChainEpoch=%d)", count, continuousTip, lastEpoch)

					// R45-WARMUP-REVERT-FIX (2026-08-12): The earlier
					// R45-FUTURE-EPOCH-WARMUP-EXPAND-FIX pre-loaded
					// epochVRFAccumulator for epochs [lastEpoch-2 .. lastEpoch+5]
					// with the chain-tip accumulator as a placeholder. This was
					// MEANT to suppress QPOS cold-start fallbacks during sealer
					// restart, but in practice the placeholder accumulator is
					// not the value that the canonical chain uses for those future
					// epochs: the canonical accumulator is the running XOR of
					// blocks produced above the local tip. For gaps above the tip,
					// a placeholder can elect a proposer different from the
					// canonical-chain ProposerAddr, causing valid incoming blocks
					// to be rejected as ordinary proposer mismatches.
					//
					// The fix is the OPPOSITE of the warmup: do NOT pre-load
					// accumulators for future epochs. Leave them empty. When
					// the syncer imports a new block whose epoch srcEpoch is
					// not in the map, GetProposerForSlot falls back via the
					// R45-PoA-FIX cold-start path (commitProcessingLoop),
					// marking coldStartEpochs[epoch] = {} and returning an
					// epoch-zero-accumulator shuffle to the caller. ValidateBlock
					// (block_validator.go:1317-1323) catches
					// ErrProposerScheduleNotReady explicitly and TRUSTS the
					// canonical proposer for that block instead of rejecting.
					// As the syncer applies block headers (calling
					// SetEpochVRFAccumulator for those future epochs from the
					// authoritative block), the placeholder-shuffle cache
					// is invalidated, coldStartEpochs is cleared, and the
					// schedule catches up to canonical reality.
					//
					// We intentionally keep lastEpoch/lastAcc populated above
					// (no-op uses) so a future, more-accurate warmup strategy
					// can compute it, but we DO NOT write it into qpos for any
					// epoch > lastEpoch. That preserves correctness.
					_ = lastAcc

					// R88-C (2026-08-30): calibrate the R58 persisted checkpoints
					// against the block store — see the long comment at the R58 load
					// above. The replay just assigned authoritative values for every
					// epoch ≤ lastEpoch; for entries beyond that we verify the epoch
					// still has surviving blocks and use the LAST surviving block's
					// header value, else discard (fail-closed).
					if persistedErr == nil && len(persistedAccs) > 0 {
						kept, calibrated, discarded := calibratePersistedVRFAccumulators(
							qpos, n.blockStore, persistedAccs, lastEpoch, continuousTip, latestHeight)
						nodeLog.Info("R58-VRF-PERSIST: calibrated %d persisted VRF accumulator checkpoint(s) against the block store (kept=%d calibrated=%d discarded=%d, replayTipEpoch=%d)",
							len(persistedAccs), kept, calibrated, discarded, lastEpoch)
					}

					// R45-COLDSTART-CLEAR-FIX (2026-08-12): The R52 rebuild above
					// populated q.epochVRFAccumulator for every canonical epoch
					// visible in blockStore [1, continuousTip]. Each
					// SetEpochVRFAccumulator call also cleared coldStartEpochs for
					// epoch+1 and epoch+2, but it did NOT clear coldStartEpochs for
					// the last epoch itself — and crucially, it did NOT scorch the
					// map of any epoch for which we never even called
					// GetProposerForSlot during the rebuild (the rebuild only
					// touches headers, never askes QPOS for shuffles).
					//
					// A stale cold-start flag can survive a restart through the
					// last-session-state replay even when the corresponding VRF
					// accumulator has since been loaded from a block header. The
					// producer would then refuse to propose indefinitely.
					//
					// Fix: clear coldStartEpochs entirely after R52 rebuild. Every
					// epoch with a populated accumulator is now safe to compute
					// the shuffle deterministically from the on-chain header
					// (SetEpochVRFAccumulator → shuffle cache invalidation already
					// ran). Epochs older than those covered by the rebuild are
					// unreachable (chain can only advance past the current tip),
					// and any future epoch depends on the accumulators we just
					// loaded. QPOSProposerForSlot will re-mark a cold-start epoch
					// only if, going forward, it actually has a missing
					// accumulator for a fresh future epoch — which is the
					// legitimate fail-closed path.
					if cleared := qpos.ClearColdStartEpochs(); cleared > 0 {
						nodeLog.Info("FIX: cleared %d stale QPOS cold-start epoch flags after R52 rebuild (chain tip=%d)", cleared, continuousTip)
					}
				} // R111-VRF-FASTBOOT: end of !loadedFromPersisted (full R52 replay) branch

				// R45-STATE-PERSIST-FIX (2026-08-12): On restart when state was
				// loaded from persistent storage (stateAlreadyPersisted=true),
				// replayBlocksToRestoreState is intentionally skipped (line 702-708)
				// to avoid double-applying transactions. The side effect is that
				// syncer.rebuildState (the only other caller that sets
				// stateVerifiedHeight > 0 via line 3257) is also bypassed — so
				// Syncer.stateVerifiedHeight stays at 0 forever, IsStateReady()
				// returns false, and the BlockProducer loops indefinitely on
				// "Sync done but state not verified yet (verified=0)" instead
				// of producing new blocks. Any sealer that restarts with
				// persisted state can reach this condition.
				//
				// Fix: when we have a continuous tip in the blockStore AND the
				// persisted stateDB root matches the stored block's StateRoot,
				// mark state as verified up to that tip. This is the same trust
				// assumption as IsStateReady's `currentHeight == 0` shortcut
				// (syncer.go:2242): if the local chain is byte-identical to the
				// canonical header (stateRoot match), no replay is needed.
				if n.syncer != nil && n.stateDB != nil {
					tipBlk, tipErr := n.blockStore.GetBlockByHeight(continuousTip)
					tipLoaded := tipErr == nil && tipBlk != nil
					var tipRoot types.Hash
					if tipLoaded {
						tipRoot = tipBlk.Header.StateRoot
					}
					computed := n.stateDB.Root()
					// R45-STATE-PERSIST-FIX (2026-08-12) decision matrix, extracted
					// to decidePersistedStateVerify for testability (todo #19).
					// R45 self-mode extension (2026-12-19): the committed-height
					// guard inside the self branch is fail-closed — a state left
					// behind by a mid-replay restart has lastCommittedHeight below
					// the tip and is never trusted.
					switch decidePersistedStateVerify(computed, tipRoot, tipLoaded, n.config.ReplayTrustMode, n.stateDB.LastCommittedHeight(), continuousTip) {
					case persistedVerifyRootMatch:
						n.syncer.MarkStateVerified(continuousTip)
						nodeLog.Info("FIX: marked persisted state as verified at height %d (stateRoot match=%x)",
							continuousTip, computed[:8])
					case persistedVerifySelfModeTrust:
						nodeLog.Warn("FIX: persisted stateRoot %x != tip block %d stateRoot %x — replayTrustMode=self: operator-declared untrusted header roots; trusting the persisted execution state (lastCommittedHeight=%d)",
							computed[:8], continuousTip, tipRoot[:8], n.stateDB.LastCommittedHeight())
						n.syncer.MarkStateVerified(continuousTip)
					case persistedVerifyDeferredRebuild:
						nodeLog.Warn("FIX: persisted stateRoot %x != tip block %d stateRoot %x — NOT marking verified; rebuildState will run on first incoming block",
							computed[:8], continuousTip, tipRoot[:8])
					default:
						nodeLog.Warn("FIX: could not load tip block %d to verify stateRoot (err=%v) — deferring to rebuildState", continuousTip, tipErr)
					}
				}
			}
		}
	}

	// Sync staking validators to QPOS validator set (must happen after block producer init)
	if n.blockProducer != nil && n.stakingManager != nil {
		// EPOCH-PENALTY-ATOMICITY: hydrate persisted stake penalties before the
		// base staking stakes are installed; AddStakingValidator subtracts the
		// recorded penalty from each base stake update.
		n.reconcileQPOSStakePenalties()
		n.syncQPOSValidatorsFromStaking()
	}

	// P1-2 (2026-07-14): Start ShardBlockProducer if sharding is enabled.
	// Must run after blockProducer init (for validator key + QPOS) and
	// after initSharding (for shardManager). Non-fatal if it fails.
	if n.shardManager != nil && n.blockProducer != nil && n.p2pHost != nil {
		interval := time.Duration(consensus.ShardBlockInterval) * time.Second
		n.shardProducer = NewShardBlockProducer(n, interval)
		if err := n.shardProducer.Start(); err != nil {
			nodeLog.Warn("ShardBlockProducer start failed (non-fatal): %v", err)
		}
	}

	// P0-2 BRDG-03 FIX (2026-07-13): Inject ValidatorNetwork into bridge.
	// Must run after syncQPOSValidatorsFromStaking so the validator set is
	// populated. initBridge (called earlier in initP3Features) created the
	// bridge but could not inject vn because blockProducer was nil then.
	// BRDG-FIX (2026-07-16): returns error if header verifier cannot
	// be fully configured on mainnet — abort startup (fail-closed).
	if err := n.initBridgeValidatorNetwork(); err != nil {
		return err
	}

	// P1-1 FIX (2026-07-13): Start the BridgeAPI HTTP server (if configured).
	// Must run AFTER initBridgeValidatorNetwork because BridgeAPI requires
	// the ValidatorNetwork for /validators and /status endpoints.
	n.startBridgeAPI()

	// Wire ConsensusStakeUpdater so qau_stake RPC propagates to QPOS ValidatorSet.
	// Must happen after blockProducer init (needs QPOS instance).
	if n.blockProducer != nil && n.blockProducer.QPOS() != nil && n.api != nil {
		n.api.SetConsensusStakeUpdater(&consensusStakeUpdaterAdapter{
			vm:   n.validatorManager,
			qpos: n.blockProducer.QPOS(),
		})
		nodeLog.Info("ConsensusStakeUpdater wired (VM + QPOS)")
	}

	// Register Stardust API (qau_stardust_* finality/chambers/ministry queries)
	// and Builder API (qau_builder_* MEV bid submission). These depend on the
	// QPOS engine and the MEV auction, which are only created inside
	// NewBlockProducer (called above in startServices). initRPC runs BEFORE
	// startServices, so n.blockProducer is nil there and these handlers cannot
	// be wired in initRPC. RegisterHandler is mutex-protected (server.go), so
	// registering here is safe even though the RPC server (started in initRPC)
	// may already be serving; requests to these methods before this point simply
	// return "method not found". On non-validator nodes blockProducer stays nil
	// and these consensus/MEV endpoints are intentionally not exposed.
	if n.rpcServer != nil && n.blockProducer != nil {
		if qpos := n.blockProducer.QPOS(); qpos != nil {
			// P1-T1 (2026-07-14): Create the MinistryRegistry singleton once
			// and inject it into StardustAPI. This ensures GetMinistryStatus
			// reads from the same instance that will be wired into the
			// consensus execution path (P1-T2 through P1-T7).
			coordinator := qpos.GetChambersCoordinator()
			if coordinator != nil {
				n.ministryRegistry = consensus.NewMinistryRegistry(qpos, coordinator)
				nodeLog.Info("MinistryRegistry singleton created")

				// P1-T6 (2026-07-14): Unify MinistryRites with GovernanceManager.
				// MinistryRites implements economics.EmergencyActionHandler — when
				// GovernanceManager.ExecuteProposal executes an Emergency-type
				// proposal, it delegates the consensus-layer side effect (Defense
				// ministry blacklisting all validators → chain halt) to MinistryRites.
				// This makes GovernanceManager the single source of truth for
				// proposal/vote state, removing the duplicate logic in MinistryRites.
				if n.governanceManager != nil && n.ministryRegistry.Rites() != nil {
					n.governanceManager.SetEmergencyActionHandler(n.ministryRegistry.Rites())
					nodeLog.Info("MinistryRites wired as EmergencyActionHandler for GovernanceManager")
				}

				// P1-T7 (2026-07-14): Wire MinistryWorks into bridge for
				// governance tracking of cross-chain operations. Bridge
				// registration and cross-chain tx recording are delegated
				// to MinistryWorks via the MinistryWorksRecorder interface.
				if n.bridge != nil {
					if qb, ok := n.bridge.(*bridge.QuantumBridge); ok {
						n.injectBridgeMinistryWorks(qb)
					}
				}

				// P1-T8 (2026-07-14): Create MinistryStateStore and restore
				// persisted state. The store uses the same BoltDB instance
				// as BlockStore (key-prefix isolated: min_per:, min_def:, etc.).
				// CRITICAL: The Defense blacklist must survive restarts — a
				// blacklisted validator that becomes un-blacklisted on restart
				// can compromise consensus safety.
				if n.blockStore != nil {
					n.ministryStateStore = consensus.NewMinistryStateStore(n.blockStore.GetDB())
					if epoch, err := n.ministryStateStore.LoadAll(n.ministryRegistry); err != nil {
						nodeLog.Warn("MinistryStateStore.LoadAll failed: %v (starting with empty ministry state)", err)
					} else if epoch > 0 {
						nodeLog.Info("Ministry state restored from checkpoint epoch %d", epoch)
					}
				}

				// P3-3 (2026-07-15): Wire the ThreeChambersCoordinator as the
				// Three Chambers metric provider so the AlertManager can
				// evaluate evidence queue backlog and DKG-stuck alert rules.
				metrics.Global().SetThreeChambersMetricProvider(coordinator)
				nodeLog.Info("Three Chambers metric provider wired (evidence queue + DKG alerts)")

				// P3-T1 (2026-07-15): Enable Ministry Prometheus metrics (10 spec'd
				// gauges/counters + 2 alert-supporting gauges, qau_ministry_*
				// namespace). Metrics are refreshed periodically by updateNodeMetrics
				// via MinistryRegistry.RefreshMetrics(). The same *MinistryMetrics
				// instance is also injected into the global Metrics instance as a
				// MinistryMetricProvider so the AlertManager can evaluate the 4
				// ministry alert rules (P3-T3).
				ministryMetrics := consensus.NewMinistryMetrics()
				n.ministryRegistry.SetMetrics(ministryMetrics)
				metrics.Global().SetMinistryMetricProvider(ministryMetrics)
				nodeLog.Info("Ministry Prometheus metrics enabled (12 metrics, qau_ministry_* namespace) + 4 alert rules")
			}

			stardustAPI := rpc.NewStardustAPI(qpos)
			if n.ministryRegistry != nil {
				stardustAPI.SetMinistryRegistry(n.ministryRegistry)
			}
			stardustAPI.RegisterHandlers(n.rpcServer)
			nodeLog.Info("Stardust API handlers registered")
		}
		if n.blockProducer.mevProtection != nil {
			builderAPI := rpc.NewBuilderAPI(
				n.blockProducer.mevProtection.Auction(),
				n.blockProducer.mevProtection.Registry(),
				func() uint64 {
					if n.blockProducer != nil && n.blockProducer.QPOS() != nil {
						return n.blockProducer.QPOS().GetCurrentSlot()
					}
					return 0
				},
			)
			builderAPI.RegisterBuilderHandlers(n.rpcServer)
			nodeLog.Info("Builder API handlers registered")
		}
	}

	// Wire TSS signer and verifier BEFORE starting background services.
	// This ensures blockProcessingLoop/blockInsertLoop have the TSS verifier
	// available when they start receiving blocks. Without this, blocks signed
	// with TSS (4064-byte signatures) would fall through to Dilithium3
	// verification and fail.
	//
	// Note: Attestation signing/verification ALWAYS uses individual Dilithium3
	// signatures (see consensus/validator.go). TSS is used for: block signing
	// (optional), QTD finality verification, cross-chain bridges, and multi-sig
	// wallet operations.
	n.wireTSSSigner()
	n.wireKeyVersionValidator()
	n.wireTSSVerifier()
	n.wireElectionVerifier()
	n.wireDankshardingToConsensus()

	// Experimental Dilithium3 v1: a node restarted with an already installed
	// active share rebinds the signing executor's finality surface from that
	// share, so the development network needs no extra wiring after activation.
	// Gated and a quiet no-op while the gate is closed or no share is installed.
	n.refreshTDilithium3SigningFinalitySigner()
	// A verify-only node follows the armed ceremony's key from its operator
	// (tssV1TrustedGroupKey); a quiet no-op on share holders.
	n.applyTDilithium3TrustedGroupKey()
	// Cold-start custody recovery for the Dilithium3 v1 era: a node restored
	// from a snapshot (or one whose threshold store was lost while its
	// canonical chain data survived) boots with an empty anchor custody and
	// would reject every group-signed header of the era. Seed the custody from
	// the most recent epoch-boundary anchor carrier on the local canonical
	// chain (same trust root as fresh sync), then warn loudly when no key
	// source remains. Both are quiet no-ops on healthy nodes.
	n.rebuildTDilithium3V1CustodyFromLocalChain()
	n.warnTDilithium3V1CustodyUnrecoverable()

	// Enable syncing mode if the node is starting from genesis or a very low
	// height. This skips election verification until sync completes, because
	// QPOS internal state (randaoMix, finalizedRoot) cannot be rebuilt without
	// first processing all blocks — a chicken-and-egg problem.
	if n.currentBlock == nil || n.currentBlock.Header.Height == 0 {
		nodeLog.Info("Enabling syncing mode: starting from genesis, election verification will be skipped until sync completes")
		n.blockValidator.SetSyncingMode(true)
	}

	// Start GraphQL HTTP server (separate port from RPC/WS).
	// Configurable via QAU_GRAPHQL_ADDR env var; disabled if set to "off".
	n.startGraphQLServer()

	// Start block processing loop (after TSS wiring to ensure verifier is ready)
	n.wg.Add(1)
	go n.blockProcessingLoop()

	// Start block insert loop (decoupled from network layer)
	n.wg.Add(1)
	go n.blockInsertLoop()

	// Start transaction processing loop
	n.wg.Add(1)
	go n.txProcessingLoop()

	// Start status message processing loop
	n.wg.Add(1)
	go n.statusProcessingLoop()

	// ETHEREUM-PARITY SYNC (2026-08-13): start the extended sync protocol
	// server (serves peer requests) and the response dispatch loop (feeds
	// incoming responses to the syncer).
	if n.snapServer != nil {
		n.snapServer.Start()
	}
	n.wg.Add(1)
	go n.syncResponseProcessingLoop()

	// Start attestation/vote processing loop
	n.wg.Add(1)
	go n.attestationProcessingLoop()

	// Start checkpoint message processing loop
	n.wg.Add(1)
	go n.checkpointProcessingLoop()

	// Start checkpoint recovery monitor (detects stalls and auto-recovers)
	n.wg.Add(1)
	go n.checkpointRecoveryMonitor()

	// Start TSS message processing loop (distributed signing mode and/or
	// distributed DKG mode - both route TSS P2P messages through
	// handleTSSMessage). Distributed DKG creates its coordinator after peer
	// readiness, so the loop must start before that delayed initialization.
	// The Dilithium3 v1 DKG ceremony installs its inbox only when an epoch
	// transition fires, so the loop must also start when the experimental gates
	// are open, otherwise the ceremony's own traffic would never be consumed.
	// The offline-ceremony sealing path (tssV1SealingActivationEpoch) likewise
	// routes its activation exchange and seal session traffic through this
	// loop, so it forces the loop on independently of the experimental gates.
	// The Dilithium3 v1 proposal trigger (TSS-R3-B-1 P2, message kind 103)
	// arrives through the same loop: a signer whose proposal gate is open has
	// no other receiver for its triggers, so the proposal env gate forces the
	// loop on too. The handler itself re-checks both gate layers, so a loop
	// spawned by the env gate alone stays a zero-side-effect drop until the
	// activation epoch is configured.
	nodeLog.Info("offline v1 sealing: tss spawn gate: signer=%v coordinator=%v distDKG=%v inboxAllowed=%v experimental=%v offlineArmedCfg=%v proposalEnv=%v hostSet=%v",
		n.distributedSigner != nil, n.dkgCoordinator != nil, n.config.TSSDistributedDKG, n.tdilithium3DKGInboundAllowed(), experimentalTDilithium3V1Enabled(), n.offlineTDilithium3SealingConfigured(), tdilithium3ProposalSigningEnvEnabled(n.config.NetworkID), n.p2pHost != nil)
	if n.distributedSigner != nil || n.dkgCoordinator != nil || n.config.TSSDistributedDKG || n.tdilithium3DKGInboundAllowed() || experimentalTDilithium3V1Enabled() || n.offlineTDilithium3SealingConfigured() || tdilithium3ProposalSigningEnvEnabled(n.config.NetworkID) {
		n.wg.Add(1)
		go n.tssProcessingLoop()
	}

	// P1-5: Start QTD partial seal processing loop.
	n.wg.Add(1)
	go n.qtdSealProcessingLoop()

	n.wg.Add(1)
	go n.memoryMonitorLoop()
	return nil
}

func (n *Node) wireTSSSigner() {
	if n.tssManager != nil && n.blockProducer != nil && n.blockProducer.QPOS() != nil {
		var adapter *tssSignerAdapter
		if n.config.TSSDistributedMode {
			adapter = newTSSSignerAdapterWithNode(n.tssManager, n)
			nodeLog.Info("TSS signer wired to QPOS (distributed P2P mode)")
		} else {
			adapter = newTSSSignerAdapter(n.tssManager)
			nodeLog.Info("TSS signer wired to QPOS consensus engine")
		}
		n.blockProducer.QPOS().SetThresholdSigner(adapter)
		qpos := n.blockProducer.QPOS()
		qpos.InitChambers()
		coordinator := qpos.GetChambersCoordinator()
		if coordinator != nil {
			requireDistributed := n.config.NetworkID == MainnetNetworkID || n.config.TSSDistributedDKG
			coordinator.SetRequireDistributedDKG(requireDistributed)
			coordinator.SetDistributedDKGRunner(&nodeConsensusDKGRunner{node: n})
			if holders, ok := n.tssManager.ActiveParticipantIDs(); ok {
				if err := coordinator.RestoreHolderParticipantIDs(holders); err != nil {
					nodeLog.Error("Failed to restore committed TSS holder generation: %v", err)
				} else {
					nodeLog.Info("Committed TSS holder generation restored (%d holders)", len(holders))
				}
			}
			nodeLog.Info("Distributed DKG/reshare runner wired to Three Chambers (required=%v)", requireDistributed)
		}
	}
}

func (n *Node) refreshTSSFinalitySigner() {
	if n == nil || n.blockProducer == nil || n.blockProducer.QPOS() == nil {
		return
	}
	n.blockProducer.QPOS().InitChambers()
}

func (n *Node) wireKeyVersionValidator() {
	if n.blockProducer != nil && n.blockProducer.QPOS() != nil {
		n.blockValidator.SetKeyVersionValidator(&qposKeyVersionValidator{qpos: n.blockProducer.QPOS()})
		nodeLog.Info("Key version validator wired to QPOS consensus engine")
	}
}

func (n *Node) wireTSSVerifier() {
	if n.tssManager != nil {
		n.blockValidator.SetTSSVerifier(n.tssManager)
		nodeLog.Info("TSS verifier wired to block validator")
	}
	// TSS-R3-B-1 P0/P1: serve the block validator's v1 proposal verification
	// branch with the per-epoch group public keys from the QTD anchor custody.
	// The lookup is the read-only export (GroupPublicKeyForEpoch), so only
	// keys that passed the anchor continuity checks are reachable; it returns
	// empty for unknown epochs, which keeps the branch inert there.
	lookupWired := false
	if n.blockProducer != nil && n.blockProducer.QPOS() != nil {
		if qfs := n.blockProducer.QPOS().GetQTDFinality(); qfs != nil {
			n.blockValidator.SetTSSV1GroupKeyLookup(qfs.GroupPublicKeyForEpoch)
			lookupWired = true
		}
	}
	// A node form without a block producer (sync-only shapes) never reaches
	// the wiring above. That is harmless while the gate is closed (the
	// default), but an operator who arms tssV1ProposalActivationEpoch on such
	// a node would silently reject every group-signed header — the individual
	// fallback fails on them. Fail LOUD at startup instead; a default node
	// (gate 0) stays as quiet as before.
	if !lookupWired && n.config != nil && n.config.TSSV1ProposalActivationEpoch > 0 {
		nodeLog.Warn("tssV1ProposalActivationEpoch is configured but the Dilithium3 v1 proposal group-key lookup could not be wired (no block producer or QTD finality state); group-signed headers will be REJECTED by this node (activation epoch %d)",
			n.config.TSSV1ProposalActivationEpoch)
	}
}

// wireElectionVerifier connects the QPOS consensus engine to the block
// validator's proposer election verifier.
//
// SECURITY FIX (audit C-1 + S-1): Previously this method never called
// SetElectionVerifier() in production, leaving electionVerifier == nil.
// Combined with BlockValidator's fail-closed logic (rejects all blocks when
// electionVerifier == nil && !devMode), this meant either the chain couldn't
// run or DevMode was secretly enabled in production (bypassing ALL security
// checks). Now we enable strict election verification in production.
func (n *Node) wireElectionVerifier() {
	if n.blockProducer != nil && n.blockProducer.QPOS() != nil {
		if n.config.DevMode {
			n.blockValidator.SetDevMode(true)
			nodeLog.Warn("Election verifier disabled (devMode=true) — node is in dev mode")
		} else {
			// Production: enable strict election verification
			verifier := core.NewQPOSElectionVerifier(n.blockProducer.QPOS())
			// R58-ELEC-TRUST (2026-08-18): only ACTIVE SEALERS keep strict
			// independent proposer verification. A non-producing node
			// (RPC/wallet gateway, verify-only observer — validatorEnabled
			// off, or blockProducer off) follows geth's post-merge model:
			// it does NOT re-derive the beacon proposer schedule, it trusts
			// the canonical-chain ProposerAddr. Without this, a synced
			// non-producer whose local VRF accumulator trajectory diverged
			// (R45-SYNC-TRUST-FIX) rejects every valid block with "proposer
			// mismatch" and stalls forever. The
			// sealer predicate below mirrors startServices' production
			// producer start condition, so a sealer always verifies
			// independently and the QAU_TRUST_CANONICAL_PROPOSER env remains
			// only as a manual override for sealer hosts that opt in.
			isSealer := !n.config.DevMode && n.config.ValidatorEnabled && n.config.BlockProducer && !n.config.SyncOnlyMode
			if !isSealer {
				verifier.SetTrustCanonicalProposer(true)
				nodeLog.Warn("Election verifier: non-sealer node — trusting canonical proposer (geth EL-style, no independent VRF schedule)")
			}
			// R118-CATCHUP-HEAL (2026-10-20): a sealer that is RE-SYNCING
			// history can hold a diverged VRF-accumulator trajectory for the
			// range it has not yet re-imported (observed on a production sealer
			// after a full resync from scratch: every canonical block in a
			// ~2k-block window was rejected as "proposer mismatch" — the expected
			// proposer derived from the stale accumulator disagreed with the
			// canonical block for ALL six validators, not one fork's
			// proposer). The R61 heal already repairs the accumulator after
			// healThreshold consecutive rejects, but each rejected block is
			// DROPPED and must survive a full peer re-delivery round trip
			// (~30-60s per batch cycle) before it can be rejected/healed
			// again — measured as 8 network round trips per epoch =
			// 4-8 minutes per 32-block epoch. QAU_HEAL_THRESHOLD=1 collapses
			// that to the first reject per epoch: the block is healed
			// immediately, SetEpochVRFAccumulator repairs the local
			// trajectory from the block's own on-chain value, and the rest
			// of the epoch verifies normally. Safety is unchanged in
			// substance — a healed block still passed signature and
			// state-root validation, and the healed epoch's accumulator is
			// overwritten with the canonical on-chain value immediately.
			if h := os.Getenv("QAU_HEAL_THRESHOLD"); h != "" {
				if n, err := strconv.Atoi(h); err == nil {
					verifier.SetHealThreshold(n)
					nodeLog.Info("Election verifier: heal threshold overridden via QAU_HEAL_THRESHOLD=%d (catch-up nodes: first mismatch heals the epoch instead of 8 network round trips)", n)
				}
			} else {
				nodeLog.Info("Election verifier: sealer node — strict proposer verification enabled")
			}
			n.blockValidator.SetElectionVerifier(verifier)
			n.blockValidator.SetDevMode(false)
			n.proposerElectionVerifier = verifier // R88-E: producer stand-down signal
			// SECURITY WARNING (audit S-3): VRF proof enforcement is epoch-gated
			// (QR-40). Before the coordinated hardening activation epoch, VRF
			// verification is not enforced and proposer selection is
			// deterministic — predictable by adversaries for targeted DoS
			// attacks. At/after the activation epoch the block validator
			// rejects blocks whose VRF proof or value is missing or invalid.
			if activation := n.config.ConsensusHardeningActivationEpoch; activation > 0 {
				nodeLog.Info("VRF proof enforcement activates at epoch %d (QR-40); before that proposer selection remains predictable (audit S-3)", activation)
			} else {
				nodeLog.Warn("VRF verification NOT enforced — proposer selection is predictable (known limitation, audit S-3)")
			}
		}
	}
}

// wireDankshardingToConsensus connects the DankshardingEngine (DA subsystem)
// to the BlockBuilder, BlockValidator, and QPOS consensus engine.
//
// P1-1~P1-4 (2026-07-14): Previously the engine was created and started in
// initDanksharding() but never injected into the downstream consumers, so
// all DA checks were silently skipped:
//   - BlockBuilder.processBlobsForBlock was a no-op (danksharding == nil)
//   - BlockValidator.verifyBlockDA was skipped (daCheckEnabled == false)
//   - QPOS.CheckDAAvailability returned nil (daAvailabilityCheck == nil)
//
// After this wiring:
//   - BlockBuilder stores blob matrices for blocks it produces
//   - BlockValidator verifies DA availability for incoming blocks (when not
//     syncing — syncingMode skips DA checks to allow fast catch-up)
//   - QPOS checks DA availability before finalizing blocks (hard check in
//     ThreeChambersFlow.FinalizeBlock) and before proposing (soft check in
//     CanPropose — logs warning but does not block liveness)
//
// When DankshardingEngine is nil (DA disabled), all three are no-ops.
func (n *Node) wireDankshardingToConsensus() {
	if n.danksharding == nil {
		// DA subsystem disabled — all downstream checks remain no-ops.
		return
	}

	// P1-2: Blob processing is already wired in BlockProducer.processBlobsForDA
	// (block_producer.go:2316) via bp.node.danksharding.ProcessBlobsForBlock.
	// No additional injection needed — BlockProducer accesses the engine
	// directly through the Node reference.

	// P1-3: Inject into BlockValidator and enable DA availability checks.
	// DA checks are skipped during syncing (SetSyncingMode(true)) to allow
	// fast chain catch-up without waiting for DAS sampling on every block.
	if n.blockValidator != nil {
		n.blockValidator.SetDankshardingEngine(n.danksharding)
		n.blockValidator.SetDACheckEnabled(true)
		nodeLog.Info("DankshardingEngine injected into BlockValidator (DA checks enabled, skipped during sync)")
	}

	// P1-4: Inject DA availability checker into QPOS.
	// CanPropose: soft check (logs warning, does not block proposing)
	// FinalizeBlock: hard check (rejects finalization if DA unavailable)
	if n.blockProducer != nil && n.blockProducer.QPOS() != nil {
		qpos := n.blockProducer.QPOS()
		qpos.SetDAAvailabilityChecker(func(slot uint64) error {
			// AUDIT (2026) DA-FIX (HIGH): Previously, when
			// aggregate==nil (no attestation, insufficient attestation,
			// or signature aggregation failure), the checker returned nil
			// (fail-open), allowing finalization without DA proof. This
			// created a double fail-open with BlockValidator.verifyBlockDA
			// (which also skipped when no sidecar was present), letting
			// an attacker finalize blocks with unavailable blob data by
			// suppressing attestation submission.
			//
			// Now fail-closed: every finalized slot MUST have a sufficient
			// aggregate attestation. BuildAggregateAttestation returns
			// non-nil ONLY when IsSufficient()=true (AvailableCount/
			// TotalCount >= 0.6667), so a nil aggregate means either no
			// attestation was submitted or the attestations were
			// insufficient. Either way, finalization is blocked.
			//
			// Note: DA- already hard-guards mainnet against enabling
			// danksharding, so this check only runs on testnet/devnet
			// where DA is enabled. On those networks, blocking finalization
			// when DA proof is missing is the correct behavior — it forces
			// the DA committee to submit attestations.
			aggregate := n.danksharding.GetAggregateAttestation(slot)
			if aggregate == nil {
				return fmt.Errorf("DA aggregate attestation missing or insufficient for slot %d — finalization blocked (DA-)", slot)
			}
			// aggregate is non-nil, which means IsSufficient()=true (see
			// BuildAggregateAttestation contract). Double-check defensively.
			if !aggregate.IsSufficient() {
				return fmt.Errorf("DA attestation insufficient for slot %d: %d/%d available (DA-)",
					slot, aggregate.AvailableCount, aggregate.TotalCount)
			}
			return nil
		})
		nodeLog.Info("DA availability checker injected into QPOS (fail-closed: blocks finalization without sufficient attestation, DA-)")
	}
}

// initLightClient initializes the light client components (header syncer, SPV prover)
// and registers RPC handlers if enabled via config.LightClientEnabled.
// The light client is optional and disabled by default.
func (n *Node) initLightClient() {
	if !n.config.LightClientEnabled {
		return
	}
	if n.blockStore == nil {
		nodeLog.Warn("Light client enabled but blockStore is nil, skipping")
		return
	}

	// HeaderSyncer provides header retrieval and checkpoint verification for
	// light clients. trustedPubKey is nil (optional) — checkpoints cannot be
	// verified without it, but header retrieval and SPV proofs still work.
	n.headerSyncer = lightclient.NewHeaderSyncer(n.blockStore, nil)

	// SPVProver generates Merkle proofs for transactions and state.
	if n.stateDB != nil {
		n.spvProver = lightclient.NewSPVProver(n.blockStore, n.stateDB)
	}

	// LightClientAPI exposes light client RPC methods (qau_light_*).
	n.lightClientAPI = lightclient.NewLightClientAPI(n.headerSyncer, n.spvProver)

	// Wire callbacks for light client endpoints that need node-level operations.
	if n.txPool != nil {
		n.lightClientAPI.SetTxSubmitter(func(tx *encoding.Transaction) error {
			return n.txPool.Add(tx)
		})
	}
	if n.stateDB != nil {
		n.lightClientAPI.SetBalanceLookup(func(addr types.Address) (*big.Int, uint64, error) {
			balance := n.stateDB.GetBalance(addr)
			nonce := n.stateDB.GetNonce(addr)
			return balance, nonce, nil
		})
	}

	nodeLog.Info("Light client initialized (headerSyncer + SPV prover)")
}

// startGraphQLServer starts the GraphQL HTTP server on a configurable port.
// The address is read from the QAU_GRAPHQL_ADDR env var, defaulting to
// 127.0.0.1:8547 (8547 avoids conflict with the WebSocket server on 8546).
// Set QAU_GRAPHQL_ADDR=off to disable the GraphQL server entirely.
// Passing --graphql=false also disables it (audit run-3
// qau.config/graphql-flag-ignored, ported from node 8245a07); omitting the
// flag keeps the legacy "enabled unless QAU_GRAPHQL_ADDR=off" behavior.
func (n *Node) startGraphQLServer() {
	if n.config != nil && n.config.GraphqlExplicit && !n.config.GraphqlEnabled {
		nodeLog.Info("GraphQL server disabled by --graphql=false")
		return
	}
	addr := os.Getenv("QAU_GRAPHQL_ADDR")
	if addr == "off" {
		nodeLog.Info("GraphQL server disabled by QAU_GRAPHQL_ADDR=off")
		return
	}
	if addr == "" {
		addr = "127.0.0.1:8547"
	}

	// Create the GraphQL resolver and handler using a blockchain reader adapter.
	reader := &graphqlReaderAdapter{n}
	resolver := graphql.NewResolver(reader)
	handlerCfg := n.graphqlHandlerConfig(addr)
	graphqlHandler := graphql.NewHandler(resolver, handlerCfg)

	mux := http.NewServeMux()
	mux.Handle("/", graphqlHandler)

	n.graphqlServer = &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadTimeout:       30 * time.Second,
		ReadHeaderTimeout: 10 * time.Second, // P2P-R11-H04: Slowloris header-DoS protection
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second, // P2P-R11-H04: bound keepalive resource use
		MaxHeaderBytes:    1 << 20,           // P2P-R11-H04: 1 MiB header cap
	}

	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		defer func() {
			if r := recover(); r != nil {
				nodeLog.Error("GraphQL server goroutine panic: %v", r)
			}
		}()
		nodeLog.Info("Starting GraphQL server on %s...", addr)
		if err := n.graphqlServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			nodeLog.Error("GraphQL server failed: %v", err)
		}
	}()
}

// graphqlHandlerConfig builds the GraphQL handler configuration for the
// resolved listen address.
//
// AUDIT run-3 qau.graphql/forced-auth-unwired-fail-closed-independent-model
// FIX (ported from node 8245a07): the handler used to be constructed from
// DefaultHandlerConfig() alone, with no credential source. On a non-loopback
// listener that left the endpoint permanently fail-closed (every request 401)
// with no way to authenticate. A non-loopback listener now takes the
// operator-configured API key from QAU_GRAPHQL_API_KEY. Without one the
// handler stays fail-closed (AuthDisabled=false, empty key) and the node logs
// an explicit error.
func (n *Node) graphqlHandlerConfig(addr string) *graphql.HandlerConfig {
	cfg := graphql.DefaultHandlerConfig()
	// AUDIT run-3 qau.graphql/loopback-forwarded-ip-rate-limit-bypass FIX:
	// reuse the RPC trusted-proxy whitelist for forwarded client-IP
	// attribution. With no configured proxy the GraphQL handler ignores
	// X-Real-IP/X-Forwarded-For and rate-limits on the direct peer address.
	if proxies, err := resolveRPCTrustedProxies(n.config.RPCTrustedProxies, os.Getenv(rpcTrustedProxiesEnv)); err == nil {
		cfg.TrustedProxies = proxies
	} else {
		nodeLog.Warn("GraphQL: invalid trusted-proxy configuration, forwarded headers will be ignored: %v", err)
	}
	// AUDIT FIX (qau.graphql/loopback-listener-ignores-api-key): the operator
	// API key applies to EVERY listener, loopback included. A loopback bind
	// is an exposure choice, not an authentication mode: the endpoint can be
	// reached through a local reverse proxy or by any process on the host.
	// Previously the loopback early-return skipped QAU_GRAPHQL_API_KEY, so an
	// operator who set the documented key still got 401 on the default bind
	// while the same key worked after rebinding to a non-loopback address.
	if key := os.Getenv("QAU_GRAPHQL_API_KEY"); key != "" {
		cfg.APIKey = key
		nodeLog.Info("GraphQL: API-key authentication enabled on %s", addr)
		return cfg
	}
	if !isNonLoopbackAddr(addr) {
		// Shipped default: loopback listener with no key configured. The
		// handler fails closed when no credentials exist, which left the
		// default endpoint unusable (every request 401). Make the local-only
		// posture explicit instead of accidental: authentication is disabled
		// for the loopback endpoint with a loud warning, and the handler
		// still rejects mutation operations in auth-disabled mode (read-only).
		cfg.AuthDisabled = true
		nodeLog.Warn("SECURITY: GraphQL is bound to loopback %s and QAU_GRAPHQL_API_KEY is unset — "+
			"authentication is DISABLED for this local endpoint (read-only; mutations still require a key). "+
			"Set QAU_GRAPHQL_API_KEY to require authentication. Never proxy this listener externally without a key.", addr)
		return cfg
	}
	nodeLog.Error("SECURITY: GraphQL is bound to non-loopback %s but QAU_GRAPHQL_API_KEY is not set — "+
		"every request will be rejected (fail-closed). Set QAU_GRAPHQL_API_KEY to enable authenticated access.", addr)
	return cfg
}

// EventBus returns the node's event bus for subscribing to real-time events
// (NewBlockEvent, NewTxEvent, NewAttestationEvent).
func (n *Node) EventBus() *event.TypeMux {
	return n.eventBus
}

// validateIncomingP2PBlock performs the ingress checks required before a
// network-supplied block may influence sync state. In particular,
// NotifyIncomingBlock sets highestKnown and the syncing flag that gates block
// production, so an unsigned fake BlockResp entry must never reach it.
// Non-genesis blocks require the configured chain ID and a valid proposer
// signature.
func (n *Node) validateIncomingP2PBlock(blk *encoding.Block) bool {
	if blk == nil || blk.Header == nil || blk.Header.ProposerAddr == (types.Address{}) {
		return false
	}
	if blk.Header.ChainID != 0 && blk.Header.ChainID != n.chainID {
		return false
	}
	if blk.Header.Height > 0 {
		if blk.Header.ChainID == 0 || blk.Header.ChainID != n.chainID {
			return false
		}
		if n.blockValidator == nil || n.blockValidator.ValidateSignature(blk.Header) != nil {
			return false
		}
	}
	return true
}

// blockProcessingLoop processes incoming blocks
func (n *Node) blockProcessingLoop() {
	defer n.wg.Done()
	// R32-P1-03 FIX (2026-07-28): top-level panic recovery so a panic in
	// block unmarshalling, validation, or fork handling cannot kill the
	// block-processing goroutine and stall sync/consensus.
	defer func() {
		if r := recover(); r != nil {
			nodeLog.Error("blockProcessingLoop: top-level panic recovered (loop terminated): %v", r)
		}
	}()

	blockCh := n.p2pHost.SubscribeBlocks()
	blockReqCh := n.p2pHost.SubscribeBlockRequests()

	// SYNC-P2P-03 FIX (deep-audit 2026-07-12): bound the number of concurrent
	// block-request handlers. MsgTypeBlockReq is classified as a sync message
	// and so bypasses the per-peer rate limiter; previously each request spawned
	// an unbounded goroutine, each reading up to a full batch of blocks from the
	// DB and marshaling several MB. A peer streaming requests could exhaust
	// CPU/memory/goroutines. When the pool is saturated the request is dropped
	// (the peer re-requests), capping the amplification.
	const maxConcurrentBlockReq = 8
	blockReqSem := make(chan struct{}, maxConcurrentBlockReq)

	for {
		select {
		case <-n.ctx.Done():
			return
		case blockData := <-blockCh:
			if len(blockData) < 32 {
				continue
			}
			blk, err := encoding.UnmarshalBlock(blockData)
			if err != nil {
				continue
			}
			if !n.validateIncomingP2PBlock(blk) {
				continue
			}
			n.syncBufMu.Lock()
			currentH := uint64(0)
			if n.syncer != nil {
				currentH = n.syncer.CurrentHeight()
			}

			if blk.Header.Height == 0 {
				nodeLog.Info("blockProcessingLoop: received genesis block (currentH=%d)", currentH)
			} else if blk.Header.Height <= currentH+500 && blk.Header.Height >= currentH {
				nodeLog.Info("blockProcessingLoop: received block height=%d (currentH=%d, syncBuf=%d)",
					blk.Header.Height, currentH, len(n.syncBuf))
			} else {
				n.syncBufMu.Unlock()
				continue
			}

			// R33 NODE-06 FIX (2026-07-28): Overflow threshold reduced from
			// 2000 to 200 per spec (project memory: "clear syncBuf when its
			// length exceeds 200 to prevent deadlock"). The previous 2000
			// threshold allowed ~2000 blocks to accumulate before eviction,
			// causing memory pressure and delaying deadlock detection.
			//
			// R60-SYNC (2026-08-18): the wholesale clear below (line ~6544)
			// fired whenever the buffer hit 200 in-window blocks whose parents
			// had not arrived YET, discarding valid blocks and forcing the
			// request→clear→re-request thrash seen on mainnet. It is now gated
			// on the same genuine-stall condition as takeNextBlock: no block
			// successfully inserted for the stall window. Eviction of
			// far-ahead/old blocks (correct, those are never processable) is
			// unchanged.
			if len(n.syncBuf) >= 200 {
				if blk.Header.Height > currentH+500 && blk.Header.Height != 0 {
					n.syncBufMu.Unlock()
					continue
				}
				dropped := 0
				filtered := n.syncBuf[:0]
				for _, b := range n.syncBuf {
					if b.Header.Height > currentH+500 || (b.Header.Height <= currentH && b.Header.Height != 0) {
						dropped++
					} else {
						filtered = append(filtered, b)
					}
				}
				n.syncBuf = filtered
				n.syncBufRebuildAccounting()
				if dropped > 0 {
					nodeLog.Info("blockProcessingLoop: evicted %d far-ahead/old blocks from syncBuf (currentH=%d, incoming=%d)", dropped, currentH, blk.Header.Height)
				}
				if len(n.syncBuf) >= 200 && time.Since(n.lastBlockInsert) > 30*time.Second {
					// R117-STALLLOOP (2026-10-20): same reasoning as the takeNextBlock
					// twin — never discard the next-expected window; see the full
					// comment there. Clearing the seed blocks here is what armed the
					// 60s clear-loop: each throw discarded the currentH+1 block
					// whose parent had also just been discarded, so every
					// re-delivery arrived parentless and inserts never resumed.
					const windowKeepProc = 8
					keepFrom, keepTo := currentH+1, currentH+windowKeepProc
					kept2 := n.syncBuf[:0]
					evicted := 0
					for _, b := range n.syncBuf {
						if b != nil && b.Header.Height >= keepFrom && b.Header.Height <= keepTo {
							kept2 = append(kept2, b)
						} else {
							evicted++
						}
					}
					for i := len(kept2); i < len(n.syncBuf); i++ {
						n.syncBuf[i] = nil
					}
					n.syncBuf = kept2
					n.syncBufRebuildAccounting()
					n.syncBufMu.Unlock()
					nodeLog.Warn("blockProcessingLoop: syncBuf stall (%d blocks, no insert for %v) — cleared %d far-ahead, kept %d in next-expected window [%d,%d] (currentH=%d, R117-STALLLOOP)",
						evicted+len(kept2), time.Since(n.lastBlockInsert).Round(time.Second), evicted, len(kept2), keepFrom, keepTo, currentH)
					continue
				}
			}

			if blk.Header.Height > currentH+500 && blk.Header.Height != 0 {
				n.syncBufMu.Unlock()
				continue
			}
			if blk.Header.Height < currentH && blk.Header.Height != 0 {
				n.syncBufMu.Unlock()
				continue
			}

			// ROOT-CAUSE FIX (2026-08-07): Notify the syncer IMMEDIATELY when
			// a block is received, BEFORE adding it to syncBuf. This closes
			// the race window between blockProcessingLoop (receipt) and
			// blockInsertLoop (processing) where the produceLoop could fire
			// and see highestKnown == currentHeight, incorrectly concluding
			// no sync is needed → producing a conflicting block → chain fork.
			// NotifyIncomingBlock updates highestKnown and sets syncActive=1
			// so IsSyncing() returns true before the producer can fire.
			if n.syncer != nil && blk.Header.Height > currentH {
				n.syncer.NotifyIncomingBlock(blk.Header.Height)
			}

			// R115-SYNCBUF-BOUND: dedup + hard byte cap on the receive side.
			// Duplicate delivery is the NORMAL case during catch-up (six peers
			// answering the same re-request with overlapping 500-block batches),
			// so a duplicate is dropped silently, not logged per-block.
			var blkKey string
			if h := block.ComputeBlockHash(blk.Header); true {
				blkKey = string(h[:])
			}
			if _, dup := n.syncBufSet[blkKey]; dup {
				n.syncBufMu.Unlock()
				continue
			}
			blkBytes := int64(encoding.ApproxBlockBytes(blk))
			if n.syncBufBytes+blkBytes > n.maxSyncBufBytes {
				// Budget breach: drop oldest-first until the new block fits.
				// The oldest entries are the ones the insert loop has already
				// walked past or cannot use yet; checkSync re-requests anything
				// that is still needed, identical to the stall-clear recovery.
				dropped := 0
				for len(n.syncBuf) > 0 && n.syncBufBytes+blkBytes > n.maxSyncBufBytes {
					n.syncBufRemoveAt(0)
					dropped++
				}
				nodeLog.Warn("blockProcessingLoop: syncBuf byte cap hit (%dMB > %dMB budget), dropped %d oldest blocks to admit height=%d (currentH=%d)",
					n.syncBufBytes/(1024*1024), n.maxSyncBufBytes/(1024*1024), dropped, blk.Header.Height, currentH)
			}
			n.syncBuf = append(n.syncBuf, blk)
			n.syncBufSet[blkKey] = struct{}{}
			n.syncBufByHeight[blk.Header.Height] = append(n.syncBufByHeight[blk.Header.Height], len(n.syncBuf)-1)
			n.syncBufBytes += blkBytes
			n.syncBufMu.Unlock()
			select {
			case n.syncBufSignal <- struct{}{}:
			default:
			}
		case reqMsg := <-blockReqCh:
			// SYNC-P2P-03 FIX: acquire a handler slot; drop the request if the
			// pool is saturated so a request flood cannot spawn unbounded
			// goroutines / DB reads. The requesting peer will re-request.
			select {
			case blockReqSem <- struct{}{}:
				go func(m p2p.PeerMessage) {
					defer func() { <-blockReqSem }()
					// R34 P1-01 FIX (2026-07-29): Top-level panic recovery.
					// handleBlockRequest decodes untrusted peer-supplied
					// data (p2p.DecodeBlockRequest), marshals blocks
					// (encoding.MarshalBlock), and sends raw bytes back to
					// the peer. Any of these can panic on malformed input
					// or edge-case conditions (nil pointer dereference on
					// a corrupted block, send on closed channel during
					// shutdown, etc.). Without this recover, a single
					// malicious peer message crashes the entire node.
					defer func() {
						if r := recover(); r != nil {
							nodeLog.Error("blockProcessingLoop: blockRequest handler panic recovered (peer=%s): %v", m.From, r)
						}
					}()
					// P3-NODE-07 FIX (R30, 2026-07-27): check the error
					// return value and log it so operators can diagnose
					// why a peer's sync request went unanswered. Without
					// this, failures in handleBlockRequest (decode errors,
					// block fetch failures, send failures) were silently
					// dropped, making sync issues impossible to root-cause.
					if err := n.handleBlockRequest(m); err != nil {
						nodeLog.Warn("blockProcessingLoop: handleBlockRequest failed for peer %s: %v", m.From, err)
					}
				}(reqMsg)
			default:
				nodeLog.Warn("blockProcessingLoop: block-request handler pool saturated (max=%d), dropping request", maxConcurrentBlockReq)
			}
		}
	}
}

// memoryThresholdDefaultMB is the historical high-memory threshold of the
// memory monitor, kept as the default so deployments without
// QAU_MEMORY_THRESHOLD_MB behave exactly as before the env override existed.
const memoryThresholdDefaultMB = 2048

// parseMemoryThresholdMB resolves the memory monitor's high-memory threshold
// from QAU_MEMORY_THRESHOLD_MB. It returns defaultValue when:
//   - the env var is unset or empty (repo-wide env convention);
//   - the value is not a valid integer, or overflows int;
//   - the parsed integer is <= 0 (a zero or negative threshold would make the
//     monitor trigger GC + eviction on every 30s tick).
//
// Invalid values log a warning so operators notice a mistyped override
// instead of silently running with the default.
//
// Background: mainnet-scale full replays drive
// Go alloc to ~11-12GB, ~6x past the historical 2048MB default — every tick
// then ran a full runtime.GC() plus syncBuf eviction and ClearPendingBlocks,
// and sync stalled for hours. Large nodes raise the threshold via this env
// var; the eviction logic itself (R33 semantics) is unchanged.
func parseMemoryThresholdMB(defaultValue uint64) uint64 {
	v := os.Getenv("QAU_MEMORY_THRESHOLD_MB")
	if v == "" {
		return defaultValue
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		nodeLog.Warn("invalid QAU_MEMORY_THRESHOLD_MB=%q, falling back to default %dMB", v, defaultValue)
		return defaultValue
	}
	return uint64(n)
}

// parseGOMELimitMB resolves the Go runtime's soft memory limit
// (runtime/debug.SetMemoryLimit) from QAU_GOMEMLIMIT_MB. It returns
// (0, false) — meaning "do not set a limit" — when:
//   - the env var is unset or empty (repo-wide env convention);
//   - the value is not a valid integer, or overflows int;
//   - the parsed integer is <= 0.
//
// Invalid values log a warning so operators notice a mistyped override
// instead of silently running without the limit.
//
// Background: on a large replay host the operator pins the soft limit below
// the machine's OOM line (e.g. 20480 on a 24GB machine, leaving headroom for
// bbolt's memory-mapped file pages and the OS). With a limit in place the Go
// GC paces allocations toward that goal and the scavenger actively returns
// freed memory to the OS, so the process's resident set tracks the live heap
// instead of ratcheting at the historical peak. The limit is opt-in: without
// the env var no limit is set and behavior is exactly as before.
func parseGOMELimitMB() (int64, bool) {
	v := os.Getenv("QAU_GOMEMLIMIT_MB")
	if v == "" {
		return 0, false
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		nodeLog.Warn("invalid QAU_GOMEMLIMIT_MB=%q, ignoring (no Go soft memory limit set)", v)
		return 0, false
	}
	return int64(n), true
}

// applyGOMELimitFromEnv sets the Go runtime soft memory limit from
// QAU_GOMEMLIMIT_MB (see parseGOMELimitMB). A no-op when the env var is
// unset or invalid. Called from NewNode before heavy allocation so the
// boot-time state recovery is also GC-paced.
func applyGOMELimitFromEnv() {
	limitMB, ok := parseGOMELimitMB()
	if !ok {
		return
	}
	limit := limitMB * 1024 * 1024
	debug.SetMemoryLimit(limit)
	nodeLog.Info("MEMORY: Go soft memory limit set to %dMB (QAU_GOMEMLIMIT_MB; the GC paces allocations and returns freed memory to the OS toward this goal)", limitMB)
}

func (n *Node) memoryMonitorLoop() {
	defer n.wg.Done()
	// NODE-P2-01 FIX (R31, 2026-07-28): top-level panic recovery ensures a
	// single unrecovered panic cannot kill the memory monitor goroutine
	// permanently, which would leave the node without OOM protection.
	defer func() {
		if r := recover(); r != nil {
			nodeLog.Error("memoryMonitorLoop: top-level panic recovered (monitor terminated): %v", r)
		}
	}()

	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	var lastGCCount uint32
	// The high-memory threshold is read once at monitor startup (this goroutine
	// is spawned exactly once by Start) from QAU_MEMORY_THRESHOLD_MB, defaulting
	// to the historical 2048MB. See parseMemoryThresholdMB.
	memoryThresholdMB := parseMemoryThresholdMB(memoryThresholdDefaultMB)
	nodeLog.Info("MEMORY: monitor threshold=%dMB (default %dMB; override with QAU_MEMORY_THRESHOLD_MB)", memoryThresholdMB, memoryThresholdDefaultMB)

	for {
		select {
		case <-n.ctx.Done():
			return
		case <-ticker.C:
		}
		// NODE-P2-01 FIX (R31, 2026-07-28): per-tick recover so a panic
		// in runtime.ReadMemStats, syncBuf eviction, or syncer cleanup
		// does not terminate the entire monitor. The next tick will
		// retry. Without this, a transient panic (e.g., nil syncer after
		// a concurrent shutdown) silently disables memory monitoring.
		func() {
			defer func() {
				if r := recover(); r != nil {
					nodeLog.Error("memoryMonitorLoop: tick panic recovered (continuing): %v", r)
				}
			}()

			var m runtime.MemStats
			runtime.ReadMemStats(&m)

			allocMB := m.Alloc / 1024 / 1024
			sysMB := m.Sys / 1024 / 1024

			n.syncBufMu.Lock()
			syncBufLen := len(n.syncBuf)
			n.syncBufMu.Unlock()

			pendingCnt := 0
			if n.syncer != nil {
				pendingCnt = n.syncer.PendingCount()
			}

			nodeLog.Info("MEMORY: alloc=%dMB sys=%dMB heapInUse=%dMB gcCount=%d syncBuf=%d pending=%d goroutines=%d",
				allocMB, sysMB, m.HeapInuse/1024/1024, m.NumGC-lastGCCount, syncBufLen, pendingCnt, runtime.NumGoroutine())

			if allocMB > memoryThresholdMB {
				nodeLog.Warn("MEMORY: high memory usage (%dMB > %dMB threshold), triggering GC and eviction", allocMB, memoryThresholdMB)
				// MEMORY-BUDGET FIX: debug.FreeOSMemory runs a full GC and
				// then returns the freed pages to the OS. The previous bare
				// runtime.GC() freed heap pages only into the Go allocator's
				// free lists — the scavenger handed them back lazily, so the
				// process's resident set ratcheted at the historical peak
				// (repeat GC/evict cycles never lowered RSS) and on a
				// memory-constrained replay host the OOM killer eventually
				// acted on memory the runtime had already released.
				debug.FreeOSMemory()

				n.syncBufMu.Lock()
				// R33 NODE-06 FIX (2026-07-28): Memory monitor threshold reduced
				// from 1000 to 100 (proportional to the overflow threshold
				// reduction from 2000 to 200). This is defense-in-depth: the
				// primary overflow check at line ~5790 caps syncBuf at 200, but
				// if a race condition allows it to grow, this backup triggers.
				if len(n.syncBuf) > 100 {
					var currentH uint64
					if n.syncer != nil {
						currentH = n.syncer.CurrentHeight()
					}
					// Evict blocks far ahead of currentH, preserving blocks needed for sync.
					// The old approach (n.syncBuf[evicted:]) dropped the oldest blocks,
					// which included the critical currentH+1 block that takeNextBlock
					// needs for fork detection. This caused nodes to permanently stall
					// when they fell behind due to a fork/checkpoint mismatch.
					evicted := 0
					if currentH > 0 {
						filtered := n.syncBuf[:0]
						for _, b := range n.syncBuf {
							if b.Header.Height > currentH+500 {
								evicted++
							} else {
								filtered = append(filtered, b)
							}
						}
						n.syncBuf = filtered
					} else {
						evicted = len(n.syncBuf) - 50
						n.syncBuf = n.syncBuf[evicted:]
					}
					n.syncBufRebuildAccounting()
					nodeLog.Warn("MEMORY: evicted %d blocks from syncBuf (remaining=%d, currentH=%d)", evicted, len(n.syncBuf), currentH)
				}
				n.syncBufMu.Unlock()

				if n.syncer != nil {
					n.syncer.ClearPendingBlocks()
				}
			}

			lastGCCount = m.NumGC
		}()
	}
}

// syncBufRemoveAt removes the block at index i from the receive buffer and
// keeps the R115 dedup set and byte budget in sync with it. Every path that
// takes a block OUT of n.syncBuf must go through this helper (or rebuild the
// whole accounting below) — otherwise the dedup set leaks an entry and the
// byte budget permanently over-counts, which would silently shrink the
// usable buffer after every eviction.
// Caller must hold n.syncBufMu.
func (n *Node) syncBufRemoveAt(i int) {
	if i < 0 || i >= len(n.syncBuf) {
		return
	}
	if n.syncBufByHeight == nil {
		n.syncBufByHeight = make(map[uint64][]int, 256)
	}
	blk := n.syncBuf[i]
	last := len(n.syncBuf) - 1
	// R116-SYNCBUF-HEIGHT-INDEX: the element moved into slot i changes its
	// index; fix up its height-index entry before the slice shrinks. The
	// removed block's own entry is dropped by value so duplicate heights
	// stay correct.
	if i != last && n.syncBuf[last] != nil {
		movedH := n.syncBuf[last].Header.Height
		idxs := n.syncBufByHeight[movedH]
		for k, v := range idxs {
			if v == last {
				idxs[k] = i
				break
			}
		}
	}
	n.syncBuf[i] = n.syncBuf[last]
	n.syncBuf[last] = nil
	n.syncBuf = n.syncBuf[:last]
	if blk != nil {
		h := block.ComputeBlockHash(blk.Header)
		delete(n.syncBufSet, string(h[:]))
		n.syncBufBytes -= int64(encoding.ApproxBlockBytes(blk))
		n.syncBufByHeight[blk.Header.Height] = removeIntValue(n.syncBufByHeight[blk.Header.Height], i)
		if len(n.syncBufByHeight[blk.Header.Height]) == 0 {
			delete(n.syncBufByHeight, blk.Header.Height)
		}
	}
}

// removeIntValue removes one occurrence of v from idxs, preserving order.
// The height index stores at most a handful of entries per height (R115
// dedup usually leaves one), so a linear scan is the right cost.
func removeIntValue(idxs []int, v int) []int {
	for k, x := range idxs {
		if x == v {
			return append(idxs[:k], idxs[k+1:]...)
		}
	}
	return idxs
}

// syncBufRebuildAccounting recomputes the dedup set and byte budget from the
// current buffer contents. Used by paths that filter/replace the whole
// slice in one shot (fork rollback, stall clears, monitor eviction), where
// calling syncBufRemoveAt per block would be quadratic churn for no gain.
// Caller must hold n.syncBufMu.
func (n *Node) syncBufRebuildAccounting() {
	if n.syncBufSet == nil {
		n.syncBufSet = make(map[string]struct{}, 256)
	} else {
		clear(n.syncBufSet)
	}
	if n.syncBufByHeight == nil {
		n.syncBufByHeight = make(map[uint64][]int, 256)
	} else {
		clear(n.syncBufByHeight)
	}
	n.syncBufBytes = 0
	for i, b := range n.syncBuf {
		if b == nil {
			continue
		}
		h := block.ComputeBlockHash(b.Header)
		n.syncBufSet[string(h[:])] = struct{}{}
		n.syncBufByHeight[b.Header.Height] = append(n.syncBufByHeight[b.Header.Height], i)
		n.syncBufBytes += int64(encoding.ApproxBlockBytes(b))
	}
}

func (n *Node) takeNextBlock() *encoding.Block {
	n.syncBufMu.Lock()
	defer n.syncBufMu.Unlock()
	if len(n.syncBuf) == 0 {
		return nil
	}

	// Get current height for fork detection fallback
	var currentH uint64
	if n.syncer != nil {
		currentH = n.syncer.CurrentHeight()
	}

	// R116-SYNCBUF-HEIGHT-INDEX: O(1) fast path. During ordinary catch-up the
	// correct next block is currentH+1; the previous full-scan-plus-HasBlock
	// loop cost O(N) DB point-reads per insert and O(N^2) per drain, which at
	// 300-400 buffered blocks throttled inserts to ~30/min. Look the height
	// up directly and verify its parent in one HasBlock call; fall through to
	// the scan only when the fast path misses (out-of-order delivery, fork
	// fallback, genesis blocks).
	if currentH > 0 {
		for _, i := range n.syncBufByHeight[currentH+1] {
			b := n.syncBuf[i]
			if b == nil {
				continue
			}
			parentExists, _ := n.blockStore.HasBlock(b.Header.ParentHash)
			if parentExists {
				return n.syncBufTakeByIndex(i)
			}
		}
	}

	// SNAP-SKELETON-DEFECT FIX (2026-11-20, residual wedge at mainnet scale):
	// while a snap sync is waiting for its pivot installation the peer chain
	// is authoritative, and the buffered blocks sit far above the local tip —
	// the pivot is about to supersede them. Running the parent scan here lets
	// the fork-acceptance fallback below pick currentH+1 and drive
	// ProcessBlock's fork detection against blocks the pivot will replace.
	// On a fresh node every acceptance then hits the M4-F3
	// no-rollback-history refusal, and each new delivery wave re-arms the
	// attempt counters at a new fork height, so the destructive
	// delete/re-request/re-store cycle repeats without bound (observed as an
	// OOM on a mainnet rebuild). Wait for the pivot instead: snapSyncing
	// clears when the pivot is installed (or the session fails closed to
	// full sync), and normal processing resumes automatically. The fast path
	// above still runs first, so a block that verifiably chains onto the
	// local tip is never held back.
	if n.syncer != nil && n.syncer.IsSnapSyncing() {
		return nil
	}

	var bestIdx int = -1
	parentCheckCount := 0
	parentFoundCount := 0
	lowestBuffered := uint64(0)
	for i := 0; i < len(n.syncBuf); i++ {
		h := n.syncBuf[i].Header.Height
		if lowestBuffered == 0 || h < lowestBuffered {
			lowestBuffered = h
		}
		if h <= 1 {
			if bestIdx == -1 || h < n.syncBuf[bestIdx].Header.Height {
				bestIdx = i
			}
			continue
		}
		parentCheckCount++
		parentExists, _ := n.blockStore.HasBlock(n.syncBuf[i].Header.ParentHash)
		if parentExists {
			parentFoundCount++
			if bestIdx == -1 || h < n.syncBuf[bestIdx].Header.Height {
				bestIdx = i
			}
		}
	}

	// Debug log: show why takeNextBlock made its choice
	if parentCheckCount > 0 && parentFoundCount == 0 && len(n.syncBuf) > 0 {
		// SNAP-ORPHAN-FIX (F7): the sample-parent-only form of this log
		// misdirected two incident analyses — a buffer of 200k+ blocks over
		// a wedged currentH reads identically to a store gap, and the real
		// cause (the currentH+1 block being refused by the M4-F6 breaker)
		// was invisible. Print the actual gap the insert loop needs plus the
		// breaker state, so one log line separates "parents not delivered
		// yet" from "the needed block is blacklisted".
		neededH := currentH + 1
		neededBlacklisted := n.syncer != nil && n.syncer.IsStateRootRetryExhausted(neededH)
		sample := n.syncBuf[0]
		nodeLog.Info("takeNextBlock: no parent found in store! syncBuf=%d, currentH=%d (need %d), checked=%d, found=%d, lowestBuffered=%d, gap=%d, m4f6Blacklisted(currentH+1)=%v, sampleBlock=%d, sampleParent=%x",
			len(n.syncBuf), currentH, neededH, parentCheckCount, parentFoundCount,
			lowestBuffered, int64(lowestBuffered)-int64(neededH), neededBlacklisted,
			sample.Header.Height, sample.Header.ParentHash[:8])
	}

	// If no block has a parent in the store, try blocks at currentH+1
	// to trigger fork detection in ProcessBlock. This prevents the node
	// from being stuck when the local chain tip hash differs from peers
	// (e.g., after a checkpoint/TSS signature mismatch).
	if bestIdx == -1 && currentH > 0 {
		for i := 0; i < len(n.syncBuf); i++ {
			if n.syncBuf[i].Header.Height == currentH+1 {
				bestIdx = i
				nodeLog.Info("takeNextBlock: using fallback (currentH+1=%d), syncBuf=%d", currentH+1, len(n.syncBuf))
				break
			}
		}
	}

	if bestIdx == -1 {
		// Anti-deadlock: if syncBuf has unprocessable blocks (parent not in
		// store and no currentH+1 block), clear it to prevent permanent stall.
		// checkSync() will re-request blocks from currentH+1, and peers will
		// resend the correct blocks. Without this, syncBuf fills with blocks
		// whose parents are missing, ProcessBlock is never called, and the
		// node is stuck forever.
		//
		// R60-SYNC (2026-08-18): this clear is now gated on a GENUINE stall
		// instead of a raw buffer length. During healthy out-of-order sync
		// (multiple peers delivering overlapping ranges), a buffer full of
		// blocks whose parents have not arrived YET is normal — the parents
		// arrive moments later and the blocks become processable. The old
		// threshold (len > 50) discarded valid blocks and forced constant
		// re-requests during overlapping peer delivery.
		// We raise the threshold to match the accepted window (200, see
		// blockProcessingLoop) and only clear once no block has been
		// successfully inserted for the syncer's stall window (30s). A
		// fork-polluted buffer (parents that will NEVER arrive) stalls
		// inserts and is still cleared — deadlock protection is preserved.
		const syncBufOverflowThreshold = 200
		if len(n.syncBuf) > syncBufOverflowThreshold && time.Since(n.lastBlockInsert) > 30*time.Second {
			// R117-STALLLOOP (2026-10-20): the wholesale clear used to throw
			// away EVERY buffered block, including the currentH+1 block that
			// is the only key to unwedging. Once that block was gone, every
			// in-window re-delivery landed as parentless (its parent — the
			// block the insert loop needed to write first — had just been
			// discarded), ProcessBlock returned ErrParentNotFound, inserts
			// never advanced, and 30s later the whole buffer was cleared
			// again: a self-sustaining 60s clear-loop that measured ~20-30
			// blocks/min on a production sealer (six full clears per 10 min,
			// CPU 220% burned on re-decoding discarded work).
			//
			// Keep the blocks around the next expected height instead of
			// nuking them: they are few (<= windowKeep), they are exactly the
			// ones the insert loop needs to resume, and checkSync's
			// re-request covers any that are genuinely wrong. Only the
			// far-ahead bulk is discarded — that part of the old behavior
			// was correct.
			const windowKeep = 8
			keepFrom, keepTo := currentH+1, currentH+windowKeep
			kept := n.syncBuf[:0]
			cleared := 0
			for _, b := range n.syncBuf {
				if b != nil && b.Header.Height >= keepFrom && b.Header.Height <= keepTo {
					kept = append(kept, b)
				} else {
					cleared++
				}
			}
			for i := len(kept); i < len(n.syncBuf); i++ {
				n.syncBuf[i] = nil
			}
			n.syncBuf = kept
			n.syncBufRebuildAccounting()
			nodeLog.Warn("takeNextBlock: syncBuf stall (%d > %d, no insert for %v) — cleared %d far-ahead, kept %d in next-expected window [%d,%d] (currentH=%d, R117-STALLLOOP)",
				cleared+len(kept), syncBufOverflowThreshold, time.Since(n.lastBlockInsert).Round(time.Second), cleared, len(kept), keepFrom, keepTo, currentH)
		}
		nodeLog.Info("takeNextBlock: returning nil, syncBuf=%d, currentH=%d, checked=%d, found=%d, lastInsert=%v ago",
			len(n.syncBuf), currentH, parentCheckCount, parentFoundCount, time.Since(n.lastBlockInsert).Round(time.Second))
		return nil
	}
	blk := n.syncBuf[bestIdx]
	n.syncBufRemoveAt(bestIdx)
	return blk
}

// syncBufTakeByIndex removes and returns the block at buffer index i via the
// accounting-aware removal (R115 set/budget + R116 height index).
// Caller must hold n.syncBufMu.
func (n *Node) syncBufTakeByIndex(i int) *encoding.Block {
	blk := n.syncBuf[i]
	n.syncBufRemoveAt(i)
	return blk
}

func (n *Node) blockInsertLoop() {
	defer n.wg.Done()
	// R97d/D: first-3 log counter per height for M4-F6 refusals — the %20
	// throttle below hid every refusal whose height was not a multiple of 20
	// (e.g. 225122), turning a deterministic wedge into a silent one.
	f6RefuseLogs := make(map[uint64]int)
	// NODE-P0-01 FIX (R31, 2026-07-27): Top-level panic recovery. Go's
	// runtime terminates the entire process on any unrecovered panic in
	// any goroutine. blockInsertLoop is the core block-import path; a
	// panic in ProcessBlock/syncStakingFromBlock/economicsManager.ProcessBlock
	// would crash the node and equate to a remote DoS vector if triggered
	// by a malicious peer-crafted block. This top-level recover is the
	// last line of defense — per-iteration recover below catches most
	// panics at finer granularity, but this one ensures the goroutine
	// never dies. After recovery, we log and continue the outer loop so
	// sync can resume; a corrupted in-memory state would be caught by
	// subsequent state-root checks.
	defer func() {
		if r := recover(); r != nil {
			nodeLog.Error("blockInsertLoop: top-level panic recovered (process NOT killed): %v", r)
		}
	}()
	nodeLog.Info("blockInsertLoop: goroutine started")

	insertCount := uint64(0)
	lastProgressLog := time.Now()

	for {
		select {
		case <-n.ctx.Done():
			nodeLog.Info("blockInsertLoop: ctx done, exiting")
			return
		case <-n.syncBufSignal:
		}

		for {
			blk := n.takeNextBlock()
			if blk == nil {
				break
			}
			insertCount++
			height := blk.Header.Height

			// NODE-P0-01 FIX (R31, 2026-07-27): Per-iteration panic
			// recovery. Wrapping the entire block-processing body in an
			// anonymous function with defer recover ensures a panic on
			// ONE block does not kill the goroutine and break sync for
			// all subsequent blocks. The block is dropped (continue to
			// the next one) on panic, mirroring the error-handling path
			// for ProcessBlock failures. Without this, a single malicious
			// block triggering a nil-pointer or out-of-bounds panic
			// would crash the whole node. Tracked by NODE-P0-01.
			func() {
				defer func() {
					if r := recover(); r != nil {
						nodeLog.Error("blockInsertLoop: panic recovered processing block %d (dropped, continuing): %v", height, r)
						// R39-P3-03 (2026-08-02) FIX: increment the
						// panic counter; if it crosses the threshold,
						// log.Fatalf to let systemd / watchdog restart
						// the process from a clean state. The audit's
						// finding observes that the bare-recover-then-
						// continue pattern leaves the node vulnerable to
						// chronic-injection DoS — a malicious peer can
						// repeatedly inject blocks that panic
						// ProcessBlock and hold the node in a chronic
						// drop-and-continue state, never making forward
						// progress. A clean restart via RecoverConsistency
						// is safer than continuing with potentially
						// corrupt in-memory state (a panic mid-SSTORE
						// could leave the StateDB with a half-mutated
						// account).
						//
						// The counter is reset to 0 on every successful
						// block insert (see the Store(0) at the bottom of
						// this anonymous func body), so the threshold is
						// a "consecutive-panic budget" — not a lifetime
						// crash budget. A single bad-patch-of-blocks
						// won't accumulate toward restart during
						// otherwise-healthy operation.
						//
						// Read the threshold under no lock — it's set
						// once in NewNode and is read-only after.
						count := n.blockInsertPanicCount.Add(1)
						threshold := n.panicRestartThreshold
						if shouldRestartAfterPanic(count, threshold) {
							// The threshold-decision logic is
							// delegated to shouldRestartAfterPanic so
							// the unit test
							// (node_r39_p3_03_test.go) can verify
							// the boundary WITHOUT triggering an
							// actual os.Exit (which would kill the
							// test process itself).
							//
							// log.Fatalf calls os.Exit(1) AFTER
							// writing the log entry — defers do NOT
							// run, but the goroutine's outer defer
							// (top-level recover at line 6219) is
							// already past (we're INSIDE the inner
							// per-iteration recover). The process
							// death is the intent; the top-level
							// recover does not stand in the way. We
							// craft an explicit marker string so
							// operators grep for "R39-P3-03" to
							// identify this restart mode in log
							// aggregators.
							nodeLog.Error("R39-P3-03: blockInsertLoop panic count reached threshold (count=%d, threshold=%d, consecutive panics in block processing) — restarting process so systemd/watchdog recovers from a clean state; the audit's chronic-injection DoS guard has triggered", count, threshold)
							// Use os.Exit(3) — exit code 3 is the
							// conventional "restart me" signal for
							// systemd (Type=notify +
							// Restart=on-failure reads non-zero
							// exit as failure). Don't use
							// log.Fatalf because it writes to
							// stderr with a timestamp prefix that
							// log aggregators index differently from
							// the nodeLog.Error above.
							os.Exit(3)
						}
					}
				}()

				if n.syncer != nil {
					n.syncer.UpdateHighestKnown(height)
				}

				blockHash := block.ComputeBlockHash(blk.Header)

				if n.syncer == nil {
					return
				}

				pbStart := time.Now()
				if err := n.syncer.ProcessBlock(blk); err != nil {
					if err == ErrParentNotFound {
						// ProcessBlock already added this block to pendingBlocks (if
						// capacity allowed). We must NOT re-add it to syncBuf — doing
						// so creates an infinite loop because takeNextBlock() will
						// return the same block again via the currentH+1 fallback,
						// and ProcessBlock will fail again with ErrParentNotFound.
						//
						// If pendingBlocks is full (maxPendingBlocks=500), the block
						// is dropped. This is acceptable because:
						//   1. The syncer's syncLoop periodically requests missing
						//      blocks from peers via checkSync()
						//   2. ProcessBlock now actively requests the missing parent
						//      block when parentNotFound (see syncer.go)
						//   3. Once the parent arrives, ProcessPendingBlocks will
						//      process any children still in pendingBlocks
						if height%1000 == 0 {
							nodeLog.Info("blockInsertLoop: block %d parent not found (pending=%d, pbDur=%v) — dropped, will be re-requested",
								height, n.syncer.PendingCount(), time.Since(pbStart))
						}
						select {
						case n.syncBufSignal <- struct{}{}:
						default:
						}
					} else if err == ErrForkDetected {
						// Fork was detected but not confirmed. Drop this block (it has a
						// mismatched parent hash) instead of retrying it in a loop.
						// ForkDetected handler already called requestBlocksFromBestPeer.
						nodeLog.Warn("blockInsertLoop: dropping block %d due to fork detection (pbDur=%v)", height, time.Since(pbStart))
					} else if errors.Is(err, ErrStateRootRetryExhausted) {
						// M4-F6: the same height exhausted its retry budget. The
						// syncer refuses further attempts, so this entry is only
						// reached by in-flight duplicates. R97d/D: log the first 3
						// refusals per height unconditionally (the previous %20
						// throttle hid the actual wedge height), then spare.
						f6RefuseLogs[height]++
						if f6RefuseLogs[height] <= 3 {
							nodeLog.Warn("blockInsertLoop: M4-F6 retry budget exhausted at height %d (refusal #%d) — block dropped, retries stopped (pbDur=%v)",
								height, f6RefuseLogs[height], time.Since(pbStart))
						} else if height%20 == 0 {
							nodeLog.Warn("blockInsertLoop: M4-F6 retry budget exhausted at height %d — block dropped, retries stopped (pbDur=%v)",
								height, time.Since(pbStart))
						}
					} else if errors.Is(err, ErrStateRollbackAfterApply) {
						// M4-F1: rollback after a failed apply did not complete;
						// store and state may disagree. State trust is broken by
						// the syncer hook, so this is a loud operator signal.
						nodeLog.Error("blockInsertLoop: M4-F1 state rollback FAILED for block %d: %v (pbDur=%v)",
							height, err, time.Since(pbStart))
					} else if !errors.Is(err, ErrStateRootMismatch) {
						nodeLog.Warn("blockInsertLoop: ProcessBlock failed for block %d: %v (pbDur=%v)", height, err, time.Since(pbStart))
					}
					return
				}
				if d := time.Since(pbStart); d > 500*time.Millisecond {
					nodeLog.Warn("blockInsertLoop: ProcessBlock slow for block %d: %v", height, d)
				}

				if n.syncer == nil || !n.syncer.IsSyncing() {
					go n.syncer.ProcessPendingBlocks(blockHash)
				}

				lockStart := time.Now()
				n.mu.Lock()
				lockDur := time.Since(lockStart)
				if lockDur > 100*time.Millisecond {
					nodeLog.Warn("blockInsertLoop: n.mu.Lock() took %v for block %d", lockDur, height)
				}
				shouldSwitch := false
				shouldSyncStaking := false
				skippedStakingSync := false
				if n.currentBlock == nil {
					shouldSwitch = true
				} else if blk.Header.Height > n.currentBlock.Header.Height {
					shouldSwitch = true
				} else if blk.Header.Height == n.currentBlock.Header.Height && blk.Header.Slot < n.currentBlock.Header.Slot {
					shouldSwitch = true
				} else if blk.Header.Height == n.currentBlock.Header.Height && blk.Header.Slot == n.currentBlock.Header.Slot {
					// AUDIT R4-CORE-02 (2026-07-15): Deterministic tiebreak at
					// equal height + equal slot. Previously the first-received
					// block won (non-deterministic) — two honest nodes receiving
					// competing blocks in different orders picked different
					// canonical heads, which could finalize conflicting roots.
					// Use the lower hash (lexicographic) as a deterministic
					// tiebreak so all nodes converge to the same head regardless
					// of import order.
					currentHeadHash := block.ComputeBlockHash(n.currentBlock.Header)
					if bytes.Compare(blockHash[:], currentHeadHash[:]) < 0 {
						shouldSwitch = true
					}
				} else if n.syncer != nil && n.syncer.IsSyncing() && blk.Header.Height < n.currentBlock.Header.Height {
					if _, err := n.blockStore.GetBlockByHeight(n.currentBlock.Header.Height); err != nil {
						shouldSwitch = true
					}
				}
				// AUDIT R4-CORE-02 (2026-07-15): Capture the old head BEFORE
				// switching so we can re-anchor slotBlockRoots along the new
				// canonical segment if a reorg occurred. Stale roots from the
				// abandoned fork would otherwise poison tryUpdateFinality.
				var oldHead *encoding.Block
				var oldHeadHash types.Hash
				if shouldSwitch && n.currentBlock != nil {
					oldHead = n.currentBlock
					oldHeadHash = block.ComputeBlockHash(n.currentBlock.Header)
				}
				// R30 (2026-10-30) SAFETY: the finality decision and the commit are
				// one atomic step. commitHeadSwitchLocked plans the re-anchor (a
				// read-only walk of the store) and hands it to the QPOS, which
				// refuses under its own lock when the abandoned range reaches at or
				// below the finality floor — writing nothing. Only an accepted plan
				// lets the head move, so a fork that rewrites irreversible history
				// leaves shouldSwitch=false and every side effect below skipped.
				if shouldSwitch && !n.commitHeadSwitchLocked("blockInsertLoop", blk, blockHash, oldHead, oldHeadHash, n.forkChoiceQPOS()) {
					shouldSwitch = false
				}
				if shouldSwitch {
					// The head itself was committed by commitHeadSwitchLocked above;
					// only the adoption side effects remain.
					// R79-STAKING-RESYNC (2026-08-28): the gate used to be
					// `!syncer.IsSyncing()`, but on a live chain the syncer
					// stays in "syncing" state almost permanently (it keeps
					// requesting the next block from peers), so followers
					// NEVER applied staking side effects while the proposer
					// always did. Gate on "genuinely far behind" instead: a
					// node at (or near) the network head must apply staking
					// txs exactly like the proposer, or the validator sets
					// diverge and the chain forks.
					if !n.isFarBehindForStakingSync() {
						shouldSyncStaking = true
					} else if blockHasStakingTx(blk) {
						// R79-STAKING-RESYNC (2026-08-28): the staking side
						// effects of this block are being skipped because the
						// syncer is active. Remember it so a full rescan runs
						// once the syncer goes idle - otherwise this node's
						// validator set silently diverges from its peers'.
						skippedStakingSync = true
					}

					// Update Prometheus native metrics
					if n.nodeMetrics != nil {
						n.nodeMetrics.BlockHeight.Set(float64(blk.Header.Height))
						n.nodeMetrics.TxPerBlock.Observe(float64(len(blk.Transactions)))
						n.nodeMetrics.TotalTxns.Add(float64(len(blk.Transactions)))
					}
				}
				n.mu.Unlock()

				// syncStakingFromBlock moved outside lock to prevent deadlock
				if skippedStakingSync {
					n.stakingResyncPending.Store(true)
					nodeLog.Warn("blockInsertLoop: staking txs in block %d skipped while syncing - full staking rescan queued (R79)",
						blk.Header.Height)
				}
				if shouldSyncStaking {
					n.syncStakingFromBlock(blk)
					n.syncValidatorKeysFromBlock(blk)
					// Dilithium3 v1 CNF-RSS epoch-boundary roster capture. Gated
					// on the same condition that applies the staking side
					// effects, because the roster is only deterministic when the
					// validator set is a function of the applied blocks.
					n.captureTDilithium3DKGEpochRosterFromBlock(blk)
				} else if shouldSwitch && blockHasValidatorKeyTx(blk) {
					// R131-BLOCK-SIG: the live validator-key hook was skipped
					// in the far-behind sync window. Queue a full registry
					// replay so session-key/revocation verification cannot run
					// on a stale registry once the node catches up.
					n.validatorKeysResyncPending.Store(true)
					nodeLog.Warn("blockInsertLoop: validator-key tx in block %d skipped while syncing - registry replay queued",
						blk.Header.Height)
				}
				// Always give a queued rescan a chance: it self-guards on
				// "still far behind" and on "already running".
				n.runPendingStakingResync()
				n.runPendingValidatorKeysResync()

				// Publish new block event for real-time subscribers (GraphQL, WS, etc.)
				if shouldSwitch && n.eventBus != nil {
					// NODE-P2-02 FIX (R31, 2026-07-28): log EventBus.Post errors instead
					// of silently discarding. A failing subscriber (panic in handler, full
					// channel) would silently drop block notifications, leaving WS/GraphQL
					// clients stale with no diagnostic trail.
					if err := n.eventBus.Post(NewBlockEvent{Block: blk}); err != nil {
						nodeLog.Warn("EventBus.Post(NewBlockEvent) failed at height %d: %v", blk.Header.Height, err)
					}
				}

				// FIX: Process economics for the committed block — collect gas fees,
				// distribute to FeeDistributor pools, and track inflation. This activates
				// the  FeeDistributor integration that was previously dead code.
				// Economics processing is accounting-only (no StateDB mutations), so it
				// cannot cause state-root mismatches between nodes.
				if shouldSwitch && n.economicsManager != nil {
					gasPrice := blk.Header.BaseFee
					if gasPrice == nil {
						gasPrice = big.NewInt(0)
					}
					// FIX: Route EIP-1559 blocks to ProcessEIP1559Block.
					// Previously, node.go only called ProcessBlock for ALL blocks,
					// leaving ProcessEIP1559Block as dead code. When BaseFee is set
					// (EIP-1559 active), use the EIP-1559 path which handles
					// baseFee + priorityFees splitting and FeeDistributor integration.
					var econErr error
					if blk.Header.BaseFee != nil && blk.Header.BaseFee.Sign() > 0 {
						// EIP-1559 block: pass baseFee and priorityFees (tip) separately.
						//
						// AUDIT (2026) R4-ECON-05 FIX: Previously priorityFees was
						// hardcoded to 0, causing the offline supply/burn tracker to
						// silently drop all tip revenue from its accounting. The block
						// header carries BaseFee but NOT the aggregate priority fees,
						// so we compute the sum from individual transactions. For each
						// EIP-1559 tx (TxTypeDynamicFee/TxTypeBlob), the effective
						// priority fee per gas is min(MaxPriorityFeePerGas,
						// MaxFeePerGas - BaseFee); multiply by tx.GasLimit as an
						// upper-bound approximation (per-tx GasUsed is not available
						// at this accounting point). This is conservative (GasLimit >=
						// actual GasUsed) but far more accurate than 0.
						priorityFeesTotal := new(big.Int)
						baseFee := blk.Header.BaseFee
						for _, tx := range blk.Transactions {
							if tx.MaxPriorityFeePerGas == nil || tx.MaxPriorityFeePerGas.Sign() <= 0 {
								continue
							}
							// effectivePriorityFee = min(MaxPriorityFeePerGas, MaxFeePerGas - BaseFee)
							// If MaxFeePerGas is not set, use MaxPriorityFeePerGas as-is.
							effectiveTip := new(big.Int).Set(tx.MaxPriorityFeePerGas)
							if tx.MaxFeePerGas != nil {
								maxTip := new(big.Int).Sub(tx.MaxFeePerGas, baseFee)
								if maxTip.Sign() < 0 {
									maxTip = big.NewInt(0)
								}
								if effectiveTip.Cmp(maxTip) > 0 {
									effectiveTip = maxTip
								}
							}
							// priorityFeesTotal += effectiveTip * tx.GasLimit
							txFee := new(big.Int).Mul(effectiveTip, new(big.Int).SetUint64(tx.GasLimit))
							priorityFeesTotal.Add(priorityFeesTotal, txFee)
						}
						_, econErr = n.economicsManager.ProcessEIP1559Block(
							blk.Header.Height,
							blk.Header.ProposerAddr,
							blk.Header.GasUsed,
							blk.Header.BaseFee,
							priorityFeesTotal,
						)
					} else {
						_, econErr = n.economicsManager.ProcessBlock(
							blk.Header.Height,
							blk.Header.ProposerAddr,
							blk.Header.GasUsed,
							gasPrice,
						)
					}
					if econErr != nil {
						//  AUDIT NOTE: Economics failures are intentionally
						// non-fatal during block sync/processing. Halting the chain
						// on economic errors (e.g., reward distribution failure)
						// would prevent sync from continuing and could be exploited
						// by a malicious block producer to halt nodes. The warning
						// is logged for operator visibility; the economic state
						// will self-correct on subsequent blocks.
						nodeLog.Warn("EconomicsManager.ProcessBlock failed for block %d: %v", height, econErr)
					}

					if n.blockProducer != nil {
						n.blockProducer.RecordBlockProducer(blk.Header.ProposerAddr, blk.Header.Height)
					}

					if n.blockProducer != nil && n.blockProducer.QPOS() != nil && shouldSwitch {
						// AUDIT R4-CORE-02 (2026-07-15): On reorg, re-anchor
						// slotBlockRoots for every slot on the new canonical segment
						// (walked back to the common ancestor with the old head).
						// Without this, intermediate blocks that never individually
						// became head leave stale slot roots pointing at the abandoned
						// fork, which then poison tryUpdateFinality (honest votes
						// rejected, abandoned-fork votes counted → conflicting roots
						// finalized across nodes). For linear extensions (no reorg)
						// this is a no-op and the SetSlotBlockRoot below records the
						// new head's own slot.
						// R30 (2026-10-30): commitHeadSwitchLocked already re-anchored the
						// abandoned range (or refused the switch, in which case
						// shouldSwitch is false and nothing here runs). Every write below
						// therefore belongs to a branch this node's own finality accepts.
						// P0-3 FIX (2026-07-13): Record per-slot block root for GOV-05 fix.
						// This allows the Review Chamber to classify attestations against
						// the correct canonical block for each slot, not just the epoch boundary.
						// AUDIT (2026) CORE B-1 FIX: Only record per-slot/epoch block roots
						// when the block becomes the canonical chain head (shouldSwitch=true).
						// Previously, SetSlotBlockRoot was called for every imported block
						// including non-canonical forks, allowing an attacker who controls
						// import order to overwrite the canonical slot root with a fork root,
						// flipping the finality canonical root.
						n.blockProducer.QPOS().SetSlotBlockRoot(blk.Header.Slot, blockHash)
						// R106-FINALITY-SYNC (2026-09-02) FIX: adopt the checkpoint epochs the
						// header carries. Finality lives only in memory (see
						// AdoptHeaderFinality); without this a restarted / non-sealer node
						// rejects every live attestation (Source.Epoch > local justifiedEpoch)
						// and reports finalizedEpoch=0 forever. Same anchor position + same
						// canonical-head gating as SetSlotBlockRoot, mirroring R54-ACC's
						// header-derived SetEpochVRFAccumulator one line below.
						// R30 F8 (2026-10-30): routed through adoptHeaderFinality so an
						// out-of-bounds claim (only possible from data stored before the
						// validator rule) is refused instead of ratcheting the floor.
						n.adoptHeaderFinality(n.blockProducer.QPOS(), blk.Header, blockHash)
						// R54-ACC (2026-08-07): Record the per-epoch VRF accumulator
						// from the ON-CHAIN header value. This assignment is
						// idempotent and path-independent, so it is safe to run
						// unconditionally (produce, sync, reorg). The old XOR-based
						// AccumulateVRFOutput was gated by isLinearExtension and
						// recomputed by the re-anchor plan, and any
						// asymmetry between those paths diverged the accumulator →
						// different proposer → chain fork. The header value is
						// identical on every node, so this converges deterministically.
						n.blockProducer.QPOS().SetEpochVRFAccumulator(blk.Header.Epoch, blk.Header.VRFAccumulator)
						if blk.Header.RANDAOReveal != (types.Hash{}) {
							if blk.Header.Slot%consensus.SlotsPerEpoch == 0 {
								n.blockProducer.QPOS().SetEpochBlockRoot(blk.Header.Epoch, blockHash)
							}
							n.blockProducer.ensureEpochStateForBlock(blk.Header)
							vs := n.blockProducer.QPOS().GetValidatorSet()
							validatorIdx := -1
							if vs != nil {
								validatorIdx = vs.GetValidatorIndex(blk.Header.ProposerAddr)
							}
							if validatorIdx >= 0 {
								// SECURITY (audit CORE-04 + R4-CORE-01): UpdateRANDAO still
								// fails because CommitRANDAO was never called (dead code).
								// The shuffle seed now uses the previous epoch's VRF
								// accumulator (set via AccumulateVRFOutput above) for
								// unpredictability, not randaoMix. This UpdateRANDAO call
								// is retained for forward compatibility but its error is
								// expected and safely ignored.
								_ = n.blockProducer.QPOS().UpdateRANDAO(blk.Header.RANDAOReveal, blk.Header.Epoch, validatorIdx)
							}
						}
					}

					if shouldSwitch && n.blockProducer != nil {
						n.blockProducer.onCanonicalBlockImported(blk.Header)
					}

					// P1-T8 (2026-07-14): Persist ministry state at epoch boundaries.
					// Non-fatal: persistence errors are logged but do not halt block processing.
					if shouldSwitch && blk.Header.Slot%consensus.SlotsPerEpoch == 0 {
						if n.ministryStateStore != nil && n.ministryRegistry != nil {
							if err := n.ministryStateStore.SaveAll(n.ministryRegistry, blk.Header.Epoch); err != nil {
								nodeLog.Warn("MinistryStateStore.SaveAll failed at epoch %d: %v", blk.Header.Epoch, err)
							}
						}
					}

					if time.Since(lastProgressLog) >= 10*time.Second {
						isSyncing := n.syncer != nil && n.syncer.IsSyncing()
						n.syncBufMu.Lock()
						bufLen := len(n.syncBuf)
						n.syncBufMu.Unlock()
						nodeLog.Info("blockInsertLoop: processed %d blocks, latest=%d, bufLen=%d, syncing=%v",
							insertCount, height, bufLen, isSyncing)
						lastProgressLog = time.Now()
					}

					// Disable syncing mode once sync completes. This re-enables
					// strict election verification for all subsequent blocks.
					if n.syncer != nil && !n.syncer.IsSyncing() {
						n.mu.RLock()
						syncingMode := n.blockValidator.IsSyncingMode()
						n.mu.RUnlock()
						if syncingMode {
							nodeLog.Info("Sync complete: disabling syncing mode, re-enabling election verification at height %d", height)
							n.blockValidator.SetSyncingMode(false)
						}
					}
				}
				// R39-P3-03 (2026-08-02) FIX: this block insert was
				// completed without panicking — reset the panic
				// counter so a future panic-burst starts from 0.
				// Without this reset, a single bad-patch-of-blocks early
				// in the node's life would accumulate toward the
				// restart threshold during otherwise-healthy operation,
				// making the threshold effectively a "lifetime crash
				// budget" rather than a "consecutive-panic budget".
				// The audit's intent is the latter — a malicious peer
				// SUSTAINED attack triggers the restart; a one-off
				// early bad patch doesn't.
				//
				// The Store(0) is on the atomic.Uint64 itself (not a
				// mutex), so this is lock-free and O(1) — no contention
				// with the per-iteration panic-increment path.
				n.blockInsertPanicCount.Store(0)
				// R60-SYNC (2026-08-18): record the successful insert so
				// takeNextBlock's stall gate sees forward progress. This is
				// the ONLY place lastBlockInsert advances; a buffer full of
				// parentless blocks (parents not yet arrived) does NOT
				// advance it, so a genuinely stuck node still triggers the
				// deadlock clear after the stall window.
				n.lastBlockInsert = time.Now()
			}() // NODE-P0-01: close per-iteration recover wrapper
		}
	}
}

// shouldProcessP2PTx decides whether a tx arriving via p2p should be admitted to the batch (BatchAdd).
//
// FIX: the set of types returning true is enumerated explicitly; unknown types
// fail-closed. Since this fix, stake/unstake are allowed back in via p2p,
// with safety provided by canonical VerifyTransactionAuthorization inside
// BatchValidateWithState (ComputeStakeAuthorizationHash domain + “To“
// contract binding + pubkey↔From binding + chainId binding; see txpool/validator.go).
func shouldProcessP2PTx(tx *encoding.Transaction) bool {
	if tx == nil {
		return false
	}
	switch tx.Type {
	case encoding.TxTypeTransfer,
		encoding.TxTypeContract,
		encoding.TxTypeCreate,
		encoding.TxTypeDynamicFee,
		encoding.TxTypeCommit,
		encoding.TxTypeStake,   // canonical auth check passed → admit to pool
		encoding.TxTypeUnstake: // same as above
		return true
	case encoding.TxTypeWithdrawUnstake:
		// GHSA-75m6-p68m-v953: canonical SigningHash authorization check passed
		// (encoding.VerifyTransactionAuthorization) -> admit to pool.
		return true
	case encoding.TxTypeValidatorKey: // R131: validator key-control ops
		return true
	default:
		// Privacy (ZK-proof path), MultiSig (requires roster), Blob (unsupported) —
		// each has its own dedicated channel; must not enter the pool via generic tx gossip.
		return false
	}
}

// txProcessingLoop processes incoming transactions in batches.
// TPS FIX: Collects up to 100 txs (or 10ms worth) and processes them together,
// enabling parallel Dilithium3 signature verification via BatchValidateWithState.
// This prevents txCh overflow when large batches arrive via P2P batch messages.
func (n *Node) txProcessingLoop() {
	defer n.wg.Done()
	// R32-P1-03 FIX (2026-07-28): top-level panic recovery so a panic in
	// batch validation, signature verification, or pool insertion cannot
	// kill the tx-processing goroutine and stall tx propagation.
	defer func() {
		if r := recover(); r != nil {
			nodeLog.Error("txProcessingLoop: top-level panic recovered (loop terminated): %v", r)
		}
	}()

	txCh := n.p2pHost.SubscribeTransactions()

	const (
		maxBatchSize  = 100
		flushInterval = 10 * time.Millisecond
	)

	batch := make([]*encoding.Transaction, 0, maxBatchSize)
	batchData := make([][]byte, 0, maxBatchSize) // raw data for re-broadcast
	timer := time.NewTimer(flushInterval)
	defer timer.Stop()

	flush := func() {
		if len(batch) == 0 {
			return
		}
		// Batch add to pool — uses parallel signature verification
		errs := n.txPool.BatchAdd(batch)
		added := 0
		for _, err := range errs {
			if err == nil {
				added++
			}
		}
		nodeLog.Info("[txProcessingLoop] P2P txs: received=%d added=%d", len(batch), added)
		// Re-broadcast successful txs to other peers
		if bc := n.p2pHost.Broadcaster(); bc != nil {
			for i, err := range errs {
				if err == nil {
					// TPS OPTIMIZATION: Store in CompactTxManager so peers can
					// request this tx by hash instead of receiving full 5.5KB.
					if ct := n.p2pHost.CompactTx(); ct != nil {
						txHash := p2p.HashData(batchData[i])
						ct.StoreTx(txHash, batchData[i])
					}
					if err := bc.BroadcastTransaction(context.Background(), batchData[i]); err != nil {
						nodeLog.Debug("Failed to broadcast transaction: %v", err)
					}
				}
			}
		}
		// Publish new transaction events for real-time subscribers (GraphQL, WS, etc.)
		if n.eventBus != nil {
			for i, err := range errs {
				if err == nil {
					// NODE-P2-02 FIX (R31, 2026-07-28): log EventBus.Post errors so
					// stale WS/GraphQL subscribers can be diagnosed.
					if postErr := n.eventBus.Post(NewTxEvent{Tx: batch[i]}); postErr != nil {
						nodeLog.Warn("EventBus.Post(NewTxEvent) failed: %v", postErr)
					}
				}
			}
		}
		batch = batch[:0]
		batchData = batchData[:0]
	}

	for {
		select {
		case <-n.ctx.Done():
			flush()
			return
		case txData := <-txCh:
			tx, err := encoding.UnmarshalTransaction(txData)
			if err != nil {
				continue
			}
			// FIX: previously stake/unstake were dropped at the p2p entry point.
			//
			// Historically (2026-07-30) stake/unstake transactions received via
			// p2p were unconditionally dropped, on the assumption that "stake
			// txs are only created via local RPC (qau_stake/qau_unstake) and
			// propagate via blocks, not tx gossip". That assumption is false
			// for non-validator RPC gateways: their transactions can reach
			// validators only through gossip, so dropping them can strand the
			// transactions permanently in the gateway pool.
			//
			// Since the previous authorization hardening, BatchValidateWithState
			// already runs the canonical VerifyTransactionAuthorization for
			// stake/unstake (ComputeStakeAuthorizationHash domain + To
			// contract binding + pubkey↔From binding + chainId binding), and
			// forged stake txs are now rejected at pool admission — the old
			// drop-on-arrival is no longer a defense, it was a fatal block
			// on the staking feature. The type whitelist (shouldProcessP2PTx)
			// remains to keep fail-closed behavior for unknown types.
			if !shouldProcessP2PTx(tx) {
				nodeLog.Debug("[txProcessingLoop] dropping p2p tx from=%x type=%d", tx.From[:8], tx.Type)
				continue
			}
			batch = append(batch, tx)
			batchData = append(batchData, txData)
			if len(batch) >= maxBatchSize {
				flush()
				timer.Reset(flushInterval)
			}
		case <-timer.C:
			flush()
			timer.Reset(flushInterval)
		}
	}
}

// statusProcessingLoop processes incoming status messages from peers
func (n *Node) statusProcessingLoop() {
	defer n.wg.Done()
	// R32-P1-03 FIX (2026-07-28): top-level panic recovery so a panic in
	// status decoding or peer-state update cannot kill this goroutine and
	// stall sync-status propagation.
	defer func() {
		if r := recover(); r != nil {
			nodeLog.Error("statusProcessingLoop: top-level panic recovered (loop terminated): %v", r)
		}
	}()

	statusCh := n.p2pHost.SubscribeStatus()
	for {
		select {
		case <-n.ctx.Done():
			return
		case pm := <-statusCh:
			// Per-message recover: a malformed status payload must not
			// terminate the loop.
			// GHOST-HEIGHT FIX (2026-08-06): statusCh now carries the peerID
			// (PeerMessage) so the syncer can track per-peer heights and let
			// highestKnown decay to the current network tip.
			func() {
				defer func() {
					if r := recover(); r != nil {
						nodeLog.Error("statusProcessingLoop: message panic recovered: %v", r)
					}
				}()
				n.handleIncomingStatus(pm.Payload, pm.From, pm.Authenticated)
			}()
		}
	}
}

// syncResponseProcessingLoop dispatches extended sync protocol responses to
// the syncer (ETHEREUM-PARITY SYNC, 2026-08-13). Responses arrive typed via
// SubscribeSyncResponses; each kind maps to one syncer handler.
func (n *Node) syncResponseProcessingLoop() {
	defer n.wg.Done()
	defer func() {
		if r := recover(); r != nil {
			nodeLog.Error("syncResponseProcessingLoop: top-level panic recovered (loop terminated): %v", r)
		}
	}()

	respCh := n.p2pHost.SubscribeSyncResponses()
	for {
		select {
		case <-n.ctx.Done():
			return
		case pm, ok := <-respCh:
			if !ok {
				return
			}
			func() {
				defer func() {
					if r := recover(); r != nil {
						nodeLog.Error("syncResponseProcessingLoop: message panic recovered: %v", r)
					}
				}()
				if n.syncer == nil {
					return
				}
				switch pm.Type {
				case p2p.MsgTypeSnapStateResp:
					if resp, err := p2p.DecodeSnapStateResponse(pm.Payload); err == nil {
						n.syncer.HandleSnapStateResponse(pm.From, resp)
					}
				case p2p.MsgTypeSnapStorageResp:
					if resp, err := p2p.DecodeSnapStorageResponse(pm.Payload); err == nil {
						n.syncer.HandleSnapStorageResponse(pm.From, resp)
					}
				case p2p.MsgTypeSnapBytecodeResp:
					if resp, err := p2p.DecodeSnapBytecodeResponse(pm.Payload); err == nil {
						n.syncer.HandleSnapBytecodeResponse(pm.From, resp)
					}
				case p2p.MsgTypeHeaderResp:
					if resp, err := p2p.DecodeHeaderResponse(pm.Payload); err == nil {
						n.syncer.HandleHeaderResponse(resp)
					}
				case p2p.MsgTypeReceiptResp:
					if resp, err := p2p.DecodeReceiptResponse(pm.Payload); err == nil {
						n.syncer.HandleReceiptResponse(resp)
					}
				}
			}()
		}
	}
}

// attestationProcessingLoop processes incoming attestations/votes from peers
func (n *Node) attestationProcessingLoop() {
	defer n.wg.Done()
	// R32-P1-03 FIX (2026-07-28): top-level panic recovery so a panic in
	// attestation decoding or vote counting cannot kill this goroutine and
	// stall consensus voting.
	defer func() {
		if r := recover(); r != nil {
			nodeLog.Error("attestationProcessingLoop: top-level panic recovered (loop terminated): %v", r)
		}
	}()

	voteCh := n.p2pHost.SubscribeVotes()
	for {
		select {
		case <-n.ctx.Done():
			return
		case attData := <-voteCh:
			// Per-message recover: a malformed attestation must not
			// terminate the loop.
			func() {
				defer func() {
					if r := recover(); r != nil {
						nodeLog.Error("attestationProcessingLoop: message panic recovered: %v", r)
					}
				}()
				n.handleIncomingAttestation(attData)
			}()
		}
	}
}

// handleIncomingAttestation handles an incoming attestation from a peer
func (n *Node) handleIncomingAttestation(data []byte) {
	if len(data) < 60 { // Minimum attestation size
		if consensus.FinalityDiagEnabled() {
			nodeLog.Warn("[finality-diag] inbound attestation too short: %d bytes", len(data))
		}
		return
	}

	// Parse attestation
	att, err := n.parseAttestation(data)
	if err != nil {
		if consensus.FinalityDiagEnabled() {
			nodeLog.Warn("[finality-diag] parseAttestation failed: %v (len=%d)", err, len(data))
		}
		return
	}

	// Process attestation in block producer's QPOS engine
	if n.blockProducer != nil && n.blockProducer.QPOS() != nil {
		if err := n.blockProducer.QPOS().ProcessAttestation(att); err != nil {
			// Ignore duplicate or invalid attestations
			if consensus.FinalityDiagEnabled() {
				// Rate-limit: remote duplicates are the common case; only
				// surface NON-duplicate rejections (a duplicate means the
				// remote attestation WAS received — exactly what the
				// finality-9289 diagnosis needs to distinguish).
				if !errors.Is(err, consensus.ErrDuplicateAttestation) {
					nodeLog.Warn("[finality-diag] ProcessAttestation rejected slot=%d validator=%d: %v",
						att.Slot, att.ValidatorIndex, err)
				} else {
					nodeLog.Debug("[finality-diag] duplicate attestation slot=%d validator=%d (received OK)",
						att.Slot, att.ValidatorIndex)
				}
			}
			return
		}
		// P1-2: Forward to ReviewChamber for block approval tracking.
		qpos := n.blockProducer.QPOS()
		if qpos.HasChambers() {
			coordinator := qpos.GetChambersCoordinator()
			if coordinator != nil {
				review := coordinator.GetReviewChamber()
				if review != nil {
					// NODE-P2-02 FIX (R31, 2026-07-28): log review processing errors
					// instead of silently discarding. ReviewChamber failures affect
					// block approval tracking and consensus sync diagnostics.
					if err := review.ProcessReviewAttestation(att); err != nil {
						// R95-ATTEST-LOGLEVEL (2026-08-30): the slot proposer
						// broadcasts an attestation for its own block every slot and
						// CanAttest correctly refuses it, so this fired ~1x/slot
						// (7,200/day/node) and buried actionable warnings. The
						// identical call in block_producer.go already logs at Debug;
						// match it for the routine case only, keeping real faults at
						// Warn. Classified by sentinel, never by message text.
						if errors.Is(err, consensus.ErrNotInReviewChamber) {
							nodeLog.Debug("ProcessReviewAttestation refused slot %d (validator=%d): %v", att.Slot, att.ValidatorIndex, err)
						} else {
							nodeLog.Warn("ProcessReviewAttestation failed for slot %d (validator=%d): %v", att.Slot, att.ValidatorIndex, err)
						}
					}
				}
			}
		}
		// Publish new attestation event for real-time subscribers (GraphQL, WS, etc.)
		if n.eventBus != nil {
			// NODE-P2-02 FIX (R31, 2026-07-28): log EventBus.Post errors for diagnosis.
			if err := n.eventBus.Post(NewAttestationEvent{Attestation: att}); err != nil {
				nodeLog.Warn("EventBus.Post(NewAttestationEvent) failed for slot %d: %v", att.Slot, err)
			}
		}
	}
}

// CheckpointManager returns the node's checkpoint manager
func (n *Node) CheckpointManager() *consensus.CheckpointManager {
	return n.checkpointManager
}

// checkpointProcessingLoop processes incoming checkpoint signature and request messages
func (n *Node) checkpointProcessingLoop() {
	defer n.wg.Done()
	// R32-P1-03 FIX (2026-07-28): top-level panic recovery so a panic in
	// checkpoint decoding or signature verification cannot kill this
	// goroutine and stall checkpoint finalization.
	defer func() {
		if r := recover(); r != nil {
			nodeLog.Error("checkpointProcessingLoop: top-level panic recovered (loop terminated): %v", r)
		}
	}()

	checkpointCh := n.p2pHost.SubscribeCheckpoint()
	for {
		select {
		case <-n.ctx.Done():
			return
		case data := <-checkpointCh:
			// Per-message recover: a malformed checkpoint message must not
			// terminate the loop.
			func() {
				defer func() {
					if r := recover(); r != nil {
						nodeLog.Error("checkpointProcessingLoop: message panic recovered: %v", r)
					}
				}()
				n.handleIncomingCheckpointMessage(data)
			}()
		}
	}
}

// handleIncomingCheckpointMessage handles a checkpoint signature or request
func (n *Node) handleIncomingCheckpointMessage(data []byte) {
	// Try to decode as checkpoint signature first (min 104 bytes)
	if len(data) >= 104 {
		sigMsg, err := p2p.DecodeCheckpointSig(data)
		if err == nil {
			n.handleCheckpointSig(sigMsg)
			return
		}
	}

	// Try to decode as checkpoint request (8 bytes)
	if len(data) >= 8 {
		reqMsg, err := p2p.DecodeCheckpointReq(data)
		if err == nil {
			n.handleCheckpointReq(reqMsg)
			return
		}
	}
}

// handleCheckpointSig handles a received checkpoint signature from a peer
func (n *Node) handleCheckpointSig(msg *p2p.CheckpointSigMessage) {
	if n.checkpointManager == nil {
		return
	}

	err := n.checkpointManager.AddCheckpointSignature(
		msg.ValidatorAddr,
		msg.Signature,
		msg.Height,
		msg.BlockHash,
	)
	if err != nil {
		nodeDebugLog("Checkpoint sig rejected: height=%d from=%x err=%v",
			msg.Height, msg.ValidatorAddr[:8], err)
		return
	}

	// Try to finalize the checkpoint if enough signatures collected
	cp, err := n.checkpointManager.FinalizeCheckpoint()
	if err != nil {
		// Not enough signatures yet — normal
		return
	}

	nodeLog.Info("Checkpoint FINALIZED at height %d (epoch %d) with %d signatures",
		cp.Height, cp.Epoch, len(cp.Signatures))
}

// handleCheckpointReq handles a checkpoint request from a peer
func (n *Node) handleCheckpointReq(msg *p2p.CheckpointReqMessage) {
	if n.checkpointManager == nil || n.blockStore == nil {
		return
	}

	// Check if we have a finalized checkpoint at this height
	cp, err := n.checkpointManager.GetCheckpoint(msg.Height)
	if err != nil || cp == nil {
		return
	}

	// Get the block to provide block hash and state root
	blk, err := n.blockStore.GetBlockByHeight(msg.Height)
	if err != nil || blk == nil || blk.Header == nil {
		return
	}

	blockHash := block.ComputeBlockHash(blk.Header)

	// broadcast our checkpoint signature for this height
	if n.blockProducer != nil && n.blockProducer.QPOS() != nil && n.blockProducer.ValidatorKey() != nil {
		// Re-sign and broadcast
		n.broadcastCheckpointSignature(msg.Height, blockHash, blk.Header.StateRoot)
	}
}

// broadcastCheckpointSignature creates and broadcasts our checkpoint signature
func (n *Node) broadcastCheckpointSignature(height uint64, blockHash, stateRoot types.Hash) {
	if n.checkpointManager == nil || n.blockProducer == nil {
		return
	}

	bp := n.blockProducer
	if bp.ValidatorKey() == nil {
		return
	}

	// Build a temporary checkpoint object to compute its hash
	cp := &consensus.Checkpoint{
		Height:    height,
		BlockHash: blockHash,
		StateRoot: stateRoot,
		Timestamp: time.Now().Unix(),
		Epoch:     height / n.checkpointManager.Config().CheckpointInterval,
	}

	cpHash := cp.Hash()
	sig, err := bp.ValidatorKey().Sign(cpHash[:])
	if err != nil {
		nodeLog.Error("Failed to sign checkpoint at height %d: %v", height, err)
		return
	}

	// Add our own signature locally
	if err := n.checkpointManager.AddCheckpointSignature(bp.ValidatorAddr(), sig, height, blockHash); err != nil {
		nodeLog.Warn("Failed to add local checkpoint signature at height %d: %v", height, err)
	}

	// Broadcast to peers
	sigMsg := &p2p.CheckpointSigMessage{
		Height:        height,
		BlockHash:     blockHash,
		StateRoot:     stateRoot,
		Epoch:         cp.Epoch,
		ValidatorAddr: bp.ValidatorAddr(),
		Signature:     sig,
	}

	encoded := p2p.EncodeCheckpointSig(sigMsg)
	ctx, cancel := context.WithTimeout(n.ctx, 5*time.Second)
	defer cancel()
	if err := n.p2pHost.BroadcastCheckpointSignature(ctx, encoded); err != nil {
		nodeDebugLog("Failed to broadcast checkpoint sig at height %d: %v", height, err)
	}
}

// checkpointRecoveryMonitor periodically checks if the node is stuck at a checkpoint
// height and automatically requests missing checkpoint signatures from peers.
// This prevents the "stuck at 1024" scenario where blocks stop being produced
// because the checkpoint hasn't been finalized.
const checkpointRecoveryInterval = 15 * time.Second
const checkpointStallThreshold = 120 * time.Second // 2 minutes without new blocks

func (n *Node) checkpointRecoveryMonitor() {
	defer n.wg.Done()
	// NODE-P2-01 FIX (R31, 2026-07-28): top-level panic recovery so a single
	// unrecovered panic cannot silently disable checkpoint stall detection.
	defer func() {
		if r := recover(); r != nil {
			nodeLog.Error("checkpointRecoveryMonitor: top-level panic recovered (monitor terminated): %v", r)
		}
	}()

	ticker := time.NewTicker(checkpointRecoveryInterval)
	defer ticker.Stop()

	var lastHeight uint64
	var lastHeightTime time.Time
	var checkpointRequested map[uint64]bool // track which heights we've already requested

	for {
		select {
		case <-n.ctx.Done():
			return
		case <-ticker.C:
		}
		// NODE-P2-01 FIX (R31, 2026-07-28): per-tick recover. A panic in
		// checkpointManager.GetStats, requestCheckpointSignatures, or p2pHost
		// interaction must not terminate stall detection — the next tick
		// should retry. `continue` statements inside the wrapper become
		// `return` from the anonymous function, preserving loop semantics.
		func() {
			defer func() {
				if r := recover(); r != nil {
					nodeLog.Error("checkpointRecoveryMonitor: tick panic recovered (continuing): %v", r)
				}
			}()

			if n.checkpointManager == nil || n.p2pHost == nil {
				return
			}

			n.mu.Lock()
			if n.currentBlock == nil {
				n.mu.Unlock()
				return
			}
			currentHeight := n.currentBlock.Header.Height
			n.mu.Unlock()

			// Track height changes
			if currentHeight != lastHeight {
				lastHeight = currentHeight
				lastHeightTime = time.Now()
				if checkpointRequested != nil {
					checkpointRequested = nil // reset on progress
				}
				return
			}

			// Check if we're stalled
			if time.Since(lastHeightTime) < checkpointStallThreshold {
				return
			}

			// We're stalled — check if it's a checkpoint issue
			stats := n.checkpointManager.GetStats(currentHeight)
			if stats == nil {
				return
			}

			nodeLog.Warn("checkpointRecoveryMonitor: node stalled at height %d for %v (latestCP=%d, pendingSigs=%d)",
				currentHeight, time.Since(lastHeightTime).Round(time.Second), stats.LatestHeight, stats.PendingSignatures)

			// Request checkpoint signatures for the next checkpoint height
			nextCheckpointHeight := ((currentHeight / 1000) + 1) * 1000

			// Also request for any checkpoint height near us
			heightsToRequest := []uint64{nextCheckpointHeight}
			if currentHeight%1000 < 100 {
				// We're near a checkpoint boundary, also request the current one
				cpHeight := (currentHeight / 1000) * 1000
				if cpHeight > 0 && cpHeight > stats.LatestHeight {
					heightsToRequest = append(heightsToRequest, cpHeight)
				}
			}

			if checkpointRequested == nil {
				checkpointRequested = make(map[uint64]bool)
			}

			for _, cpHeight := range heightsToRequest {
				if checkpointRequested[cpHeight] {
					continue // already requested
				}
				checkpointRequested[cpHeight] = true

				nodeLog.Info("checkpointRecoveryMonitor: requesting checkpoint signatures for height %d", cpHeight)
				n.requestCheckpointSignatures(cpHeight)
			}
		}()
	}
}

// requestCheckpointSignatures broadcasts a checkpoint request to all peers.
func (n *Node) requestCheckpointSignatures(height uint64) {
	if n.p2pHost == nil {
		return
	}

	reqMsg := &p2p.CheckpointReqMessage{
		Height: height,
	}

	encoded := p2p.EncodeCheckpointReq(reqMsg)
	ctx, cancel := context.WithTimeout(n.ctx, 3*time.Second)
	defer cancel()
	if err := n.p2pHost.BroadcastCheckpointRequest(ctx, encoded); err != nil {
		nodeDebugLog("Failed to broadcast checkpoint request for height %d: %v", height, err)
	} else {
		nodeLog.Info("Checkpoint signature request broadcast for height %d", height)
	}
}

// parseAttestation parses attestation data from P2P message.
// audit-fix L-5: uses encoding/binary for consistent, readable byte parsing.
func (n *Node) parseAttestation(data []byte) (*consensus.Attestation, error) {
	// Minimum size: slot(8) + blockRoot(32) + sourceEpoch(8) + sourceRoot(32) +
	//               targetEpoch(8) + targetRoot(32) + validatorIdx(4) + keyVersion(8) + sigLen(2)
	minSize := 8 + 32 + 8 + 32 + 8 + 32 + 4 + 8 + 2
	if len(data) < minSize {
		return nil, fmt.Errorf("attestation data too short: got %d, need at least %d", len(data), minSize)
	}

	att := &consensus.Attestation{}
	offset := 0

	// Slot (8 bytes)
	att.Slot = binary.BigEndian.Uint64(data[offset:])
	offset += 8

	// BeaconBlockRoot (32 bytes)
	copy(att.BeaconBlockRoot[:], data[offset:offset+32])
	offset += 32

	// SourceEpoch (8 bytes)
	att.Source.Epoch = binary.BigEndian.Uint64(data[offset:])
	offset += 8

	// SourceRoot (32 bytes)
	copy(att.Source.Root[:], data[offset:offset+32])
	offset += 32

	// TargetEpoch (8 bytes)
	att.Target.Epoch = binary.BigEndian.Uint64(data[offset:])
	offset += 8

	// TargetRoot (32 bytes)
	copy(att.Target.Root[:], data[offset:offset+32])
	offset += 32

	// audit-fix R2-L2: validate ValidatorIndex range to prevent negative
	// values from uint32 overflow on 32-bit platforms.
	rawIdx := binary.BigEndian.Uint32(data[offset:])
	if rawIdx > 0x7FFFFFFF {
		return nil, fmt.Errorf("validator index %d exceeds max int32", rawIdx)
	}
	att.ValidatorIndex = int(rawIdx)
	offset += 4

	// KeyVersion (8 bytes) — CRITICAL for signature verification
	att.KeyVersion = binary.BigEndian.Uint64(data[offset:])
	offset += 8

	// Signature length (2 bytes) + signature
	if offset+2 > len(data) {
		return nil, fmt.Errorf("attestation data truncated")
	}
	sigLen := int(binary.BigEndian.Uint16(data[offset:]))
	offset += 2

	if offset+sigLen > len(data) {
		return nil, fmt.Errorf("attestation signature truncated")
	}
	att.Signature = make([]byte, sigLen)
	copy(att.Signature, data[offset:offset+sigLen])

	return att, nil
}

// handleIncomingStatus handles an incoming status message from a peer
func (n *Node) handleIncomingStatus(data []byte, from p2p.PeerID, authenticated bool) {
	nodeLog.Info("Received status message, data_len=%d", len(data))

	status, err := p2p.DecodeStatusMessage(data)
	if err != nil {
		nodeLog.Error("Failed to decode status message: %v", err)
		return
	}

	nodeLog.Info("Peer status: height=%d, network=%d, authenticated=%v", status.BestHeight, status.NetworkID, authenticated)

	if n.syncer != nil {
		n.syncer.HandleStatusMessage(status, from, authenticated)
	} else {
		nodeLog.Warn("handleIncomingStatus: syncer is nil!")
	}
}

// slotReanchorPlan is the outcome of walking a reorg back to its common
// ancestor: everything the QPOS needs to clean the abandoned range, derived
// WITHOUT touching QPOS state (R30, 2026-10-30).
//
// Building the plan is separate from applying it because the fork choice has to
// decide whether to adopt a head BEFORE it commits it: a reorg whose abandoned
// range starts at or below the local finality floor must be refused outright
// (consensus refuses it inside reanchorSlotRoots), and refusing after the head
// had already been switched would leave the head and the canonical roots
// describing different chains. The same plan is then applied verbatim, so the
// decision and the write can never disagree.
type slotReanchorPlan struct {
	roots         map[uint64]types.Hash
	vrfAccUpdates map[uint64]types.Hash
	bounds        consensus.ReanchorBounds

	ancestorSlot     uint64
	newHeadSlot      uint64
	replacedHeadSlot uint64
}

// planSlotReanchor walks the new canonical head back to the common ancestor
// with the old (replaced) head and derives the re-anchoring the QPOS must
// perform (AUDIT R4-CORE-02, 2026-07-15). Pure: it reads the block store only.
//
// Without this, a multi-block reorg leaves slotBlockRoots[reorged_slot]
// pointing at the abandoned fork's roots (SetSlotBlockRoot only records the
// new head's OWN slot). tryUpdateFinality then reads those stale roots and
// rejects honest attestations targeting the new canonical block while
// counting abandoned-fork votes → finality stalls or finalizes conflicting
// roots across nodes with different import orders (accountable safety
// failure).
//
// Returns nil when nothing can go stale: linear extension (the new head's
// parent IS the old head — the caller's SetSlotBlockRoot covers it), or a
// missing input.
//
// The walk is bounded by maxReorgDepth (2 epochs / 64 slots). Reorgs deeper
// than this are extremely unusual; if encountered, we re-anchor what we can
// and log a warning — the affected deep slots' attestations may be
// miscounted, but this is strictly better than leaving ALL reorged slots
// stale (the pre-fix behavior).
func planSlotReanchor(
	bs *block.BlockStore,
	newHead *encoding.Block,
	newHeadHash types.Hash,
	oldHead *encoding.Block,
	oldHeadHash types.Hash,
) *slotReanchorPlan {
	return planSlotReanchorWithHint(bs, newHead, newHeadHash, oldHead, oldHeadHash, nil)
}

// reanchorAncestorHint is a common ancestor the CALLER can still observe even
// though the old head's ancestry is gone (its blocks were already deleted).
//
// R30 F15 (2026-10-30): after a store truncation the old head and its parents no
// longer exist, so the old-chain walk in planSlotReanchor fails and the plan
// degrades to "abandoned range starts at the newest block we walked" — which is
// up to 64 slots below the new head and therefore always reaches below the
// finality floor. Every head switch on a truncated store was then vetoed and the
// node kept a head pointing at a deleted block until a restart. When the store
// still holds the block the new head descends from, that block IS the ancestor,
// so the caller supplies it instead of giving up.
type reanchorAncestorHint struct {
	slot uint64
	hash types.Hash
}

func planSlotReanchorWithHint(
	bs *block.BlockStore,
	newHead *encoding.Block,
	newHeadHash types.Hash,
	oldHead *encoding.Block,
	oldHeadHash types.Hash,
	hint *reanchorAncestorHint,
) *slotReanchorPlan {
	if bs == nil || newHead == nil || oldHead == nil {
		return nil
	}
	// Linear extension: new head's parent IS the old head → no stale roots
	// can exist. Skip the walk entirely.
	if newHead.Header.ParentHash == oldHeadHash {
		return nil
	}

	const maxReorgDepth = 2 * consensus.SlotsPerEpoch // 64 slots

	// Walk the NEW chain back from newHead, collecting (slot → root) pairs.
	// We also record each hash so we can detect the common ancestor when
	// walking the old chain.
	type segEntry struct {
		slot       uint64
		hash       types.Hash
		epoch      uint64
		vrf        types.Hash
		acc        types.Hash // on-chain per-epoch VRF accumulator (header)
		parentHash types.Hash
	}
	newChain := make([]segEntry, 0, maxReorgDepth)
	newHashSlots := make(map[types.Hash]uint64, maxReorgDepth)

	cur := newHead
	curHash := newHeadHash
	for i := 0; i < maxReorgDepth; i++ {
		newChain = append(newChain, segEntry{slot: cur.Header.Slot, hash: curHash, epoch: cur.Header.Epoch, vrf: cur.Header.VRFValue, acc: cur.Header.VRFAccumulator, parentHash: cur.Header.ParentHash})
		newHashSlots[curHash] = cur.Header.Slot
		if cur.Header.Height == 0 {
			break // genesis reached
		}
		parent, err := bs.GetBlock(cur.Header.ParentHash)
		if err != nil || parent == nil {
			break
		}
		cur = parent
		curHash = block.ComputeBlockHash(parent.Header)
	}

	// Walk the OLD chain back to find the common ancestor: the first hash
	// that also appears in the new chain. Everything on the new chain ABOVE
	// that ancestor needs re-anchoring.
	//
	// The ancestor's own hash is captured too (R29, 2026-10-30): it is the
	// canonical tip every abandoned slot fell back to, so it is the correct
	// checkpoint value for an epoch the new chain does not reach yet.
	ancestorSlot, found := uint64(0), false
	ancestorHash := types.Hash{}
	// R55-ACC-ONCHAIN (2026-08-07): We no longer collect the old chain's
	// segment to zero out abandoned-fork VRF accumulators — see the comment
	// at the newAcc construction below. The walk below is retained solely to
	// locate the common ancestor.
	cur = oldHead
	curHash = oldHeadHash
	for i := 0; i < maxReorgDepth; i++ {
		if s, ok := newHashSlots[curHash]; ok {
			ancestorSlot = s
			ancestorHash = curHash
			found = true
			break
		}
		if cur.Header.Height == 0 {
			break
		}
		parent, err := bs.GetBlock(cur.Header.ParentHash)
		if err != nil || parent == nil {
			break
		}
		cur = parent
		curHash = block.ComputeBlockHash(parent.Header)
	}

	if !found && hint != nil {
		// The old chain's ancestry is unavailable (truncated store). The hint is
		// only usable when it really is on the new chain: the roots map and the
		// clean range are both derived from the ancestor slot, so a stale hint
		// would understate the abandoned range.
		if s, ok := newHashSlots[hint.hash]; ok && s == hint.slot {
			ancestorSlot, ancestorHash, found = s, hint.hash, true
		}
	}

	if !found {
		// Common ancestor not within maxReorgDepth. Re-anchor the entire
		// walked new-chain segment as best-effort and warn — deep reorgs
		// are anomalous and may indicate an attack or a syncing node
		// importing a long fork.
		//
		// SHRD- (Info, 2026-07-17): This is a known best-effort
		// limitation. Slots deeper than maxReorgDepth (2 epochs / 64
		// slots) below the common ancestor are NOT re-anchored and may
		// remain stale in slotBlockRoots. This is acceptable because:
		//   1. Deep reorgs are anomalous (attack or sync-time long fork).
		//   2. The QTD finality layer (qtd_finality.go:458-470) still
		//      double-checks slot/epoch roots before sealing, so stale
		//      roots cannot be silently exploited.
		//   3. The warn log above provides operator visibility.
		// Recommended ops action: alert on this warn log and manually
		// investigate deep reorgs when they occur.
		nodeLog.Warn("R4-CORE-02: reorg deeper than %d blocks detected; re-anchoring %d slots as best-effort (deep slots may remain stale)",
			maxReorgDepth, len(newChain))
		ancestorSlot = 0
	}

	// Build the roots map: every slot on the new chain strictly above the
	// common ancestor. newChain[0] is the new head (newest); entries are
	// appended as we walk down, so iterate and include slots > ancestorSlot.
	roots := make(map[uint64]types.Hash, len(newChain))
	for _, e := range newChain {
		if e.slot > ancestorSlot {
			roots[e.slot] = e.hash
		}
	}
	// R29 (2026-10-30) FIX (auditor finding B1): an empty roots map is NOT a
	// reason to stop. It is precisely the pure head-rollback shape — the new
	// head is the common ancestor, so the new chain contributes no block above
	// it — and the slots in (ancestorSlot, oldHead.Slot] still hold the
	// abandoned chain's roots. Returning here left every one of them
	// classifying as canonical (and reporting as final) against a block the
	// rollback removed, with no later pass to correct it. The QPOS entry point
	// derives the range from the bounds in that case.

	// R54-ACC (2026-08-07): Derive the per-epoch VRF accumulator for every
	// epoch touched by this reorg directly from the NEW canonical chain's
	// block headers (on-chain, deterministic). newChain is ordered newest →
	// oldest, so the FIRST entry we see for a given epoch carries that
	// epoch's FULL accumulator (the last canonical block of the epoch).
	//
	// This replaces the old CONSENSUS-DETERMINISM FIX (2026-08-04) which
	// recomputed the accumulator by XOR-self-reflexivity from the abandoned
	// fork's local map value (qpos.GetEpochVRFAccumulator). That recompute
	// was path-dependent: once two nodes forked, their local accumulator
	// differed, so the reorg recompute propagated that divergence into the
	// new chain's accumulator → permanent fork. Reading the value the new
	// chain's own proposers wrote into their headers makes this a pure
	// function of the verified chain, identical on every node.
	//
	// R55-ACC-ONCHAIN (2026-08-07): We do NOT zero out epochs that appear on
	// the abandoned fork but not in newChain. During a deep reorg
	// (ancestorSlot == 0) or when the new chain cannot be walked back to the
	// common ancestor (bs.GetBlock returns nil because the node is still
	// re-syncing), newChain is incomplete; it may contain only the new head
	// block. Zeroing every epoch absent from that truncated newChain would
	// wipe the accumulator for epochs that do have canonical blocks, and since
	// those blocks are already finalized they never re-trigger
	// SetEpochVRFAccumulator on the head path. The accumulator would remain
	// zero and produce a divergent shuffle seed.
	//
	// The accumulator is therefore maintained EXCLUSIVELY by
	// SetEpochVRFAccumulator from on-chain header values (node.go head path
	// and block_producer.go). Here we only add the epochs the new chain
	// definitively contains; we never delete/zero any epoch. Any stale value
	// left after a reorg is corrected the moment a canonical block of that
	// epoch becomes the head. This is fail-safe: a stale (possibly fork)
	// accumulator is always safer than a wrongly-zeroed one, because the
	// former still originates from a header the node verified.
	newAcc := make(map[uint64]types.Hash)
	for _, e := range newChain {
		if e.slot <= ancestorSlot {
			break
		}
		if _, ok := newAcc[e.epoch]; !ok {
			newAcc[e.epoch] = e.acc
		}
	}

	// R27 (2026-10-30) FIX (auditor finding N1): the head being replaced must be
	// reported too. Fork choice can switch to an equal-height head at an earlier
	// slot (and sync rollbacks move the head backwards), so slots in
	// (newHeadSlot, oldHeadSlot] still hold the abandoned chain's roots. The
	// plain entry point would leave them there — their seals would keep
	// classifying as canonical against a live root and the RPCs would keep
	// reporting reorged-away blocks as final.
	//
	// R28 (2026-10-30) FIX (auditor findings R27-O1/R27-O3): also report the
	// common ancestor (so the slots the new chain SKIPPED between the ancestor
	// and its first re-anchored block are cleaned too) and the epoch checkpoint
	// the new chain implies for every epoch the reorg reaches into.
	//
	// The checkpoint of an epoch binds the chain tip at the START of that epoch
	// (R42-P3), so it is derived from the LOWEST-slot new-chain block of the
	// epoch: the block itself when it sits on the boundary slot, its parent
	// otherwise. newChain is ordered newest -> oldest, so later iterations
	// overwrite with lower slots and the final value is the epoch's first
	// canonical block. Epochs with no new-chain block above the ancestor are
	// absent from this map; the QPOS fills them from AncestorHash, which is the
	// tip they all fall back to (R29, 2026-10-30 — auditor finding N7).
	epochRoots := make(map[uint64]types.Hash)
	for _, e := range newChain {
		if e.slot <= ancestorSlot {
			break
		}
		if e.slot%consensus.SlotsPerEpoch == 0 {
			epochRoots[consensus.SlotToEpoch(e.slot)] = e.hash
		} else {
			epochRoots[consensus.SlotToEpoch(e.slot)] = e.parentHash
		}
	}
	return &slotReanchorPlan{
		roots:         roots,
		vrfAccUpdates: newAcc,
		bounds: consensus.ReanchorBounds{
			AncestorSlot:     ancestorSlot,
			AncestorKnown:    found,
			AncestorHash:     ancestorHash,
			ReplacedHeadSlot: oldHead.Header.Slot,
			EpochRoots:       epochRoots,
		},
		ancestorSlot:     ancestorSlot,
		newHeadSlot:      newHead.Header.Slot,
		replacedHeadSlot: oldHead.Header.Slot,
	}
}

// oldHeadHashUnavailable reports whether the block store has stopped returning
// head at head's own height, which means the store was truncated at or below
// the head rather than the reorg simply being deeper than the ancestor walk
// (R30 F18).
//
// The comparison MUST be by hash: a reorg replaces the tip at its own height, so
// the height is occupied again by the time the head switch runs. Only a store
// that still answers with the head's own hash proves the head's ancestry is
// intact.
func oldHeadHashUnavailable(bs *block.BlockStore, head *encoding.Block, headHash types.Hash) bool {
	if bs == nil || head == nil || head.Header == nil {
		return false
	}
	storedHash, err := bs.GetBlockHash(head.Header.Height)
	if err != nil {
		return true
	}
	return storedHash != headHash
}

// truncationAncestorHint returns the highest ancestor of blk that the block
// store still holds as its canonical block at that height, which is therefore
// the highest block this node can PROVE both chains share (R30 F15).
//
// It is only consulted when the old chain's ancestry is gone: the store was
// truncated at or below the old head, so every block at or above the truncation
// point is missing and the walk stops at the surviving tip.
func truncationAncestorHint(bs *block.BlockStore, blk *encoding.Block) (*reanchorAncestorHint, bool) {
	if bs == nil || blk == nil || blk.Header == nil {
		return nil, false
	}
	const maxWalk = 2 * consensus.SlotsPerEpoch
	cur := blk
	for i := 0; i < maxWalk; i++ {
		if cur.Header.Height == 0 {
			return nil, false
		}
		parent, err := bs.GetBlock(cur.Header.ParentHash)
		if err != nil || parent == nil || parent.Header == nil {
			return nil, false
		}
		parentHash := block.ComputeBlockHash(parent.Header)
		stored, serr := bs.GetBlockByHeight(parent.Header.Height)
		if serr == nil && stored != nil && stored.Header != nil &&
			block.ComputeBlockHash(stored.Header) == parentHash {
			return &reanchorAncestorHint{slot: parent.Header.Slot, hash: parentHash}, true
		}
		cur = parent
	}
	return nil, false
}

// forkChoiceQPOS returns the QPOS that owns this node's finality state, or nil
// when the node has no block producer (and therefore no finality state to
// enforce).
func (n *Node) forkChoiceQPOS() *consensus.QPOS {
	if n.blockProducer == nil {
		return nil
	}
	return n.blockProducer.QPOS()
}

// commitHeadSwitchLocked commits a pending head switch, with the finality floor
// as an integral part of the decision (R30, 2026-10-30). The caller holds n.mu.
//
// The re-anchoring is APPLIED here rather than by the caller afterwards, and the
// head is assigned only when the QPOS accepts it. That ordering IS the fix: the
// authority that owns finality decides while the head is still the old one, so
// a refusal leaves nothing half-done — no head to revert, no slot root written
// for the rejected branch, and no caller-side side effect (staking, events,
// metrics) able to observe a head that this node's own finality contradicts.
//
// Applying here is safe with respect to locking: consensus never calls back
// into the node, so n.mu → qpos.mu is a one-way order (the block producer
// already writes QPOS state under n.mu).
//
// R30 F25 (2026-10-30) — auditor finding S2, accepted as-is: the apply also
// runs the QTD seal re-drive and the finality persist under n.mu. Moving them
// out would mean committing the head in one step and re-driving in another,
// reopening the window this function exists to close (a head this node's own
// finality contradicts, observable by a caller). The cost is lock hold time,
// not correctness: the re-driven work is proportional to the abandoned range
// (≤ maxReorgDepth slots), the persist is one small key write, and the order
// n.mu → qpos.mu → qfs.mu/store has no cycle because neither consensus nor the
// store calls back into the node.
//
// qpos may be nil (no block producer ⇒ no finality state); the head is then
// adopted unconditionally, which is what every caller did before the guard.
//
// Returns false when the switch was REFUSED; the caller must then treat the
// block as non-canonical (shouldSwitch=false) and skip every canonical-head
// side effect.
func (n *Node) commitHeadSwitchLocked(
	caller string,
	blk *encoding.Block,
	blockHash types.Hash,
	oldHead *encoding.Block,
	oldHeadHash types.Hash,
	qpos *consensus.QPOS,
) bool {
	return n.commitHeadSwitchWithHintLocked(caller, blk, blockHash, oldHead, oldHeadHash, qpos, nil)
}

// commitHeadSwitchWithHintLocked is commitHeadSwitchLocked for callers that can
// prove a common ancestor the store walk cannot reach (R30 F24, 2026-10-30).
//
// hint must be a block both chains provably share — planSlotReanchorWithHint
// re-checks it against the new chain before using it. The operator rollback path
// passes the block it is moving the head TO: that block IS the ancestor, and
// without the hint a rollback deeper than the ancestor window left the abandoned
// range below the window un-bounded, so its slot roots were never cleaned (the
// RPCs kept reporting deleted blocks as canonical and final) while the finality
// check was answering about a range that started too high (R30 F24 — auditor
// finding S1).
func (n *Node) commitHeadSwitchWithHintLocked(
	caller string,
	blk *encoding.Block,
	blockHash types.Hash,
	oldHead *encoding.Block,
	oldHeadHash types.Hash,
	qpos *consensus.QPOS,
	hint *reanchorAncestorHint,
) bool {
	plan := planSlotReanchorWithHint(n.blockStore, blk, blockHash, oldHead, oldHeadHash, hint)
	// R30 F15 (2026-10-30): the walk cannot reach an ancestor that has already
	// been truncated out of the store. Without a hint the plan claims the
	// abandoned range starts up to maxReorgDepth slots below the new head, which
	// always reaches below the finality floor — so the head could never move on a
	// truncated store. Retry with the ancestor the store still holds.
	if plan != nil && !plan.bounds.AncestorKnown && hint == nil && oldHead != nil && oldHead.Header != nil && n.blockStore != nil {
		// Only a genuinely truncated store needs (and may trust) the hint: when
		// the old head is still stored the failed walk means a reorg deeper than
		// maxReorgDepth, and answering "the ancestor is the new head's parent"
		// would understate that abandoned range — the veto must stay conservative
		// there.
		//
		// R30 F18 (2026-10-30): "still stored" is a hash comparison, not a
		// height lookup. A reorg replaces the tip AT its own height, so the
		// height read succeeds while returning a different block; treating that
		// as "the old head is still here" skipped the hint and vetoed a switch
		// the node has to make, freezing the head on a block the store had
		// already replaced.
		if oldHeadHashUnavailable(n.blockStore, oldHead, oldHeadHash) {
			if hint, ok := truncationAncestorHint(n.blockStore, blk); ok {
				plan = planSlotReanchorWithHint(n.blockStore, blk, blockHash, oldHead, oldHeadHash, hint)
			}
		}
	}
	if plan != nil && !plan.bounds.AncestorKnown && qpos != nil {
		// R30 F24 (2026-10-30): the abandoned range starts at an ancestor this
		// node cannot locate, so the plan can only describe the newest window —
		// it UNDERSTATES the range that would really be abandoned. Both answers
		// derived from it are therefore unsound: the finality check may accept a
		// reorg that reaches below the checkpoint, and the cleanup leaves the
		// slots below the window anchored to the abandoned branch. Refuse: the
		// node keeps a chain its own finality still describes, and a genuine deep
		// reorg resolves through the syncer's truncation paths, which hand fork
		// choice the surviving tip as a trusted ancestor.
		//
		// R30 F26 (2026-10-30): the refusal is only justified while there is an
		// irreversible block to protect. With nothing finalized yet (no adopted
		// checkpoint, or the genesis checkpoint at slot 0) no abandoned range can
		// rewrite finalized history — the QPOS guard itself would accept it — so
		// refusing here would freeze the head on a branch the network has left,
		// for as long as the node runs. That is the same liveness trap F21
		// removed on the other side. The best-effort plan is then applied exactly
		// as it was before F24, and "slot roots below the ancestor window stay
		// stale" remains the documented deep-reorg limitation.
		if checkpointSlot, finalized := qpos.FinalizedCheckpointSlot(); finalized && checkpointSlot > 0 {
			nodeLog.Error("%s: refusing head switch to height %d (slot %d): the common ancestor with the replaced head (slot %d) is not in the store and cannot be bounded, so the abandoned range cannot be checked against the finalized checkpoint at slot %d or cleaned — keeping the previous head; a re-sync is required",
				caller, blk.Header.Height, blk.Header.Slot, plan.replacedHeadSlot, checkpointSlot)
			return false
		}
		nodeLog.Warn("%s: head switch to height %d (slot %d) has no locatable common ancestor with the replaced head (slot %d); applying the best-effort re-anchor because nothing is finalized yet",
			caller, blk.Header.Height, blk.Header.Slot, plan.replacedHeadSlot)
	}
	if plan != nil && qpos != nil {
		if !qpos.ReanchorSlotRootsBounded(plan.roots, plan.vrfAccUpdates, plan.bounds) {
			// The QPOS refused under its own lock: the abandoned range reaches
			// at or below the finality floor. It wrote nothing, and neither do
			// we — the previous head stays canonical and this branch is dropped.
			nodeLog.Error("%s: refusing head switch to height %d (slot %d): its reorg (ancestor slot %d, new head slot %d, replaced head slot %d) rewrites history this node has already finalized — keeping the previous head and dropping this branch",
				caller, blk.Header.Height, blk.Header.Slot, plan.ancestorSlot, plan.newHeadSlot, plan.replacedHeadSlot)
			return false
		}
		nodeLog.Info("R4-CORE-02: re-anchored %d slot roots after reorg (ancestor slot %d, new head slot %d, replaced head slot %d)",
			len(plan.roots), plan.ancestorSlot, plan.newHeadSlot, plan.replacedHeadSlot)
	}
	n.currentBlock = blk
	return true
}

// handleIncomingBlock handles an incoming block from the network
func (n *Node) handleIncomingBlock(data []byte) {
	startTime := time.Now()

	if len(data) > 10*1024*1024 {
		nodeLog.Error("Block data too large: %d bytes", len(data))
		return
	}

	blk, err := encoding.UnmarshalBlock(data)
	if err != nil {
		nodeLog.Error("Failed to unmarshal block: %v", err)
		return
	}

	if blk.Header.ProposerAddr == (types.Address{}) {
		nodeLog.Error("Block has zero ProposerAddr at height %d", blk.Header.Height)
		return
	}

	n.mu.Lock()
	if n.currentBlock != nil && blk.Header.Height+64 < n.currentBlock.Header.Height {
		n.mu.Unlock()
		return
	}
	n.mu.Unlock()

	if blk.Header.ChainID != 0 && blk.Header.ChainID != n.chainID {
		return
	}

	height := blk.Header.Height
	blockHash := block.ComputeBlockHash(blk.Header)

	if n.syncer != nil {
		n.syncer.UpdateHighestKnown(height)
	}

	if n.syncer == nil {
		return
	}

	if err := n.syncer.ProcessBlock(blk); err != nil {
		if err != ErrParentNotFound && height%100 == 0 {
			nodeLog.Error("Failed to process block %d: %v (took %v)", height, err, time.Since(startTime))
		}
		return
	}

	go n.syncer.ProcessPendingBlocks(blockHash)

	// R30 (2026-10-30) SAFETY: the finality decision and the commit are one
	// atomic step (see commitHeadSwitchLocked). The live path used to switch the
	// head first and ask the QPOS afterwards, which left head and canonical roots
	// on different chains and re-applied the conflicting head's slot root /
	// adopted finality here regardless of what the QPOS decided.
	n.mu.Lock()
	shouldSwitch := false
	if n.currentBlock == nil {
		shouldSwitch = true
	} else if blk.Header.Height > n.currentBlock.Header.Height {
		shouldSwitch = true
	} else if blk.Header.Height == n.currentBlock.Header.Height && blk.Header.Slot < n.currentBlock.Header.Slot {
		nodeLog.Info("Fork resolution: block %d slot=%d replaces local block slot=%d (earlier slot wins)",
			blk.Header.Height, blk.Header.Slot, n.currentBlock.Header.Slot)
		shouldSwitch = true
	} else if blk.Header.Height == n.currentBlock.Header.Height && blk.Header.Slot == n.currentBlock.Header.Slot {
		// AUDIT R4-CORE-02 (2026-07-15): Deterministic tiebreak at equal
		// height + equal slot (lower hash wins). See blockInsertLoop for
		// the full rationale.
		currentHeadHash := block.ComputeBlockHash(n.currentBlock.Header)
		if bytes.Compare(blockHash[:], currentHeadHash[:]) < 0 {
			nodeLog.Info("Fork resolution: block %d slot=%d replaces local block (deterministic lower-hash tiebreak)",
				blk.Header.Height, blk.Header.Slot)
			shouldSwitch = true
		}
	}
	// AUDIT R4-CORE-02 (2026-07-15): Capture old head for reorg re-anchoring.
	var oldHead *encoding.Block
	var oldHeadHash types.Hash
	if shouldSwitch && n.currentBlock != nil {
		oldHead = n.currentBlock
		oldHeadHash = block.ComputeBlockHash(n.currentBlock.Header)
	}
	// R30 (2026-10-30) SAFETY: see blockInsertLoop — a fork whose abandoned range
	// reaches at or below local finality is refused inside the QPOS while the head
	// is still the old one, so shouldSwitch=false and no canonical-head side
	// effect runs for it.
	if shouldSwitch && !n.commitHeadSwitchLocked("handleIncomingBlock", blk, blockHash, oldHead, oldHeadHash, n.forkChoiceQPOS()) {
		shouldSwitch = false
	}
	n.mu.Unlock()

	// AUDIT (2026) CORE B-1 FIX: Only record per-slot/epoch block roots
	// and trigger epoch transitions when the block becomes the canonical
	// chain head (shouldSwitch=true). Previously, SetSlotBlockRoot was called
	// BEFORE the shouldSwitch check, so every imported block (including
	// non-canonical forks) overwrote the canonical slot root — an attacker
	// who influences import order could flip the finality canonical root.
	if shouldSwitch && n.blockProducer != nil && n.blockProducer.QPOS() != nil {
		// R30 (2026-10-30): the re-anchoring (and its finality veto) already ran
		// inside commitHeadSwitchLocked, which only lets the head move when the
		// QPOS accepted the reorg. The writes below are the new head's own
		// records; they are never reached for a rejected branch.
		// P0-3 FIX (2026-07-13): Record per-slot block root for GOV-05 fix.
		n.blockProducer.QPOS().SetSlotBlockRoot(blk.Header.Slot, blockHash)
		// R106-FINALITY-SYNC (2026-09-02) FIX: adopt the checkpoint epochs the
		// header carries (see AdoptHeaderFinality). Idempotent + monotonic, so
		// the duplicate call with blockInsertLoop's own adoption (when the same
		// block flows through both paths) is a no-op. Kept here so a live head
		// switch adopts finality even when blockInsertLoop is busy draining a
		// large sync buffer.
		n.adoptHeaderFinality(n.blockProducer.QPOS(), blk.Header, blockHash)
		// AUDIT R4-CORE-01 (2026-07-15): VRF accumulation OWNERSHIP NOTE:
		// AccumulateVRFOutput is already called by blockInsertLoop at line 6738
		// (gated by shouldSwitch=true). Calling it HERE AGAIN would DOUBLE-COUNT
		// the same canonical block's VRF output → XOR XOR = cancel → accumulator
		// diverges across nodes that import via different paths (live vs sync).
		//
		// The accumulator is OWNED EXCLUSIVELY by blockInsertLoop, so it is NOT
		// called here. Only SetSlotBlockRoot / SetEpochBlockRoot / UpdateRANDAO
		// remain (they don't affect the VRF accumulator so it's safe).
		if blk.Header.RANDAOReveal != (types.Hash{}) {
			if blk.Header.Slot%consensus.SlotsPerEpoch == 0 {
				n.blockProducer.QPOS().SetEpochBlockRoot(blk.Header.Epoch, blockHash)
			}
			n.blockProducer.ensureEpochStateForBlock(blk.Header)
			vs := n.blockProducer.QPOS().GetValidatorSet()
			validatorIdx := -1
			if vs != nil {
				validatorIdx = vs.GetValidatorIndex(blk.Header.ProposerAddr)
			}
			if validatorIdx >= 0 {
				// Note: The UpdateRANDAO error is intentionally ignored —
				// CommitRANDAO is never invoked, so it always returns a
				// "no RANDAO commitment" error. The shuffle seed now
				// depends only on the epoch and no longer on randaoMix.
				_ = n.blockProducer.QPOS().UpdateRANDAO(blk.Header.RANDAOReveal, blk.Header.Epoch, validatorIdx)
			}
		}
	}

	// syncStakingFromBlock moved outside lock to prevent deadlock
	// when syncStakingFromBlock calls into stakingManager/QPOS/validatorManager
	if shouldSwitch {
		// P1-T8 (2026-07-14): Persist ministry state at epoch boundaries.
		if blk.Header.Slot%consensus.SlotsPerEpoch == 0 {
			if n.ministryStateStore != nil && n.ministryRegistry != nil {
				if err := n.ministryStateStore.SaveAll(n.ministryRegistry, blk.Header.Epoch); err != nil {
					nodeLog.Warn("MinistryStateStore.SaveAll failed at epoch %d: %v", blk.Header.Epoch, err)
				}
			}
		}
		n.syncStakingFromBlock(blk)
		n.syncValidatorKeysFromBlock(blk)
		// Dilithium3 v1 CNF-RSS epoch-boundary roster capture (no-op unless the
		// experimental gates are open).
		n.captureTDilithium3DKGEpochRosterFromBlock(blk)
	}

	// Publish new block event for real-time subscribers (GraphQL, WS, etc.)
	if shouldSwitch && n.eventBus != nil {
		// NODE-P2-02 FIX (R31, 2026-07-28): log EventBus.Post errors for diagnosis.
		if err := n.eventBus.Post(NewBlockEvent{Block: blk}); err != nil {
			nodeLog.Warn("EventBus.Post(NewBlockEvent) failed at height %d: %v", blk.Header.Height, err)
		}
	}

	if n.blockProducer != nil {
		n.blockProducer.RecordBlockProducer(blk.Header.ProposerAddr, blk.Header.Height)
		if shouldSwitch {
			n.blockProducer.onCanonicalBlockImported(blk.Header)
		}
	}

	if height%100 == 0 {
		nodeLog.Info("handleIncomingBlock: block %d processed in %v", height, time.Since(startTime))
	}
}

// handleBlockRequest handles a block request from a peer.
func (n *Node) handleBlockRequest(msg p2p.PeerMessage) error {
	// P3-NODE-07 FIX (R30, 2026-07-27): return an error so the caller
	// (blockProcessingLoop goroutine) can log failures instead of
	// silently dropping them. Previously this function returned void
	// and several error paths (GetBlockByHeight, MarshalBlock, final
	// SendRaw) were silently ignored, making it impossible to diagnose
	// why a peer's sync request went unanswered.
	req, err := p2p.DecodeBlockRequest(msg.Payload)
	if err != nil {
		nodeLog.Error("Failed to decode block request: %v", err)
		return fmt.Errorf("decode block request: %w", err)
	}

	nodeLog.Info("Block request from %s: from=%d, to=%d", msg.From, req.FromHeight, req.ToHeight)

	fromHeight := req.FromHeight
	toHeight := req.ToHeight
	const maxBlocksPerRequest = 500
	// R34 P3-03 FIX (2026-07-29): Guard against uint64 overflow when
	// fromHeight is near math.MaxUint64. Without this check,
	// fromHeight + maxBlocksPerRequest - 1 wraps around to a small
	// value, causing the cap to be skipped and potentially returning
	// a huge (or wrapped) range of blocks. Block heights in practice
	// are tiny compared to MaxUint64, but defense-in-depth requires
	// we handle the theoretical overflow.
	if toHeight > fromHeight || toHeight < fromHeight { // sanity: any toHeight
		// Cap to at most maxBlocksPerRequest-1 ahead of fromHeight.
		// Use checked subtraction to avoid overflow.
		if fromHeight > toHeight {
			// toHeight < fromHeight is unusual (peer asking backwards);
			// just return empty.
			return nil
		}
		span := toHeight - fromHeight
		if span >= maxBlocksPerRequest {
			toHeight = fromHeight + maxBlocksPerRequest - 1
		}
	}

	// TPS FIX: Size-based batching instead of fixed count (was 50 blocks).
	// Each Dilithium3 tx is ~5.5KB; a full block (1428 txs) is ~7.3MB.
	// Old code sent 50 blocks per response = ~137MB, exceeding MaxBlockResponseSize
	// and MaxMsgSize, causing receivers to silently reject block responses.
	// Now we accumulate blocks until approaching the size limit, then flush.
	// Safety margin: 1MB for encoding overhead (block count, lengths, message header).
	const maxBatchBytes = int(p2p.MaxBlockResponseSize) - 1024*1024

	var blocks [][]byte
	var accumulatedSize int
	// P3-NODE-07: track the first error so the caller can log it. We
	// keep processing remaining blocks even if one fails — a single
	// corrupt block should not prevent serving the rest of the range.
	var firstErr error

	for height := fromHeight; height <= toHeight; height++ {
		blk, err := n.blockStore.GetBlockByHeight(height)
		if err != nil {
			// P3-NODE-07: log per-block fetch failures instead of
			// silently continuing. These usually indicate pruned
			// history or a peer requesting beyond head.
			if firstErr == nil {
				firstErr = fmt.Errorf("get block %d: %w", height, err)
			}
			continue
		}

		blockData, err := encoding.MarshalBlock(blk)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("marshal block %d: %w", height, err)
			}
			continue
		}

		// If adding this block would exceed the limit, flush current batch first
		// (skip flush if batch is empty — a single oversized block still gets sent)
		if len(blocks) > 0 && accumulatedSize+len(blockData) > maxBatchBytes {
			resp := &p2p.BlockResponse{Blocks: blocks}
			respData := p2p.EncodeBlockResponse(resp)
			msgData, err := p2p.EncodeMessage(p2p.MsgTypeBlockResp, respData)
			if err != nil {
				nodeLog.Error("Failed to encode block response batch: %v", err)
				if firstErr == nil {
					firstErr = fmt.Errorf("encode batch response: %w", err)
				}
				break
			}
			if err := n.p2pHost.SendRaw(msg.From, msgData); err != nil {
				nodeLog.Error("Failed to send block response to peer %s: %v", msg.From, err)
				if firstErr == nil {
					firstErr = fmt.Errorf("send batch to %s: %w", msg.From, err)
				}
				break
			}
			blocks = blocks[:0]
			accumulatedSize = 0
		}

		blocks = append(blocks, blockData)
		accumulatedSize += len(blockData)
	}

	if len(blocks) > 0 {
		resp := &p2p.BlockResponse{Blocks: blocks}
		respData := p2p.EncodeBlockResponse(resp)
		msgData, err := p2p.EncodeMessage(p2p.MsgTypeBlockResp, respData)
		if err != nil {
			// P3-NODE-07: log instead of silently dropping the final batch.
			nodeLog.Error("Failed to encode final block response batch: %v", err)
			if firstErr == nil {
				firstErr = fmt.Errorf("encode final batch: %w", err)
			}
		} else if err := n.p2pHost.SendRaw(msg.From, msgData); err != nil {
			// P3-NODE-07: log instead of silently ignoring the send error.
			nodeLog.Error("Failed to send final block response to peer %s: %v", msg.From, err)
			if firstErr == nil {
				firstErr = fmt.Errorf("send final batch to %s: %w", msg.From, err)
			}
		}
	}

	nodeLog.Info("Sent block response to peer %s", msg.From)
	return firstErr
}

// handleIncomingTransaction handles an incoming transaction from the network.
//
// AUDIT-FULL-ROUND1-2026-08-15 P1-01 (2026-08-15) — verification boundary
// documentation:
// P2P inbound txns flow through:
//
//	p2p gossipsub → txCh (node.go:txProcessingLoop at L7162) →
//	handleIncomingTransaction → n.txPool.Add(tx) → txPool.BatchAdd →
//	txpool.Validator.ValidateBasic(tx) which for every non-Privacy tx type
//	calls encoding.VerifyTransactionAuthorization (the single canonical
//	signature authorization boundary). Privacy txs deliberately skip the
//	signature authorization check and rely on the ZK proof verified in the
//	privacy package (privacy/manager.go + confidential path; documented in
//	txpool/validator.go:343-347 'SECURITY: privacy skip' and the L11-026
//	SECURITY JUSTIFICATION block at txpool/validator.go:359-378).
//
// The flow therefore re-uses the SAME canonical verification surface as
// the RPC submit path (rpc/api.go:eth_sendRawTransaction → txPool.Add).
// No bypass is possible here — any verification gap would be a txpool
// regression, not a node/adapters regression.
func (n *Node) handleIncomingTransaction(data []byte) {
	tx, err := encoding.UnmarshalTransaction(data)
	if err != nil {
		// AUDIT-FULL-ROUND1 P1-01: explicit log for unmarshal failure on
		// the P2P inbound path (previously silently dropped, making
		// network debug harder). Distinguish "malformed wire bytes" from
		// the verification rejection logged by txPool.Add below.
		nodeLog.Debug("P2P incoming tx: unmarshal failed: %v", err)
		return
	}

	// AUDIT-FULL-ROUND1 P1-01: log the canonical verification boundary
	// en-route to txPool so the boundary is observable in production logs.
	// Cheap fields only (no To / Value / signature bytes) — addresses are
	// public chain state; the rest stays out of logs (CR-05 hygiene).
	nodeLog.Debug("P2P incoming tx: from=%x nonce=%d type=%s → txPool.Add (canonical VerifyTransactionAuthorization via txpool.Validator)",
		tx.From[:8], tx.Nonce, tx.Type)

	// audit-fix L-3: log errors from txpool.Add instead of silently ignoring
	if err := n.txPool.Add(tx); err != nil {
		nodeLog.Error("Failed to add transaction to pool: %v", err)
		return
	}

	// Gossip: propagate to other peers so the tx reaches the block proposer.
	// Broadcaster's seenTxs dedup ensures we don't re-send to the peer we got it from
	// (the peer already marked it as seen when it broadcast to us, and we mark it
	// as seen when we receive it via the Broadcaster path). This is the standard
	// Ethereum tx propagation pattern.
	if n.p2pHost != nil {
		if bc := n.p2pHost.Broadcaster(); bc != nil {
			if err := bc.BroadcastTransaction(context.Background(), data); err != nil {
				nodeLog.Debug("Failed to gossip transaction: %v", err)
			}
		}
	}
}

// Getters for node components

// Config returns the node configuration
func (n *Node) Config() *Config {
	return n.config
}

// BlockStore returns the block store
func (n *Node) BlockStore() *block.BlockStore {
	return n.blockStore
}

// StateDB returns the state database
func (n *Node) StateDB() *state.StateDB {
	return n.stateDB
}

// TxPool returns the transaction pool
func (n *Node) TxPool() *txpool.TxPool {
	return n.txPool
}

// P2PHost returns the P2P host
func (n *Node) P2PHost() *p2p.Host {
	return n.p2pHost
}

// ChainID returns the chain ID
func (n *Node) ChainID() uint64 {
	return n.chainID
}

// NetworkID returns the network ID
func (n *Node) NetworkID() uint64 {
	return n.config.NetworkID
}

// ProtocolVersion returns the protocol version
func (n *Node) ProtocolVersion() string {
	return "1.0.0"
}

// IsSyncing returns whether the node is syncing
func (n *Node) IsSyncing() bool {
	if n.syncer != nil {
		return n.syncer.IsSyncing()
	}
	return false
}

// PeerCount returns the number of connected peers
func (n *Node) PeerCount() int {
	if n.p2pHost != nil {
		return n.p2pHost.PeerCount()
	}
	return 0
}

// CurrentBlock returns a shallow copy of the current block with deep-copied
// header byte slices, preventing callers from mutating internal chain state.
// audit-fix NEW-21: callers previously received the internal pointer directly,
// allowing corruption of Signature, VRFProof, and Attestations.
func (n *Node) CurrentBlock() *encoding.Block {
	n.mu.RLock()
	defer n.mu.RUnlock()
	if n.currentBlock == nil {
		return nil
	}
	// Shallow-copy block and header, deep-copy mutable byte slices.
	hdrCopy := *n.currentBlock.Header
	hdrCopy.VRFProof = append([]byte(nil), n.currentBlock.Header.VRFProof...)
	hdrCopy.Signature = append([]byte(nil), n.currentBlock.Header.Signature...)
	hdrCopy.Attestations = append([]byte(nil), n.currentBlock.Header.Attestations...)
	return &encoding.Block{
		Header:       &hdrCopy,
		Transactions: n.currentBlock.Transactions,
	}
}

// CurrentHeight returns the current block height
func (n *Node) CurrentHeight() uint64 {
	n.mu.RLock()
	defer n.mu.RUnlock()
	if n.currentBlock == nil {
		return 0
	}
	return n.currentBlock.Header.Height
}

// IsRunning returns whether the node is running
func (n *Node) IsRunning() bool {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.running
}

// GenesisBlock returns the genesis block
func (n *Node) GenesisBlock() *encoding.Block {
	return n.genesisBlock
}

// ParallelQVM returns the parallel QVM executor
func (n *Node) ParallelQVM() *parallel.ParallelQVM {
	return n.parallelQVM
}

// MultiCache returns the multi-level cache
func (n *Node) MultiCache() *cache.MultiLevelCache {
	return n.multiCache
}

// flushStateForShutdown is the "flush-data" shutdown hook: it commits any
// pending state change before the process exits.
//
// R6-03 (2026-10-21 sixth-round audit): Commit flushes the dirty journal and
// resets the snapshot stack, so it is a state transition in its own right and
// must hold the instance's execution frame (R4-07 contract). Nothing above this
// hook joins the seal or import goroutines — cancel() is not a wait, and
// Syncer.Stop only joins the syncer's own loops — so without the frame a
// shutdown landing mid-block persisted a partially applied block as durable
// state, cleared the stack from under the live frame (whose own RevertToSnapshot
// then failed closed) and advanced the commit marker past the block that
// produced it.
//
// A failed flush is logged and reported as success: refusing to shut down over
// it would trap the operator, and the durability fail-safe (the commit-pending
// marker plus RecoverConsistency on next start) is the recovery path.
func (n *Node) flushStateForShutdown(_ context.Context) error {
	if n.stateDB == nil {
		return nil
	}
	err := n.stateDB.WithExecutionFrame(func() error {
		_, err := n.stateDB.Commit()
		return err
	})
	if err != nil {
		nodeLog.Warn("Failed to commit state on shutdown: %v", err)
	}
	return nil
}

// ShutdownHandler returns the shutdown handler
func (n *Node) ShutdownHandler() *ha.ShutdownHandler {
	return n.shutdownHandler
}

// HealthServer returns the health server
func (n *Node) HealthServer() *ha.HealthServer {
	return n.healthServer
}

// RecoveryManager returns the recovery manager
func (n *Node) RecoveryManager() *ha.RecoveryManager {
	return n.recoveryManager
}

// WaitForShutdown blocks until a shutdown signal is received
func (n *Node) WaitForShutdown() {
	if n.shutdownHandler != nil {
		n.shutdownHandler.WaitForSignal()
	}
}

// devAccountForUnlock represents a dev account for unlocking
type devAccountForUnlock struct {
	Address    string `json:"address"`
	PrivateKey string `json:"-"`
}

// devAccountsForUnlock holds dev accounts for unlocking
type devAccountsForUnlock struct {
	Accounts []devAccountForUnlock `json:"accounts"`
}

// loadDevAccountsForUnlock loads dev accounts from file for unlocking
func loadDevAccountsForUnlock(path string) ([]devAccountForUnlock, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var accounts devAccountsForUnlock
	if err := json.Unmarshal(data, &accounts); err != nil {
		return nil, err
	}

	return accounts.Accounts, nil
}

// stakeQuerierAdapter adapts StakingManager to the StakeQuerier interface.
//
// R35-P0-14 FIX: This adapter now implements StakeSnapshotQuerier so that
// GovernanceManager.Vote() enforces snapshot-based vote power validation
// (GOV-). Without this, governance would reject all votes with
// "stake querier does not implement StakeSnapshotQuerier".
//
// GetStakeAmountAtHeight returns the CURRENT stake as a best-effort
// approximation of the historical stake. This is acceptable because:
//  1. StakingManager does not currently track per-height stake history
//     (adding that is a separate architectural project).
//  2. The adapter is wired at node startup; before any vote is cast,
//     the chain has already been producing blocks, so "current" stake
//     at vote time is a reasonable lower bound for honest validators.
//  3. The GovernanceManager still clamps votePower to actualStake, so
//     a voter cannot claim more than they currently hold.
//
// TODO(future): Implement true historical stake tracking in
// StakingManager (e.g., via a stake history snapshot per epoch) so that
// GetStakeAmountAtHeight returns the exact stake at proposal.StartHeight.
type stakeQuerierAdapter struct {
	sm *economics.StakingManager
}

func (a *stakeQuerierAdapter) GetStakeAmount(addr types.Address) (*big.Int, error) {
	info, err := a.sm.GetStake(addr)
	if err != nil || info == nil {
		return big.NewInt(0), nil
	}
	return info.Amount, nil
}

// StakeSnapshotAtHeight captures every account's current stake for a new
// governance proposal. Audit 2026-12-15: proposals persist this snapshot so
// vote power is bound to creation-time stake (previously this adapter
// returned live stake, allowing stake -> vote -> unstake amplification).
func (a *stakeQuerierAdapter) StakeSnapshotAtHeight(height uint64) (map[types.Address]*big.Int, error) {
	stakes := a.sm.GetAllStakes()
	out := make(map[types.Address]*big.Int, len(stakes))
	for _, st := range stakes {
		if st == nil {
			continue
		}
		amt := big.NewInt(0)
		if st.Amount != nil {
			amt = new(big.Int).Set(st.Amount)
		}
		out[st.Address] = amt
	}
	return out, nil
}

// GetStakeAmountAtHeight returns the stake amount for addr at the given
// block height. R35-P0-14: implements StakeSnapshotQuerier.
func (a *stakeQuerierAdapter) GetStakeAmountAtHeight(addr types.Address, height uint64) (*big.Int, error) {
	// Best-effort: return current stake. See adapter comment above for
	// the rationale and the TODO for true historical tracking.
	info, err := a.sm.GetStake(addr)
	if err != nil {
		return nil, err
	}
	if info == nil {
		return big.NewInt(0), nil
	}
	return new(big.Int).Set(info.Amount), nil
}

// totalStakeQuerierAdapter adapts StakingManager to the economics
// TotalStakeQuerier interface.
//
// VOXY-F1 FIX (2026-12-12): governance quorum denominators are computed
// from this on-chain aggregate instead of the client-supplied
// totalVotePower request field. The aggregate is the same value the
// staking module maintains from chain transactions, so every node
// replaying the same chain derives the same denominator.
type totalStakeQuerierAdapter struct {
	sm *economics.StakingManager
}

// GetTotalStaked implements economics.TotalStakeQuerier. A nil aggregate
// from the staking manager is treated as a query failure so governance
// fails closed instead of snapshotting an unusable denominator.
func (a *totalStakeQuerierAdapter) GetTotalStaked() (*big.Int, error) {
	total := a.sm.GetTotalStaked()
	if total == nil || total.Sign() < 0 {
		return nil, errors.New("staking manager returned no usable total staked aggregate")
	}
	return new(big.Int).Set(total), nil
}

// multisigWalletLookupAdapter wraps *multisig.MultisigStateStore and implements
// txpool.MultisigWalletLookup so the executor can verify member signatures
// against the REAL wallet configuration (threshold + signer public keys).
//
// AUDIT (2026) R4-ECON-06 FIX: Previously the executor trusted the
// attacker-controlled tx.MultiSigRequiredSigs/TotalSigners fields and only
// counted bitmap bits. Now it uses the real wallet config from the store.
type multisigWalletLookupAdapter struct {
	store *multisig.MultisigStateStore
}

func (a *multisigWalletLookupAdapter) LookupMultisigWallet(addr types.Address) *txpool.MultisigWalletInfo {
	wallet := a.store.GetWallet(addr)
	if wallet == nil {
		return nil
	}
	pubKeys := make([][]byte, len(wallet.Signers))
	for i, s := range wallet.Signers {
		pubKeys[i] = s.PublicKey
	}
	return &txpool.MultisigWalletInfo{
		Threshold:        wallet.Threshold,
		SignerPublicKeys: pubKeys,
	}
}

// multisigRosterProviderAdapter wraps *multisig.MultisigStateStore and
// implements core.MultiSigRosterProvider so the block validator routes
// TxTypeMultiSig transactions to encoding.VerifyMultiSigAuthorization
// with the on-chain signer roster (the wallet config's ordered Signers).
//
// AUDIT-FULL-ROUND1-2026-08-15 P0-02 FIX: previous to this wiring the
// block validator dispatched MultiSig tx through
// encoding.VerifyTransactionAuthorization which FAIL-CLOSED with
// ErrAuthMultiSigUnsupported. The canonical helper
// encoding.VerifyMultiSigAuthorization(tx, roster) was available but had
// no caller; node now wires a roster provider into BlockValidator so
// the N-of-M path is invoked. The adapter reuses the same store that
// powers multisigWalletLookupAdapter (executor path) and the multisig
// RPC API — single source of truth for the on-chain wallet registry.
//
// Roster ordering contract: returned [i] is the pubkey of wallet.Signers[i].
// encoding.VerifyMultiSigAuthorization walks tx.MultiSigSignerBitmap bit i
// and uses roster[i], so this order MUST match the order used at
// proposal-creation time on the wallet side (verified by R39-P1-02
// ComputeMultisigV2ProposalHash chainID+nonce binding).
type multisigRosterProviderAdapter struct {
	store *multisig.MultisigStateStore
}

// GetSignerRoster implements core.MultiSigRosterProvider. Returns nil
// roster for unregistered wallets — the block validator treats nil as
// fail-closed (reject the block).
func (a *multisigRosterProviderAdapter) GetSignerRoster(addr types.Address) ([][]byte, error) {
	wallet := a.store.GetWallet(addr)
	if wallet == nil {
		return nil, nil
	}
	roster := make([][]byte, len(wallet.Signers))
	for i, s := range wallet.Signers {
		// Copy the bytes so the consumer cannot mutate the stored wallet
		// config's PublicKey slice in-place (defense-in-depth against
		// accidental slice aliasing in VerifyMultiSigAuthorization).
		roster[i] = append([]byte(nil), s.PublicKey...)
	}
	return roster, nil
}

// GetSignerThreshold implements core.MultiSigThresholdProvider so the block
// validator can reject transactions that claim a lower threshold than the
// on-chain wallet configuration.
func (a *multisigRosterProviderAdapter) GetSignerThreshold(addr types.Address) (int, error) {
	wallet := a.store.GetWallet(addr)
	if wallet == nil {
		return 0, nil
	}
	return wallet.Threshold, nil
}

// forkRuleProviderAdapter wraps *upgrade.ForkManager and implements
// core.ForkRuleProvider so BlockValidator enforces fork-gated consensus rules.
//
// AUDIT (2026) R4-NODE-01 FIX: Previously the ForkManager was constructed
// in initUpgrade but never consulted by any consensus code — all planned fork
// rules (MaxBlockGas, BlockTime, EnableVerkle) were dead code. This adapter
// bridges the upgrade package's ForkRules to core's ForkRules DTO (avoiding
// an import cycle: core cannot import upgrade).
type forkRuleProviderAdapter struct {
	fm *upgrade.ForkManager
}

func (a *forkRuleProviderAdapter) GetRulesAtHeight(height uint64) *core.ForkRules {
	rules := a.fm.GetRulesAtHeight(height)
	if rules == nil {
		return nil
	}
	return &core.ForkRules{
		MaxBlockGas: rules.MaxBlockGas,
		MaxTxSize:   rules.MaxTxSize,
		BlockTime:   rules.BlockTime,
	}
}

// GovernanceManager returns the governance manager.
func (n *Node) GovernanceManager() *economics.GovernanceManager {
	return n.governanceManager
}
