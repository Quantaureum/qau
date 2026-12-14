// Quantaureum Node source, version 1.0.0.
package types

import (
	"errors"
	"fmt"
	"math/big"
)

// R38-P0-02 (2026-08-01): Canonical Stake Authorization Domain.
//
// Quantaureum V2 unifies the stake/unstake signing domain with the
// transaction-signing domain. The previous scheme signed a string
// "method|chainID|addr|nonce|params" — which did NOT cover tx.To,
// tx.Value, tx.GasLimit, tx.GasPrice, or txType, so a relay could
// tamper with those fields after the signature was collected. The
// canonical hash below binds EVERY consensus-affecting field, so
// any mutation invalidates the signature and the block/tx validator
// rejects the transaction.
//
// The hash is consumed by BOTH:
//   - the client-side signer (cmd/stakevalidator / wallet stake path)
//   - the node-side verification helper VerifyTransactionAuthorization
// which re-derives the same bytes from the proposed tx and compares
// against the supplied Dilithium3 signature over those bytes.
//
// Per the cryptography contract, this hash uses the same Keccak256
// (LegacyKeccak256) as DeriveMultisigV2Address and the rest of the
// V2 identity layer; Dilithium3 is the signing primitive.
//
// GHSA-gfjj-g22q-2rq8 (QNT-02, 2026-12): the v2 hash did not bind
// tx.GasPrice, tx.GasLimit, the account nonce, or the trailing bytes of
// tx.Data, so a relay or proposer could raise the fee (the executor
// credits the proposer gasUsed x effectiveGasPrice), grief via an
// inflated gas limit, or corrupt tx.Nonce within the txpool nonce gap
// after the user signed. The v3 rule (StakeAuthVersionV3) binds ALL of
// these fields and is the only version the verification side accepts.
// v2 signatures are structurally unverifiable under v3 (different domain
// tag, missing fields): the switch is fail-closed by construction — see
// ComputeStakeAuthorizationHashV for the version dispatch contract.

const (
	// StakeV2Domain is the LEGACY v2 domain tag prefix. It is retained
	// only so tooling can recognize old signatures; no verification path
	// derives a hash under this domain anymore (GHSA-gfjj-g22q-2rq8:
	// v2 did not bind gas/nonce/data). Do not use it for new signatures.
	StakeV2Domain = "QAU_STAKE_AUTH_V2"

	// StakeV3AuthDomain is the current canonical domain tag prefix.
	StakeV3AuthDomain = "QAU_STAKE_AUTH_V3"

	// StakeV2NonceMaxLen bounds the RPC-layer staking nonce (a
	// replay-protection string) so a malicious peer cannot OOM the
	// canonicalization with a 1MB nonce.
	StakeV2NonceMaxLen = 128

	// StakeV2MaxCommission is the upper bound (1e6 = 100%) enforced by
	// the economics layer; re-checking here stops a tampered-commission
	// tx from sneaking in a value outside the legal range after the
	// signature check.
	StakeV2MaxCommission = 1_000_000

	// StakeV2MaxAuthDataLen bounds the auth payload bytes bound into the
	// v3 hash. The canonical stake/unstake Data layout is
	// commission(4 BE) + nonceLen(2 BE) + nonce(<= StakeV2NonceMaxLen),
	// i.e. at most 4+2+128 = 134 bytes; anything longer cannot be a
	// canonical payload and is rejected before hashing (GHSA-gfjj:
	// trailing/garbage Data must not be silently bound).
	StakeV2MaxAuthDataLen = 4 + 2 + StakeV2NonceMaxLen
)

// StakeAuthVersion is the rule version of the canonical stake
// authorization hash. It is bound as the FIRST byte of the hash preimage
// so a signature made under one rule version can never validate under
// another (cross-version replay), and it gives the verification side an
// explicit, fail-closed rule-selection point: only
// SupportedStakeAuthVersion is accepted, anything else is rejected with
// ErrStakeV2UnsupportedVersion.
type StakeAuthVersion uint8

const (
	// StakeAuthVersionV2 is the legacy rule (no gas/nonce/data binding).
	// It is retained for documentation and tooling recognition only;
	// ComputeStakeAuthorizationHashV rejects it (GHSA-gfjj-g22q-2rq8).
	StakeAuthVersionV2 StakeAuthVersion = 0x02

	// StakeAuthVersionV3 is the current rule: binds gasPrice, gasLimit,
	// account nonce and the exact Data bytes in addition to the v2 field
	// set.
	StakeAuthVersionV3 StakeAuthVersion = 0x03
)

// SupportedStakeAuthVersion is the ONLY rule version the verification
// side accepts. Fail-closed: any other version is rejected.
const SupportedStakeAuthVersion = StakeAuthVersionV3

// Canonical gas envelope for RPC-produced stake/unstake transactions.
// The RPC producer (rpc/api.go Stake/Unstake) has always built these txs
// with GasPrice=1 wei and GasLimit=100000; the v3 signature binds both,
// so every signer must authorize exactly this envelope (the values are
// deterministic and require no extra client input). The verify layer does
// NOT hard-code them — the hash binding enforces whatever the signer
// authorized; these constants are the producer convention both sides of
// the RPC flow share. Inflating them post-signature is impossible
// (GHSA-gfjj-g22q-2rq8).
const (
	// StakeTxCanonicalGasPriceWei is the canonical gas price (1 wei/gas).
	StakeTxCanonicalGasPriceWei uint64 = 1

	// StakeTxCanonicalGasLimit is the canonical gas limit for
	// stake/unstake system transactions.
	StakeTxCanonicalGasLimit uint64 = 100_000
)

// Typed errors for stake authorization. Centralized here so the client
// signer and node verifier fail with identical, comparable errors.
var (
	ErrStakeV2ZeroChainID       = errors.New("stake v2 auth: zero chain id")
	ErrStakeV2ZeroFrom          = errors.New("stake v2 auth: zero from address")
	ErrStakeV2ZeroRecipient     = errors.New("stake v2 auth: zero recipient address")
	ErrStakeV2ZeroValue         = errors.New("stake v2 auth: zero value")
	ErrStakeV2NegativeValue     = errors.New("stake v2 auth: negative value")
	ErrStakeV2OversizedValue    = errors.New("stake v2 auth: oversized value")
	ErrStakeV2InvalidTxType     = errors.New("stake v2 auth: invalid tx type (must be stake or unstake)")
	ErrStakeV2InvalidCommission = errors.New("stake v2 auth: invalid commission (must be 0..1e6)")
	ErrStakeV2EmptyNonce        = errors.New("stake v2 auth: empty staking nonce")
	ErrStakeV2OversizedNonce    = errors.New("stake v2 auth: oversized staking nonce")
	// GHSA-gfjj-g22q-2rq8: v3 rule additions. UnsupportedVersion is the
	// fail-closed sentinel for the version dispatch: any rule version the
	// verifier does not implement is rejected, never silently accepted.
	ErrStakeV2UnsupportedVersion = errors.New("stake auth: unsupported authorization hash rule version")
	ErrStakeV2NilGasPrice        = errors.New("stake v3 auth: nil gas price")
	ErrStakeV2NegativeGasPrice   = errors.New("stake v3 auth: negative gas price")
	ErrStakeV2OversizedGasPrice  = errors.New("stake v3 auth: oversized gas price")
	ErrStakeV2OversizedData      = errors.New("stake v3 auth: oversized auth data payload")
)

// StakeAuthTxType is the subset of consensus transaction types that
// share the canonical stake-authorization domain. Using a typed enum
// here ensures a stake signature cannot be replayed as an unstake and
// vice-versa — the txType byte is bound into the hash.
type StakeAuthTxType uint8

const (
	StakeAuthTypeStake   StakeAuthTxType = 0x01
	StakeAuthTypeUnstake StakeAuthTxType = 0x02
)

// ComputeStakeAuthorizationHash returns the canonical 32-byte Keccak256
// hash that the staker must sign with Dilithium3 and that the node-side
// VerifyTransactionAuthorization re-derives from the proposed tx to
// compare against the supplied signature. It always uses the current
// rule version (SupportedStakeAuthVersion); use
// ComputeStakeAuthorizationHashV to select a version explicitly.
//
// Field binding (in serialization order; all fields are fixed-width
// except domain/nonce/data, which are length-prefixed to prevent
// ambiguity):
//   - rule version (1 byte, first — see StakeAuthVersion)
//   - domain tag (length-prefixed, StakeV3AuthDomain)
//   - chainID (uint64 big-endian, 8 bytes fixed)
//   - from address (20 raw bytes, fixed)
//   - recipient address (20 raw bytes, fixed — StakingContractAddress
//     for stake, UnstakeContractAddress for unstake)
//   - txType (1 byte)
//   - value (uint256 big-endian, 32 bytes fixed)
//   - commission (uint32 big-endian, 4 bytes fixed — 0 for unstake)
//   - staking nonce (length-prefixed variable string)
//   - gasPrice (uint256 big-endian, 32 bytes fixed — GHSA-gfjj-g22q-2rq8)
//   - gasLimit (uint64 big-endian, 8 bytes fixed — GHSA-gfjj-g22q-2rq8)
//   - accountNonce (uint64 big-endian, 8 bytes fixed — GHSA-gfjj-g22q-2rq8)
//   - data (length-prefixed variable bytes, the EXACT tx.Data payload —
//     GHSA-gfjj-g22q-2rq8)
//
// The hash is canonical, deterministic, and has no collision ambiguity
// regardless of field values.
func ComputeStakeAuthorizationHash(
	chainID uint64,
	from, recipient Address,
	txType StakeAuthTxType,
	value *big.Int,
	commission uint32,
	nonce string,
	gasPrice *big.Int,
	gasLimit uint64,
	accountNonce uint64,
	data []byte,
) (Hash, error) {
	return ComputeStakeAuthorizationHashV(
		SupportedStakeAuthVersion,
		chainID, from, recipient, txType, value, commission, nonce,
		gasPrice, gasLimit, accountNonce, data,
	)
}

// ComputeStakeAuthorizationHashV computes the canonical stake
// authorization hash under an explicit rule version. It is the single
// implementation of the hash and the fail-closed version-dispatch point:
// any version other than StakeAuthVersionV3 (including the legacy
// StakeAuthVersionV2, which did not bind gas/nonce/data) is rejected with
// ErrStakeV2UnsupportedVersion. There is deliberately no legacy fallback:
// a v2 signature must never verify once the v3 rule is active
// (GHSA-gfjj-g22q-2rq8).
func ComputeStakeAuthorizationHashV(
	version StakeAuthVersion,
	chainID uint64,
	from, recipient Address,
	txType StakeAuthTxType,
	value *big.Int,
	commission uint32,
	nonce string,
	gasPrice *big.Int,
	gasLimit uint64,
	accountNonce uint64,
	data []byte,
) (Hash, error) {
	// Fail-closed rule dispatch. Unknown / legacy versions never reach
	// the hashing code below.
	if version != StakeAuthVersionV3 {
		return Hash{}, fmt.Errorf("%w: 0x%02x (supported: 0x%02x)", ErrStakeV2UnsupportedVersion, byte(version), byte(SupportedStakeAuthVersion))
	}
	if chainID == 0 {
		return Hash{}, ErrStakeV2ZeroChainID
	}
	if from == (Address{}) {
		return Hash{}, ErrStakeV2ZeroFrom
	}
	if recipient == (Address{}) {
		return Hash{}, ErrStakeV2ZeroRecipient
	}
	if txType != StakeAuthTypeStake && txType != StakeAuthTypeUnstake {
		return Hash{}, ErrStakeV2InvalidTxType
	}
	if value == nil {
		return Hash{}, ErrStakeV2ZeroValue
	}
	if value.Sign() < 0 {
		return Hash{}, ErrStakeV2NegativeValue
	}
	// Bound at 2^256-1 — same as EVM's max uint256; prevents a
	// malicious signer from constructing an oversized value that
	// serializes cleanly for them but overflows the on-chain math.
	maxVal := new(big.Int).Lsh(big.NewInt(1), 256)
	maxVal.Sub(maxVal, big.NewInt(1))
	if value.Cmp(maxVal) > 0 {
		return Hash{}, ErrStakeV2OversizedValue
	}
	if commission > StakeV2MaxCommission {
		return Hash{}, ErrStakeV2InvalidCommission
	}
	if nonce == "" {
		return Hash{}, ErrStakeV2EmptyNonce
	}
	if len(nonce) > StakeV2NonceMaxLen {
		return Hash{}, ErrStakeV2OversizedNonce
	}
	// GHSA-gfjj-g22q-2rq8: the gas price participates in the fee the
	// signer pays (executor credits the proposer gasUsed x gasPrice), so
	// it must be present, non-negative and uint256-bounded, exactly like
	// tx.Value.
	if gasPrice == nil {
		return Hash{}, ErrStakeV2NilGasPrice
	}
	if gasPrice.Sign() < 0 {
		return Hash{}, ErrStakeV2NegativeGasPrice
	}
	if gasPrice.Cmp(maxVal) > 0 {
		return Hash{}, ErrStakeV2OversizedGasPrice
	}
	// The Data payload is bound byte-exact; bound its length so a
	// non-canonical oversized payload cannot be smuggled into the
	// preimage. The canonical layout never exceeds
	// 4+2+StakeV2NonceMaxLen bytes (see StakeV2MaxAuthDataLen).
	if len(data) > StakeV2MaxAuthDataLen {
		return Hash{}, ErrStakeV2OversizedData
	}

	var buf []byte
	// Rule version — first byte of the preimage; selects the field
	// layout and domain below and prevents cross-version signature
	// replay.
	buf = append(buf, byte(version))

	// Domain tag — length-prefixed uint16 BE so the parser can skip it
	// unambiguously if we ever extend the format.
	domainBytes := []byte(StakeV3AuthDomain)
	buf = appendU16(buf, uint16(len(domainBytes)))
	buf = append(buf, domainBytes...)

	// chainID — 8 bytes fixed big-endian to match the rest of the
	// V2 identity layer's u64 helper (see multisig_v2.go).
	buf = appendU64(buf, chainID)

	// from — 20 raw bytes fixed.
	buf = append(buf, from[:]...)

	// recipient — 20 raw bytes fixed.
	buf = append(buf, recipient[:]...)

	// txType — 1 byte.
	buf = append(buf, byte(txType))

	// value — uint256 big-endian 32 bytes fixed.
	var valBuf [32]byte
	value.FillBytes(valBuf[:])
	buf = append(buf, valBuf[:]...)

	// commission — uint32 big-endian 4 bytes fixed.
	var commBuf [4]byte
	commBuf[0] = byte(commission >> 24)
	commBuf[1] = byte(commission >> 16)
	commBuf[2] = byte(commission >> 8)
	commBuf[3] = byte(commission)
	buf = append(buf, commBuf[:]...)

	// staking nonce — length-prefixed uint16 BE + raw bytes.
	nonceBytes := []byte(nonce)
	buf = appendU16(buf, uint16(len(nonceBytes)))
	buf = append(buf, nonceBytes...)

	// GHSA-gfjj-g22q-2rq8: gasPrice — uint256 big-endian 32 bytes fixed.
	// A relay/proposer raising the gas price post-signature is the core
	// fee-theft vector of the advisory (executor credits the proposer
	// gasUsed x effectiveGasPrice).
	var gasPriceBuf [32]byte
	gasPrice.FillBytes(gasPriceBuf[:])
	buf = append(buf, gasPriceBuf[:]...)

	// GHSA-gfjj-g22q-2rq8: gasLimit — uint64 big-endian 8 bytes fixed.
	// Binds the griefing vector (inflated limit) and the max fee
	// exposure.
	buf = appendU64(buf, gasLimit)

	// GHSA-gfjj-g22q-2rq8: account nonce — uint64 big-endian 8 bytes
	// fixed. The txpool admits nonces up to accountNonce+MaxNonceGap, so
	// an unbound tx.Nonce could be corrupted to a future value (stuck
	// tx) after signing; binding pins the tx's slot in the sender's
	// nonce sequence.
	buf = appendU64(buf, accountNonce)

	// GHSA-gfjj-g22q-2rq8: data — length-prefixed uint16 BE + raw bytes.
	// The v2 rule only bound the commission/nonce EXTRACTED from Data and
	// silently ignored trailing bytes; v3 binds the exact payload.
	buf = appendU16(buf, uint16(len(data)))
	buf = append(buf, data...)

	return Keccak256Hash(buf), nil
}

// appendU16 writes a uint16 in big-endian to buf and returns the
// extended slice. Used for length-prefixes. (appendU32 / appendU64
// are defined in multisig_v2.go and reused here.)
func appendU16(buf []byte, v uint16) []byte {
	return append(buf, byte(v>>8), byte(v))
}

// EncodeStakeAuthData returns the canonical tx.Data payload for a
// stake/unstake authorization: commission(4 BE) + nonceLen(2 BE) +
// nonce(nonceLen bytes). This is the single canonical encoder: offline
// signer tools (cmd/stakevalidator, cmd/sign_stake, cmd/stakeall) and the
// RPC producer (rpc/api.go Stake/Unstake) MUST all emit exactly this
// layout, because encoding.decodeStakeAuthData parses it exact-length and
// the v3 authorization hash binds the Data bytes as-is
// (GHSA-gfjj-g22q-2rq8). A shared encoder removes the layout-drift class
// of bug (cf. R78-UNSTAKE-DATA).
func EncodeStakeAuthData(commission uint32, nonce string) []byte {
	nonceBytes := []byte(nonce)
	out := make([]byte, 0, 4+2+len(nonceBytes))
	out = append(out, byte(commission>>24), byte(commission>>16), byte(commission>>8), byte(commission))
	out = appendU16(out, uint16(len(nonceBytes)))
	return append(out, nonceBytes...)
}
