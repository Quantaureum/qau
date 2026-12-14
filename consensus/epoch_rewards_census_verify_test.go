// Quantaureum Node source, version 1.0.0.
package consensus

// Regression tests for the GHSA-vgrq-2x72-7m5h (QNT-01) fix: fail-closed
// signature verification of the epoch-boundary attestation census before it
// may influence epoch reward settlement. The census wire format deliberately
// omits Source.Root / Target.Root / KeyVersion, so the verifier reconstructs
// them from consensus state; these tests pin that reconstruction against both
// honest (signed by real Dilithium3 keys) and fabricated census entries.

import (
	"bytes"
	"math/big"
	"sort"
	"strings"
	"testing"

	"github.com/quantaureum/qau/crypto"
	"github.com/quantaureum/qau/types"
)

const censusVerifyTestEpoch = uint64(5)

// buildCensusVerifyQPOS returns a QPOS with 6 active validators carrying REAL
// Dilithium3 keypairs, plus the matching private keys for signing. The
// keypairs are returned in the validator-set ORDER (NewValidatorSet sorts by
// address), so keypairs[i] signs for ValidatorIndex i.
func buildCensusVerifyQPOS(t *testing.T) (*QPOS, []*crypto.KeyPair) {
	t.Helper()
	stake := new(big.Int).Mul(big.NewInt(33000), big.NewInt(1_000_000_000_000_000_000))
	type keyedValidator struct {
		validator *Validator
		keypair   *crypto.KeyPair
	}
	pairs := make([]keyedValidator, 0, 6)
	for i := 0; i < 6; i++ {
		kp, err := crypto.GenerateKeyPair()
		if err != nil {
			t.Fatalf("GenerateKeyPair[%d] failed: %v", i, err)
		}
		pubBytes := kp.Public.Bytes()
		var addr types.Address
		copy(addr[:], pubBytes[len(pubBytes)-len(addr):])
		pairs = append(pairs, keyedValidator{
			validator: &Validator{
				Address:        addr,
				Stake:          new(big.Int).Set(stake),
				Active:         true,
				PublicKeyBytes: append([]byte(nil), pubBytes...),
			},
			keypair: kp,
		})
	}
	// NewValidatorSet orders validators by address; pre-sort so the caller's
	// index domain matches the set's ValidatorIndex domain.
	sort.Slice(pairs, func(i, j int) bool {
		return bytes.Compare(pairs[i].validator.Address[:], pairs[j].validator.Address[:]) < 0
	})
	validators := make([]*Validator, len(pairs))
	keypairs := make([]*crypto.KeyPair, len(pairs))
	for i, p := range pairs {
		validators[i] = p.validator
		keypairs[i] = p.keypair
	}
	vs, err := NewValidatorSet(validators)
	if err != nil {
		t.Fatalf("NewValidatorSet failed: %v", err)
	}
	q, err := NewQPOS(vs)
	if err != nil {
		t.Fatalf("NewQPOS failed: %v", err)
	}
	return q, keypairs
}

// armCensusVerifyGate activates CENSUS-VERIFY for the test epoch and restores
// the previous global state after the test.
func armCensusVerifyGate(t *testing.T) {
	t.Helper()
	prev := EpochRewardsCensusVerifyActivation()
	SetEpochRewardsCensusVerifyActivation(censusVerifyTestEpoch)
	t.Cleanup(func() { SetEpochRewardsCensusVerifyActivation(prev) })
}

// setCensusVerifyEpochRoots records the canonical epoch boundary roots the
// verifier reconstructs Source.Root / Target.Root from: source epoch
// (epoch-1) and the attested epoch itself. Returns both roots so the signed
// attestations bind exactly the recorded values.
func setCensusVerifyEpochRoots(t *testing.T, q *QPOS, epoch uint64) (sourceRoot, targetRoot types.Hash) {
	t.Helper()
	sourceRoot = types.Hash{0xA1}
	targetRoot = types.Hash{0xB2}
	q.SetEpochBlockRoot(epoch-1, sourceRoot)
	q.SetEpochBlockRoot(epoch, targetRoot)
	return sourceRoot, targetRoot
}

// makeSignedCensusAttestations builds one honestly signed attestation per
// validator over distinct slots of the test epoch, mirroring the producer's
// census assembly (CreateAttestation field values + SignAttestation).
func makeSignedCensusAttestations(t *testing.T, q *QPOS, kps []*crypto.KeyPair, epoch uint64, sourceRoot, targetRoot types.Hash) []*Attestation {
	t.Helper()
	start := EpochStartSlot(epoch)
	atts := make([]*Attestation, 0, len(kps))
	for vi, kp := range kps {
		att := &Attestation{
			Slot:            start + uint64(vi),
			BeaconBlockRoot: types.Hash{byte(vi + 1)},
			Source:          AttestationCheckpoint{Epoch: epoch - 1, Root: sourceRoot},
			Target:          AttestationCheckpoint{Epoch: epoch, Root: targetRoot},
			ValidatorIndex:  vi,
			KeyVersion:      2,
		}
		if err := q.SignAttestation(att, kp.Private); err != nil {
			t.Fatalf("SignAttestation[%d] failed: %v", vi, err)
		}
		atts = append(atts, att)
	}
	return atts
}

// censusVerifyProposerTable builds an in-range proposer table covering the
// attested slots.
func censusVerifyProposerTable(atts []*Attestation) map[uint64]int {
	proposers := make(map[uint64]int, len(atts))
	for _, att := range atts {
		proposers[att.Slot] = att.ValidatorIndex
	}
	return proposers
}

// TestCensusVerifyGateDisabledByDefault pins the legacy compatibility window:
// with the CENSUS-VERIFY activation at 0 (the default) verification is a
// no-op for EVERY epoch, so historical boundary blocks replay byte-identically
// even though their attestations were signed under retired signing formats.
func TestCensusVerifyGateDisabledByDefault(t *testing.T) {
	if EpochRewardsCensusVerifyActivation() != 0 {
		t.Fatalf("precondition: activation gate must default to 0, got %d", EpochRewardsCensusVerifyActivation())
	}
	q, _ := buildCensusVerifyQPOS(t)

	// Fabricated census: garbage signature, out-of-range proposer index.
	atts := []*Attestation{{
		Slot:           EpochStartSlot(censusVerifyTestEpoch),
		ValidatorIndex: 0,
		Signature:      []byte{0x00},
	}}
	proposers := map[uint64]int{EpochStartSlot(censusVerifyTestEpoch): 999999}

	if err := q.VerifyAttestationCensus(censusVerifyTestEpoch, atts, proposers); err != nil {
		t.Fatalf("gate disabled: fabricated census must pass unchanged (legacy replay), got error: %v", err)
	}
}

// TestCensusVerifyHonestCensusPasses is the positive control: a census built
// by an honest producer (real signatures over the canonical roots) passes the
// settlement verifier, and the proposer table it committed is accepted.
func TestCensusVerifyHonestCensusPasses(t *testing.T) {
	armCensusVerifyGate(t)
	q, kps := buildCensusVerifyQPOS(t)
	_, targetRoot := setCensusVerifyEpochRoots(t, q, censusVerifyTestEpoch)
	atts := makeSignedCensusAttestations(t, q, kps, censusVerifyTestEpoch, types.Hash{0xA1}, targetRoot)
	proposers := censusVerifyProposerTable(atts)

	// Wire format must be unchanged: serialize → deserialize → verify.
	serialized := SerializeAttestationCensus(atts, proposers)
	gotAtts, gotProps, err := DeserializeAttestationCensus(serialized)
	if err != nil {
		t.Fatalf("DeserializeAttestationCensus failed: %v", err)
	}
	if len(gotAtts) != len(atts) {
		t.Fatalf("round trip count mismatch: got %d want %d", len(gotAtts), len(atts))
	}
	for i := range gotAtts {
		if gotAtts[i].Source.Root != (types.Hash{}) || gotAtts[i].Target.Root != (types.Hash{}) {
			t.Fatalf("wire format changed: deserialized census carries roots (entry %d)", i)
		}
	}
	if err := q.VerifyAttestationCensus(censusVerifyTestEpoch, gotAtts, gotProps); err != nil {
		t.Fatalf("honest census failed verification: %v", err)
	}
}

// TestCensusVerifyHonestRewardsUnchanged proves the fix does not alter the
// reward arithmetic: the SAME honest attestation set yields IDENTICAL rewards
// whether settled from the original structs or from the serialized census
// (after verification).
func TestCensusVerifyHonestRewardsUnchanged(t *testing.T) {
	armCensusVerifyGate(t)
	q, kps := buildCensusVerifyQPOS(t)
	_, targetRoot := setCensusVerifyEpochRoots(t, q, censusVerifyTestEpoch)
	atts := makeSignedCensusAttestations(t, q, kps, censusVerifyTestEpoch, types.Hash{0xA1}, targetRoot)
	proposers := censusVerifyProposerTable(atts)

	serialized := SerializeAttestationCensus(atts, proposers)
	gotAtts, gotProps, err := DeserializeAttestationCensus(serialized)
	if err != nil {
		t.Fatalf("DeserializeAttestationCensus failed: %v", err)
	}
	if err := q.VerifyAttestationCensus(censusVerifyTestEpoch, gotAtts, gotProps); err != nil {
		t.Fatalf("honest census failed verification: %v", err)
	}

	direct := q.ComputeEpochRewardsFromCensus(censusVerifyTestEpoch, atts, proposers)
	fromCensus := q.ComputeEpochRewardsFromCensus(censusVerifyTestEpoch, gotAtts, gotProps)
	if direct == nil || fromCensus == nil {
		t.Fatalf("nil rewards: direct=%v fromCensus=%v", direct, fromCensus)
	}
	if direct.TotalRewards.Cmp(fromCensus.TotalRewards) != 0 {
		t.Fatalf("TotalRewards diverged: direct=%s fromCensus=%s",
			direct.TotalRewards.String(), fromCensus.TotalRewards.String())
	}
	if direct.TotalPenalties.Cmp(fromCensus.TotalPenalties) != 0 {
		t.Fatalf("TotalPenalties diverged: direct=%s fromCensus=%s",
			direct.TotalPenalties.String(), fromCensus.TotalPenalties.String())
	}
	if len(direct.AttesterRewards) != len(fromCensus.AttesterRewards) {
		t.Fatalf("attester reward map size diverged: direct=%d fromCensus=%d",
			len(direct.AttesterRewards), len(fromCensus.AttesterRewards))
	}
	for idx, amount := range direct.AttesterRewards {
		if fromCensus.AttesterRewards[idx].Cmp(amount) != 0 {
			t.Fatalf("attester reward[%d] diverged: direct=%s fromCensus=%s",
				idx, amount.String(), fromCensus.AttesterRewards[idx].String())
		}
	}
	for idx, amount := range direct.ProposerRewards {
		if fromCensus.ProposerRewards[idx].Cmp(amount) != 0 {
			t.Fatalf("proposer reward[%d] diverged: direct=%s fromCensus=%s",
				idx, amount.String(), fromCensus.ProposerRewards[idx].String())
		}
	}
}

// TestCensusVerifyRejectsFabricatedEntries walks the GHSA-vgrq-2x72-7m5h
// attack matrix: every way an epoch-boundary proposer can fabricate or
// redirect a census entry must fail verification (fail-closed), with the gate
// armed.
func TestCensusVerifyRejectsFabricatedEntries(t *testing.T) {
	armCensusVerifyGate(t)
	q, kps := buildCensusVerifyQPOS(t)
	_, targetRoot := setCensusVerifyEpochRoots(t, q, censusVerifyTestEpoch)
	honest := makeSignedCensusAttestations(t, q, kps, censusVerifyTestEpoch, types.Hash{0xA1}, targetRoot)

	cases := []struct {
		name  string
		mutte func(att *Attestation) *Attestation
	}{
		{
			// Redirect an honest validator's entry to another index: the
			// signature binds the validator index, so the claim fails.
			name: "swapped validator index",
			mutte: func(att *Attestation) *Attestation {
				c := deepCopyAttestation(att)
				c.ValidatorIndex = (c.ValidatorIndex + 1) % len(kps)
				return c
			},
		},
		{
			// Moved to a different slot inside the epoch: the signature binds
			// the slot.
			name: "shifted slot within epoch",
			mutte: func(att *Attestation) *Attestation {
				c := deepCopyAttestation(att)
				c.Slot = c.Slot + 1
				return c
			},
		},
		{
			// Moved to a slot of a DIFFERENT epoch: structural epoch
			// consistency rejects it before signature work.
			name: "slot outside rewarded epoch",
			mutte: func(att *Attestation) *Attestation {
				c := deepCopyAttestation(att)
				c.Slot = c.Slot + SlotsPerEpoch
				return c
			},
		},
		{
			// Re-labeled source epoch: the verifier reconstructs the
			// canonical root of the CLAIMED source epoch, which differs from
			// the root the signature was made over.
			name: "relabeled source epoch",
			mutte: func(att *Attestation) *Attestation {
				c := deepCopyAttestation(att)
				q.SetEpochBlockRoot(c.Source.Epoch-1, types.Hash{0xA2})
				c.Source.Epoch = c.Source.Epoch - 1
				return c
			},
		},
		{
			// The GHSA explicitly reports empty signatures being accepted.
			name: "empty signature",
			mutte: func(att *Attestation) *Attestation {
				c := deepCopyAttestation(att)
				c.Signature = nil
				return c
			},
		},
		{
			// Fully fabricated entry with attacker-chosen signature bytes.
			name: "garbage signature",
			mutte: func(att *Attestation) *Attestation {
				c := deepCopyAttestation(att)
				c.Signature = make([]byte, crypto.Dilithium3SignatureSize)
				c.Signature[0] = 0x5A
				return c
			},
		},
		{
			// KeyVersion beyond the bounded candidate range: no candidate
			// reconstructs the signed message.
			name: "key version beyond candidate range",
			mutte: func(att *Attestation) *Attestation {
				c := deepCopyAttestation(att)
				c.KeyVersion = 100
				if err := q.SignAttestation(c, kps[c.ValidatorIndex].Private); err != nil {
					t.Fatalf("sign with kv=100 failed: %v", err)
				}
				return c
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tampered := make([]*Attestation, 0, len(honest))
			for i, att := range honest {
				if i == 0 {
					tampered = append(tampered, tc.mutte(att))
				} else {
					tampered = append(tampered, att)
				}
			}
			proposers := censusVerifyProposerTable(honest)
			err := q.VerifyAttestationCensus(censusVerifyTestEpoch, tampered, proposers)
			if err == nil {
				t.Fatalf("fabricated census entry (%s) was ACCEPTED — fail-closed broken", tc.name)
			}
		})
	}

	t.Run("proposer table index out of range", func(t *testing.T) {
		proposers := censusVerifyProposerTable(honest)
		proposers[EpochStartSlot(censusVerifyTestEpoch)+SlotsPerEpoch-1] = len(honest) + 7
		if err := q.VerifyAttestationCensus(censusVerifyTestEpoch, honest, proposers); err == nil {
			t.Fatal("out-of-range proposer table index was ACCEPTED")
		}
	})
}

// TestCensusVerifySourceEpochZeroCandidates covers the CONS-003 exemption:
// genesis-justified attestations (Source.Epoch == 0) verify against both
// plausible genesis-justified roots (zero hash and the recorded epoch-0
// boundary root).
func TestCensusVerifySourceEpochZeroCandidates(t *testing.T) {
	armCensusVerifyGate(t)
	q, kps := buildCensusVerifyQPOS(t)
	_, targetRoot := setCensusVerifyEpochRoots(t, q, censusVerifyTestEpoch)
	q.SetEpochBlockRoot(0, types.Hash{0xC3}) // recorded genesis boundary root

	start := EpochStartSlot(censusVerifyTestEpoch)
	for _, sourceRoot := range []types.Hash{{}, {0xC3}} {
		att := &Attestation{
			Slot:            start,
			BeaconBlockRoot: types.Hash{0x01},
			Source:          AttestationCheckpoint{Epoch: 0, Root: sourceRoot},
			Target:          AttestationCheckpoint{Epoch: censusVerifyTestEpoch, Root: targetRoot},
			ValidatorIndex:  0,
			KeyVersion:      0,
		}
		if err := q.SignAttestation(att, kps[0].Private); err != nil {
			t.Fatalf("SignAttestation failed: %v", err)
		}
		if err := q.VerifyAttestationCensus(censusVerifyTestEpoch, []*Attestation{att}, nil); err != nil {
			t.Fatalf("Source.Epoch=0 attestation with root %x failed verification: %v", sourceRoot, err)
		}
	}
}

// TestFilterVerifiableCensus pins the producer-side constructor parity: the
// filter uses the SAME predicate as the settlement verifier, keeps every
// honest entry, and drops fabricated ones. Below the activation epoch it is
// an identity function.
func TestFilterVerifiableCensus(t *testing.T) {
	q, kps := buildCensusVerifyQPOS(t)
	_, targetRoot := setCensusVerifyEpochRoots(t, q, censusVerifyTestEpoch)
	honest := makeSignedCensusAttestations(t, q, kps, censusVerifyTestEpoch, types.Hash{0xA1}, targetRoot)
	proposers := censusVerifyProposerTable(honest)

	// Below the gate: unchanged.
	gotAtts, gotProps := q.FilterVerifiableCensus(censusVerifyTestEpoch, honest, proposers)
	if len(gotAtts) != len(honest) || len(gotProps) != len(proposers) {
		t.Fatal("filter must be identity below the activation epoch")
	}

	armCensusVerifyGate(t)

	fabricated := deepCopyAttestation(honest[0])
	fabricated.Signature = make([]byte, crypto.Dilithium3SignatureSize)
	fabricated.Signature[0] = 0x5A

	mixed := []*Attestation{honest[0], fabricated, honest[1]}
	keptAtts, keptProps := q.FilterVerifiableCensus(censusVerifyTestEpoch, mixed, proposers)
	if len(keptAtts) != 2 {
		t.Fatalf("filter kept %d entries, want 2 (fabricated entry must be dropped)", len(keptAtts))
	}
	for _, att := range keptAtts {
		if bytes.Equal(att.Signature, fabricated.Signature) {
			t.Fatal("fabricated entry survived the filter")
		}
	}
	if len(keptProps) != len(proposers) {
		t.Fatalf("proposer table entries dropped: got %d want %d", len(keptProps), len(proposers))
	}

	// Out-of-range proposer table entries are dropped at build time.
	badProps := map[uint64]int{EpochStartSlot(censusVerifyTestEpoch): 424242}
	_, cleanedProps := q.FilterVerifiableCensus(censusVerifyTestEpoch, nil, badProps)
	if len(cleanedProps) != 0 {
		t.Fatalf("out-of-range proposer entry survived the filter: %v", cleanedProps)
	}

	// An all-honest census survives the filter intact.
	keptAtts, _ = q.FilterVerifiableCensus(censusVerifyTestEpoch, honest, proposers)
	if len(keptAtts) != len(honest) {
		t.Fatalf("honest entries dropped: got %d want %d", len(keptAtts), len(honest))
	}
}

// TestCensusVerifySessionKeyRotationEntry (P3-b-①) pins the session-key path
// of the settlement verifier: after the validator rotates to a session key
// with activation epoch 6, a census entry whose Target.Epoch is 6 must verify
// against the EffectiveSessionPubKey resolution (the exact mirror of the
// gossip intake gate), using a signature made with the session key.
func TestCensusVerifySessionKeyRotationEntry(t *testing.T) {
	armCensusVerifyGate(t)
	q, kps := buildCensusVerifyQPOS(t)
	sourceRoot := types.Hash{0xA1}
	targetRoot := types.Hash{0xB2}
	q.SetEpochBlockRoot(5, sourceRoot)
	q.SetEpochBlockRoot(6, targetRoot)

	v0 := q.validators.Validators()[0]
	master := types.Address{0xFE}
	if err := q.ApplyValidatorKeyTx(v0.Address, EncodeVKBindMaster(v0.Address, master), 1, 5); err != nil {
		t.Fatalf("bind master failed: %v", err)
	}
	sessionKP, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}
	if err := q.ApplyValidatorKeyTx(v0.Address, EncodeVKRotateSession(v0.Address, 6, sessionKP.Public.Bytes()), 2, 5); err != nil {
		t.Fatalf("rotate session key failed: %v", err)
	}

	att := &Attestation{
		Slot:            EpochStartSlot(6),
		BeaconBlockRoot: types.Hash{0x01},
		Source:          AttestationCheckpoint{Epoch: 5, Root: sourceRoot},
		Target:          AttestationCheckpoint{Epoch: 6, Root: targetRoot},
		ValidatorIndex:  0,
		KeyVersion:      0,
	}
	if err := q.SignAttestation(att, sessionKP.Private); err != nil {
		t.Fatalf("SignAttestation with session key failed: %v", err)
	}
	_ = kps // individual keys unused for this entry

	if err := q.VerifyAttestationCensus(6, []*Attestation{att}, nil); err != nil {
		t.Fatalf("session-key-signed census entry failed verification: %v", err)
	}
}

// TestCensusVerifyRevokedValidatorEntryRejected (P3-b-②) pins the revocation
// gate: a census entry signed by a validator whose identity was revoked (via
// the master-bound VKOpRevoke op) fails the settlement verifier even though
// the signature itself is cryptographically valid, and one revoked entry
// fails the WHOLE census (fail-closed).
func TestCensusVerifyRevokedValidatorEntryRejected(t *testing.T) {
	armCensusVerifyGate(t)
	q, kps := buildCensusVerifyQPOS(t)
	sourceRoot, targetRoot := setCensusVerifyEpochRoots(t, q, censusVerifyTestEpoch)
	atts := makeSignedCensusAttestations(t, q, kps, censusVerifyTestEpoch, sourceRoot, targetRoot)

	v1 := q.validators.Validators()[1]
	master := types.Address{0xFD}
	if err := q.ApplyValidatorKeyTx(v1.Address, EncodeVKBindMaster(v1.Address, master), 1, censusVerifyTestEpoch-1); err != nil {
		t.Fatalf("bind master failed: %v", err)
	}
	if err := q.ApplyValidatorKeyTx(master, EncodeVKRevoke(v1.Address), 2, censusVerifyTestEpoch-1); err != nil {
		t.Fatalf("revoke failed: %v", err)
	}

	err := q.VerifyAttestationCensus(censusVerifyTestEpoch, atts, nil)
	if err == nil {
		t.Fatal("revoked validator's census entry was ACCEPTED — fail-closed broken")
	}
	if !strings.Contains(err.Error(), "revoked") {
		t.Errorf("error should name the revocation reason, got: %v", err)
	}
}
