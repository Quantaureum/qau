// Quantaureum Node source, version 1.0.0.
package consensus

// M4-F4 producer-side regression: the on-chain epoch census must be expressed
// in the CANONICAL (address-sorted) index domain when the canonical reward
// order is active.
//
// Attestations are created and verified in the node's live insertion order —
// that is what ProcessAttestation resolves ValidatorIndex against, and the
// mixed-order fixtures below mirror it: a long-running node holds [V2, V3, V1]
// after a post-genesis stake appended V1 at the tail. The reward consumer
// resolves census indices through the address-sorted slice once the canonical
// order is active. If the producer embeds live-order positions verbatim, the
// consumer credits the position at the wrong address: the tests below pin the
// correct attribution (the ATTESTING validators are paid, the missed one is
// penalized) and that both insertion orders credit identical addresses.

import (
	"math/big"
	"reflect"
	"testing"

	"github.com/quantaureum/qau/types"
)

// m4c_liveOrder returns the mixed insertion order [V2, V3, V1] used by the
// producer-side fixtures; V1 sorts first but was appended last by the live
// staking path.
func m4c_liveOrder() []*Validator {
	return []*Validator{
		m4f4_validator(m4f4V2, 2000),
		m4f4_validator(m4f4V3, 1000),
		m4f4_validator(m4f4V1, 3000),
	}
}

// m4c_liveCensus builds an epoch-1 census in the LIVE index domain: V2 (live
// index 0) and V3 (live index 1) attested, V1 (live index 2) missed, and V2
// (live index 0) proposed the only attested slot.
func m4c_liveCensus() ([]*Attestation, map[uint64]int) {
	atts := []*Attestation{
		{Slot: 32, BeaconBlockRoot: types.Hash{0x01},
			Source:         AttestationCheckpoint{Epoch: 0, Root: types.Hash{0x11}},
			Target:         AttestationCheckpoint{Epoch: 1, Root: types.Hash{0x22}},
			ValidatorIndex: 0, Signature: []byte{0xDE, 0xAD, 0x02}, KeyVersion: 1},
		{Slot: 33, BeaconBlockRoot: types.Hash{0x02},
			Source:         AttestationCheckpoint{Epoch: 0, Root: types.Hash{0x11}},
			Target:         AttestationCheckpoint{Epoch: 1, Root: types.Hash{0x22}},
			ValidatorIndex: 1, Signature: []byte{0xDE, 0xAD, 0x03}, KeyVersion: 1},
	}
	return atts, map[uint64]int{32: 0}
}

// m4c_attesters returns the addresses that actually attested in
// m4c_liveCensus (V2 and V3), plus the missed one (V1).
func m4c_attesters() (attested []types.Address, missed types.Address) {
	return []types.Address{m4f4V2, m4f4V3}, m4f4V1
}

// TestM4F4_CensusIndicesTranslatedToCanonicalDomain pins the producer-side
// translation: live positions [0,1] (V2,V3) become canonical positions [1,2],
// the committed proposer moves from live 0 to canonical 1, and neither the
// input attestations nor the caller's proposer map is mutated.
func TestM4F4_CensusIndicesTranslatedToCanonicalDomain(t *testing.T) {
	SetEpochRewardsCanonicalOrderActivation(1)
	defer SetEpochRewardsCanonicalOrderActivation(0)

	live := m4c_liveOrder()
	atts, proposers := m4c_liveCensus()

	gotAtts, gotProps := CanonicalizeCensusIndices(1, live, atts, proposers)

	if len(gotAtts) != 2 {
		t.Fatalf("translated census has %d attestations, want 2", len(gotAtts))
	}
	wantIdx := []int{1, 2} // canonical: V2 -> 1, V3 -> 2
	for i, want := range wantIdx {
		if gotAtts[i].ValidatorIndex != want {
			t.Fatalf("attestation %d: canonical index = %d, want %d", i, gotAtts[i].ValidatorIndex, want)
		}
	}
	if got := gotProps[32]; got != 1 {
		t.Fatalf("proposer slot 32: canonical index = %d, want 1 (V2)", got)
	}

	// The caller's live-domain data must be untouched: the same attestation
	// objects feed finality/slashing bookkeeping and stay in live order.
	if atts[0].ValidatorIndex != 0 || atts[1].ValidatorIndex != 1 {
		t.Fatalf("input attestations mutated: got indices %d,%d want 0,1",
			atts[0].ValidatorIndex, atts[1].ValidatorIndex)
	}
	if proposers[32] != 0 {
		t.Fatalf("input proposer map mutated: slot 32 = %d, want 0", proposers[32])
	}
	if gotAtts[0] == atts[0] {
		t.Fatal("translated attestations must be copies, not the caller's objects")
	}
}

// TestM4F4_CensusTranslationGateOffIsIdentity pins the inert default: with
// activation 0 the helper returns the inputs unchanged, so the embedded census
// is byte-for-byte the legacy payload.
func TestM4F4_CensusTranslationGateOffIsIdentity(t *testing.T) {
	SetEpochRewardsCanonicalOrderActivation(0)

	atts, proposers := m4c_liveCensus()
	gotAtts, gotProps := CanonicalizeCensusIndices(1, m4c_liveOrder(), atts, proposers)

	if &gotAtts[0] != &atts[0] {
		t.Fatal("activation 0 must not copy the attestation slice")
	}
	if gotProps[32] != proposers[32] {
		t.Fatalf("activation 0 changed proposer slot 32: %d != %d", gotProps[32], proposers[32])
	}
	if !reflect.DeepEqual(SerializeAttestationCensus(gotAtts, gotProps), SerializeAttestationCensus(atts, proposers)) {
		t.Fatal("activation 0 changed the serialized census payload")
	}
}

// TestM4F4_TranslatedCensusCreditsTheAttestingValidators is the end-to-end
// regression for the audit finding: a producer holding the mixed order
// [V2, V3, V1] embeds the census, and every consumer (the producer itself and
// a node rebuilt in sorted order) must credit V2 and V3 — the validators that
// actually attested — and penalize V1.
//
// Without the producer-side translation the consumer resolves live index 0
// against the sorted slice and pays V1, who never attested (see the documented
// wrong-attribution check below): the reward recipient flips with the
// consumer's insertion order.
func TestM4F4_TranslatedCensusCreditsTheAttestingValidators(t *testing.T) {
	SetEpochRewardsCanonicalOrderActivation(1)
	defer SetEpochRewardsCanonicalOrderActivation(0)

	live := m4c_liveOrder()
	liveQPOS := m4f4_qposWithOrder(t, live)
	sortedQPOS := m4f4_qposWithOrder(t, []*Validator{
		m4f4_validator(m4f4V1, 3000),
		m4f4_validator(m4f4V2, 2000),
		m4f4_validator(m4f4V3, 1000),
	})

	atts, proposers := m4c_liveCensus()

	// Documented defect shape: consuming the UNTRANSLATED (live-domain)
	// census under the canonical order pays canonical index 0, i.e. V1, even
	// though V1 never attested. This is the wrong-recipient bug the
	// translation removes; if this ever starts paying V2, the fixture no
	// longer models the live index domain.
	untranslated := sortedQPOS.ComputeEpochRewardsFromCensus(1, atts, proposers)
	if _, paid := untranslated.AttesterRewards[0]; !paid {
		t.Fatalf("fixture drifted: untranslated census no longer pays canonical index 0, got %v",
			untranslated.AttesterRewards)
	}

	translatedAtts, translatedProps := CanonicalizeCensusIndices(1, live, atts, proposers)

	creditedAddresses := func(q *QPOS) map[types.Address]*big.Int {
		rewards := q.ComputeEpochRewardsFromCensus(1, translatedAtts, translatedProps)
		targets := CanonicalRewardValidators(1, q.GetValidatorSet().Validators())
		out := make(map[types.Address]*big.Int, len(rewards.AttesterRewards))
		for idx, amount := range rewards.AttesterRewards {
			if idx < 0 || idx >= len(targets) {
				t.Fatalf("reward index %d out of range (have %d targets)", idx, len(targets))
			}
			out[targets[idx].Address] = amount
		}
		return out
	}

	producerView := creditedAddresses(liveQPOS)
	rebuilderView := creditedAddresses(sortedQPOS)

	attested, missed := m4c_attesters()
	for _, view := range []struct {
		name  string
		addrs map[types.Address]*big.Int
	}{{"producer(live order)", producerView}, {"rebuilder(sorted order)", rebuilderView}} {
		if len(view.addrs) != len(attested) {
			t.Fatalf("%s: credited %d addresses, want %d (map=%v)", view.name, len(view.addrs), len(attested), view.addrs)
		}
		for _, addr := range attested {
			amount, ok := view.addrs[addr]
			if !ok || amount.Sign() <= 0 {
				t.Fatalf("%s: attesting validator %x was not paid (map=%v)", view.name, addr[0], view.addrs)
			}
		}
		if _, paid := view.addrs[missed]; paid {
			t.Fatalf("%s: non-attesting validator %x was paid (map=%v)", view.name, missed[0], view.addrs)
		}
	}

	// The two views must agree exactly: the rebuilder's state root must equal
	// the producer's. V2 staked twice as much as V3, so its base reward is
	// strictly larger — this also pins that the stake is looked up at the
	// canonical position of the ATTESTING validator.
	if !reflect.DeepEqual(producerView, rebuilderView) {
		t.Fatalf("credit maps diverge across insertion orders:\nproducer=%v\nrebuilder=%v",
			producerView, rebuilderView)
	}
	if producerView[m4f4V2].Cmp(producerView[m4f4V3]) <= 0 {
		t.Fatalf("V2 (stake 2000) reward %s must exceed V3 (stake 1000) reward %s",
			producerView[m4f4V2], producerView[m4f4V3])
	}

	// The committed proposer (V2, canonical index 1) must be paid too.
	rewards := liveQPOS.ComputeEpochRewardsFromCensus(1, translatedAtts, translatedProps)
	if amount := rewards.ProposerRewards[1]; amount == nil || amount.Sign() <= 0 {
		t.Fatalf("canonical proposer index 1 (V2) not paid: %v", rewards.ProposerRewards)
	}

	// The missed validator (V1, canonical index 0) carries the inactivity
	// penalty and nobody else does.
	if _, ok := rewards.Penalties[0]; !ok {
		t.Fatalf("expected inactivity penalty on canonical index 0 (V1), got %v", rewards.Penalties)
	}
	for idx := range rewards.Penalties {
		if idx != 0 {
			t.Fatalf("unexpected penalty on canonical index %d: %v", idx, rewards.Penalties)
		}
	}
}
