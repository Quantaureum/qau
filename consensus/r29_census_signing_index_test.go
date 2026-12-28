package consensus

import "testing"

// R29: canonicalizing census indices must keep the index the attestation
// signature was computed over, and the census wire format must carry it.
func TestR29_CanonicalizeCensusPreservesSigningIndex(t *testing.T) {
	SetEpochRewardsCanonicalOrderActivation(1)
	defer SetEpochRewardsCanonicalOrderActivation(0)
	SetEpochRewardsCensusSigningIndexActivation(1)
	defer SetEpochRewardsCensusSigningIndexActivation(0)

	v1 := &Validator{Address: [20]byte{0x02}}
	v2 := &Validator{Address: [20]byte{0x01}}
	live := []*Validator{v1, v2}
	atts := []*Attestation{{ValidatorIndex: 0, Slot: 7}}
	props := map[uint64]int{7: 0}

	got, gotProps := CanonicalizeCensusIndices(1, live, atts, props)
	if len(got) != 1 {
		t.Fatalf("expected 1 attestation, got %d", len(got))
	}
	if got[0].ValidatorIndex != 1 {
		t.Fatalf("expected canonical index 1, got %d", got[0].ValidatorIndex)
	}
	if !got[0].HasSigningIndex || got[0].SigningIndex != 0 {
		t.Fatalf("expected preserved signing index 0, got %+v", got[0])
	}
	if gotProps[7] != 1 {
		t.Fatalf("expected canonical proposer index 1, got %d", gotProps[7])
	}

	data := SerializeAttestationCensus(got, gotProps)
	decoded, decodedProps, err := DeserializeAttestationCensus(data)
	if err != nil {
		t.Fatalf("deserialize v2 census: %v", err)
	}
	if len(decoded) != 1 || decoded[0].ValidatorIndex != 1 {
		t.Fatalf("decoded census mismatch: %+v", decoded)
	}
	if !decoded[0].HasSigningIndex || decoded[0].SigningIndex != 0 {
		t.Fatalf("signing index lost in roundtrip: %+v", decoded[0])
	}
	if decodedProps[7] != 1 {
		t.Fatalf("decoded proposer index mismatch: %v", decodedProps)
	}

	legacy := SerializeAttestationCensus([]*Attestation{{ValidatorIndex: 0, Slot: 7}}, map[uint64]int{7: 0})
	legacyDecoded, _, err := DeserializeAttestationCensus(legacy)
	if err != nil {
		t.Fatalf("deserialize legacy census: %v", err)
	}
	if len(legacyDecoded) != 1 || legacyDecoded[0].HasSigningIndex {
		t.Fatalf("legacy census must not carry signing index: %+v", legacyDecoded)
	}
}

// TestR29_CensusSigningIndexDisabledByDefault guards the compatibility gate:
// enabling canonical reward order alone must NOT emit the v2 census magic.
func TestR29_CensusSigningIndexDisabledByDefault(t *testing.T) {
	SetEpochRewardsCanonicalOrderActivation(1)
	defer SetEpochRewardsCanonicalOrderActivation(0)
	SetEpochRewardsCensusSigningIndexActivation(0)
	defer SetEpochRewardsCensusSigningIndexActivation(0)

	live := []*Validator{{Address: [20]byte{0x02}}, {Address: [20]byte{0x01}}}
	atts := []*Attestation{{ValidatorIndex: 0, Slot: 7}}
	got, props := CanonicalizeCensusIndices(1, live, atts, map[uint64]int{7: 0})
	if len(got) != 1 || got[0].HasSigningIndex {
		t.Fatalf("v2 signing index leaked while activation is disabled: %+v", got)
	}
	if IsV2AttestationCensus(SerializeAttestationCensus(got, props)) {
		t.Fatal("v2 census magic emitted while activation is disabled")
	}
}
