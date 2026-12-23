// Quantaureum Node source, version 1.0.0.
package consensus

import (
	"math/big"
	"testing"

	"github.com/quantaureum/qau/types"
)

// R123-GHSA-m3h2 regression test: the transaction executor's permanently
// slashed predicate must report permanent slashes (double-signing class) and
// must not report temporary jails.
func TestR123_IsPermanentlySlashedAddress(t *testing.T) {
	addrA := types.Address{0xA1}
	addrB := types.Address{0xB2}
	vs, err := NewValidatorSet([]*Validator{
		{Address: addrA, Stake: big.NewInt(1000), Active: true},
		{Address: addrB, Stake: big.NewInt(1000), Active: true},
	})
	if err != nil {
		t.Fatalf("NewValidatorSet: %v", err)
	}
	q, err := NewQPOS(vs)
	if err != nil {
		t.Fatalf("NewQPOS: %v", err)
	}
	if q.IsPermanentlySlashedAddress(addrA) {
		t.Fatal("fresh QPOS must not report a permanently slashed address")
	}
	if err := q.MarkValidatorSlashedByAddress(addrA, true, 0); err != nil {
		t.Fatalf("MarkValidatorSlashedByAddress(permanent): %v", err)
	}
	if !q.IsPermanentlySlashedAddress(addrA) {
		t.Fatal("permanently slashed validator must be reported")
	}
	if q.IsPermanentlySlashedAddress(addrB) {
		t.Fatal("unrelated validator must not be reported")
	}
	if err := q.MarkValidatorSlashedByAddress(addrB, false, 9999999999); err != nil {
		t.Fatalf("MarkValidatorSlashedByAddress(temporary): %v", err)
	}
	if q.IsPermanentlySlashedAddress(addrB) {
		t.Fatal("temporary jail must not be reported as permanently slashed")
	}
	if (*QPOS)(nil).IsPermanentlySlashedAddress(addrA) {
		t.Fatal("nil QPOS must report false")
	}
}
