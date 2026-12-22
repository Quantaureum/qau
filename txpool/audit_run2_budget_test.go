// Quantaureum Node source, version 1.0.0.
package txpool

import (
	"testing"
	"time"

	"github.com/quantaureum/qau/types"
)

func TestAuditRun2SenderCapDoesNotConsumeGlobalBudget(t *testing.T) {
	b := &Bundler{}
	now := time.Now()
	var sender types.Address
	sender[0] = 0x42
	for i := 0; i < DefaultUserOpValidationsPerSenderPerWindow; i++ {
		if err := b.reserveValidationBudgetsLocked(sender, now); err != nil {
			t.Fatalf("reservation %d failed: %v", i, err)
		}
	}
	before := b.validationBudget.count
	if err := b.reserveValidationBudgetsLocked(sender, now); err == nil {
		t.Fatal("expected per-sender cap rejection")
	}
	if b.validationBudget.count != before {
		t.Fatalf("per-sender rejection consumed global budget: %d -> %d", before, b.validationBudget.count)
	}
}
