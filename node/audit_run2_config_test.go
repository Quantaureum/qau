// Quantaureum Node source, version 1.0.0.
package node

import (
	"strings"
	"testing"
)

func TestAuditRun2LegacyDeFiSignaturesForbiddenOnProduction(t *testing.T) {
	cfg := &Config{
		NetworkID:                 MainnetNetworkID,
		DataDir:                   t.TempDir(),
		AllowLegacyDefiSignatures: true,
	}
	err := cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "allowLegacyDefiSignatures") {
		t.Fatalf("mainnet config with legacy DeFi signatures must be rejected, got %v", err)
	}
	cfg.NetworkID = DevnetNetworkID
	if err := cfg.Validate(); err != nil {
		t.Fatalf("devnet config with legacy compatibility window should validate: %v", err)
	}
}
