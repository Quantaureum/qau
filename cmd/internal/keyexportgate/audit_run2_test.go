// Quantaureum Node source, version 1.0.0.
package keyexportgate

import "testing"

func TestAuditRun2UnknownChainIDFailsClosed(t *testing.T) {
	cases := []struct {
		name     string
		chainID  string
		network  string
		netID    string
		wantMain bool
	}{
		{name: "malformed chain id", chainID: "not-a-number", wantMain: true},
		{name: "hex chain id", chainID: "0x680", wantMain: true},
		{name: "leading zero mainnet", chainID: "01668", wantMain: true},
		{name: "unknown numeric chain id", chainID: "999999", wantMain: true},
		{name: "conflicting declarations", chainID: "1333", netID: "1668", wantMain: true},
		{name: "unknown network id", netID: "bogus", wantMain: true},
		{name: "known devnet", chainID: "1333", wantMain: false},
		{name: "known testnet", netID: "1669", wantMain: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clearGateEnv(t)
			t.Setenv("QAU_CHAIN_ID", tc.chainID)
			t.Setenv("QAU_NETWORK", tc.network)
			t.Setenv("QAU_NETWORK_ID", tc.netID)
			if got := Mainnet(); got != tc.wantMain {
				t.Fatalf("Mainnet() = %v, want %v", got, tc.wantMain)
			}
		})
	}
}
