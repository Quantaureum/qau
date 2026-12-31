// Quantaureum Node source, version 1.0.0.
package params

// MainnetBootnodes are the canonical seed endpoints for the Quantaureum mainnet.
// Entries must be neutral public host identifiers; internal topology is never encoded here.
// Operators can override them in config.json (bootstrapPeers) or with --bootstrap.
var MainnetBootnodes = []string{
	"quantaureum.com:9000",
}

// TestnetBootnodes are the canonical seed endpoints for the Quantaureum testnet.
var TestnetBootnodes = []string{}
