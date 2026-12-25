// Quantaureum Node source, version 1.0.0.
package node

// executionChainID returns the CHAINID value exposed to the execution layer at
// a block height. A zero activation height keeps the legacy behavior (0) so
// historical state replay is unchanged until the network arms the fix.
func executionChainID(activationHeight, blockHeight, chainID uint64) uint64 {
	if activationHeight == 0 || blockHeight < activationHeight {
		return 0
	}
	return chainID
}
