// Quantaureum Node source, version 1.0.0.
// Package keyexportgate centralizes the mainnet gate shared by command-line
// tools that write plaintext private keys to disk (audit
// node/cmd-plaintext-key-export-gate).
package keyexportgate

import (
	"os"
	"strconv"
	"strings"
)

// mainnetChainID is the production chain ID (params.MainnetChainID), kept as
// the numeric literal 1668 so this tool-only package does not depend on the
// network stack.

// knownNonMainnetChainIDs are the only chain IDs allowed to satisfy the
// non-mainnet branch of the gate (params.DevnetChainID / params.TestnetChainID).
// Anything else — including malformed or future values — stays fail-closed on
// mainnet.
func isKnownNonMainnetChainID(id uint64) bool {
	return id == 1333 || id == 1669
}

// Mainnet reports whether the process must treat itself as operating against
// mainnet.
//
// It is FAIL-CLOSED: an environment that does not explicitly declare a
// non-mainnet network is treated as mainnet, because the shipped binaries
// default to chain 1668. A developer or testnet deployment must therefore
// declare itself explicitly:
//
//	QAU_NETWORK=devnet|testnet|1333|1669, or
//	QAU_CHAIN_ID / QAU_NETWORK_ID set to a non-mainnet chain ID.
//
// QAU_PRODUCTION=1 always forces mainnet regardless of other values.
func Mainnet() bool {
	if strings.TrimSpace(os.Getenv("QAU_PRODUCTION")) == "1" {
		return true
	}
	// An explicitly declared chain ID decides. Only a closed allowlist of
	// known non-mainnet IDs may open the gate; malformed, unknown, or
	// conflicting declarations fail closed as mainnet.
	declared := false
	for _, env := range []string{"QAU_CHAIN_ID", "QAU_NETWORK_ID"} {
		v := strings.TrimSpace(os.Getenv(env))
		if v == "" {
			continue
		}
		declared = true
		id, err := strconv.ParseUint(v, 10, 64)
		if err != nil || id == 1668 || !isKnownNonMainnetChainID(id) {
			return true
		}
	}
	if declared {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv("QAU_NETWORK"))) {
	case "mainnet", "1668":
		return true
	case "testnet", "devnet", "1669", "1333":
		return false
	}
	// Nothing declared: assume the default (mainnet) chain.
	return true
}
