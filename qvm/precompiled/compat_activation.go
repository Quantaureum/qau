// Quantaureum Node source, version 1.0.0.
package precompiled

import "sync/atomic"

// multisigV2GasPricingEnabled gates the run-09/run-15 multisig v2 gas schedule
// (per-slot storage pricing and Dilithium verification pricing). The legacy
// flat schedule stays active by default so mixed-version fleets and replay of
// historical blocks reproduce the original gas usage until every node enables
// the switch together.
var multisigV2GasPricingEnabled atomic.Bool

// SetMultisigV2GasPricingEnabled installs the process-wide gas-schedule switch.
func SetMultisigV2GasPricingEnabled(enabled bool) {
	multisigV2GasPricingEnabled.Store(enabled)
}

// MultisigV2GasPricingEnabled reports whether the new gas schedule is active.
func MultisigV2GasPricingEnabled() bool {
	return multisigV2GasPricingEnabled.Load()
}
