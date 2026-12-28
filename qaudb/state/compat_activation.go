// Quantaureum Node source, version 1.0.0.
package state

import "sync/atomic"

// txScopedOriginalStorageEnabled gates the run-18 EIP-2200 fix that makes
// GetCommittedState return the transaction-start storage value. The legacy
// behavior (pre-block committed value) is kept by default so mixed-version
// fleets and historical replay remain byte-for-byte compatible until a
// coordinated activation enables the switch on every node.
var txScopedOriginalStorageEnabled atomic.Bool

// SetTxScopedOriginalStorageEnabled installs the process-wide switch. It must
// be set from node startup config before any block is executed.
func SetTxScopedOriginalStorageEnabled(enabled bool) {
	txScopedOriginalStorageEnabled.Store(enabled)
}

// TxScopedOriginalStorageEnabled reports whether the transaction-scoped
// original-storage behavior is active.
func TxScopedOriginalStorageEnabled() bool {
	return txScopedOriginalStorageEnabled.Load()
}
