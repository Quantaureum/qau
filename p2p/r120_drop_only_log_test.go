// Quantaureum Node source, version 1.0.0.
package p2p

import (
	"errors"
	"fmt"
	"testing"
)

// R120-DROPLOG regression test: the readLoop logs ValidateMessage rejections
// at debug (not WARN) exactly for the benign drop-only classes that carry no
// penalty; genuine protocol violations must stay WARN-worthy.
func TestR120_DropOnlyValidationErrors(t *testing.T) {
	for _, sentinel := range []error{ErrDuplicateMessage, ErrReplayedMessage, ErrStaleTimestamp, ErrFutureTimestamp} {
		if !isDropOnlyValidationError(fmt.Errorf("wrapped: %w", sentinel)) {
			t.Fatalf("%v must be classified drop-only", sentinel)
		}
	}
	for _, genuine := range []error{errors.New("invalid message format"), ErrMessageTooLarge, ErrEmptyPayload} {
		if isDropOnlyValidationError(genuine) {
			t.Fatalf("%v must NOT be classified drop-only", genuine)
		}
	}
}
