package encoding

import (
	"testing"
)

func TestR24_VerifyMultiSigRejectsShortBitmapAndZeroThreshold(t *testing.T) {
	shortBitmap := &Transaction{
		Type:                  TxTypeMultiSig,
		MultiSigTotalSigners:  16,
		MultiSigRequiredSigs:  1,
		MultiSigSignerBitmap:  []byte{0x00},
		MultiSigSignatures:    [][]byte{nil},
	}
	if err := VerifyMultiSigAuthorization(shortBitmap, make([][]byte, 16)); err == nil {
		t.Fatal("expected short bitmap error, got nil")
	}
	zeroThreshold := &Transaction{
		Type:                  TxTypeMultiSig,
		MultiSigTotalSigners:  1,
		MultiSigRequiredSigs:  0,
		MultiSigSignerBitmap:  []byte{0x00},
		MultiSigSignatures:    nil,
	}
	if err := VerifyMultiSigAuthorization(zeroThreshold, make([][]byte, 1)); err == nil {
		t.Fatal("expected zero threshold error, got nil")
	}
}
