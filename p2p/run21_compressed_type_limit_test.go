// Quantaureum Node source, version 1.0.0.
package p2p

import (
	"testing"

	"github.com/golang/snappy"
)

func TestRun21_CompressedFrameTypeLimitCheckedBeforeDecode(t *testing.T) {
	v := NewMessageValidator()
	big := make([]byte, 1<<20+16)
	compressed := snappy.Encode(nil, big)
	if err := checkCompressedFrameSize(v, MsgTypePing, compressed); err == nil {
		t.Fatal("oversized compressed PING passed the per-type size check")
	}
	small := snappy.Encode(nil, []byte("ping"))
	if err := checkCompressedFrameSize(v, MsgTypePing, small); err != nil {
		t.Fatalf("small compressed PING rejected: %v", err)
	}
}
