package rpc

import (
	"fmt"
	"strings"
	"testing"
)

func TestGHSAXwvpWSBatchLimitScannedBeforeDecode(t *testing.T) {
	var b strings.Builder
	b.WriteByte('[')
	for i := 0; i <= MaxWSBatchSize; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"jsonrpc":"2.0","id":%d,"method":"eth_blockNumber"}`, i)
	}
	b.WriteByte(']')
	if !wsBatchExceedsLimit([]byte(b.String())) {
		t.Fatal("oversized batch not detected before full Request decode")
	}
	if wsBatchExceedsLimit([]byte(`[{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber"}]`)) {
		t.Fatal("single-request batch misclassified as oversized")
	}
}
