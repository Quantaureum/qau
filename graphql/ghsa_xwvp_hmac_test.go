package graphql

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestGHSAXwvpGraphQLHMACFraming(t *testing.T) {
	h := &Handler{seenNonces: make(map[string]time.Time), nonceTTL: time.Minute}
	ts := time.Now().Unix()
	timestamp := formatInt(ts)
	nonce := "abcdef"
	body := []byte(`{"query":"{ block { number } }"}`)
	sig := graphqlHMACSignature("secret", timestamp, nonce, body)

	req := httptest.NewRequest(http.MethodPost, "/graphql", nil)
	req.Header.Set("X-Timestamp", timestamp)
	req.Header.Set("X-Nonce", nonce)
	req.Header.Set("X-Signature", sig)
	if !h.verifyHMAC(req, body, "secret") {
		t.Fatal("valid framed HMAC rejected")
	}

	// Shifting prefix bytes between timestamp and nonce preserved the old
	// delimiterless concatenation; framed HMAC must reject it.
	tsShift, nonceShift := timestamp[:len(timestamp)-1], timestamp[len(timestamp)-1:]+nonce
	req2 := httptest.NewRequest(http.MethodPost, "/graphql", nil)
	req2.Header.Set("X-Timestamp", tsShift)
	req2.Header.Set("X-Nonce", nonceShift)
	req2.Header.Set("X-Signature", sig)
	if h.verifyHMAC(req2, body, "secret") {
		t.Fatal("boundary-shifted nonce replay accepted")
	}

	// Trailing bytes after the numeric timestamp must be rejected.
	req3 := httptest.NewRequest(http.MethodPost, "/graphql", nil)
	req3.Header.Set("X-Timestamp", timestamp+"abc")
	req3.Header.Set("X-Nonce", "other")
	req3.Header.Set("X-Signature", graphqlHMACSignature("secret", timestamp+"abc", "other", body))
	if h.verifyHMAC(req3, body, "secret") {
		t.Fatal("non-canonical timestamp with trailing bytes accepted")
	}
}

func formatInt(v int64) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
