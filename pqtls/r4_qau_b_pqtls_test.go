// Quantaureum Node source, version 1.0.0.
package pqtls

import "testing"

// TestR4QauB_DefaultServerConfigFailsClosedOnClientCAs verifies that a
// server config requiring client certificate verification never leaves
// tls.Config.ClientCAs nil (which would fall back to host system roots).
func TestR4QauB_DefaultServerConfigFailsClosedOnClientCAs(t *testing.T) {
	cfg := DefaultServerConfig()
	tlsCfg, err := cfg.ToTLSConfig()
	if err != nil {
		t.Fatalf("ToTLSConfig failed: %v", err)
	}
	if tlsCfg.ClientCAs == nil {
		t.Fatal("ClientCAs is nil: Go will verify client certs against system roots")
	}
	if n := len(tlsCfg.ClientCAs.Subjects()); n != 0 {
		t.Fatalf("expected empty fail-closed ClientCAs pool, got %d subjects", n)
	}
}
