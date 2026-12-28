package rpc

import (
	"net/http/httptest"
	"testing"
)

func TestGHSAXwvpAdminRequiresConfiguredIPWhitelist(t *testing.T) {
	cfg := DefaultAuthConfig()
	cfg.Enabled = true
	cfg.EnableHMAC = false
	cfg.APIKeyHeader = "X-API-Key"
	am := NewAuthManager(cfg)
	defer am.Stop()
	info, err := am.GenerateAPIKey("admin-no-whitelist", []string{"*"}, 0)
	if err != nil {
		t.Fatalf("GenerateAPIKey: %v", err)
	}
	r := httptest.NewRequest("POST", "/", nil)
	r.RemoteAddr = "192.0.2.10:4000"
	r.Header.Set("X-API-Key", info.Key)
	if err := am.ValidateAdminRequest(r, "admin_secret"); err != ErrIPNotAllowed {
		t.Fatalf("admin request without any configured IP whitelist = %v, want ErrIPNotAllowed", err)
	}
}
