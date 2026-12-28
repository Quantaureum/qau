package rpc

import (
	"context"
	"testing"
)

func TestGHSAXwvpAuthenticateFromContextNilHeaderDoesNotPanic(t *testing.T) {
	cfg := DefaultAuthConfig()
	cfg.Enabled = true
	am := NewAuthManager(cfg)
	defer am.Stop()
	s := &Server{authManager: am}
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("authenticateFromContext panicked with nil request header: %v", r)
		}
	}()
	if err := s.authenticateFromContext(context.Background(), "qau_secret"); err == nil {
		t.Fatal("unauthenticated context accepted")
	}
}
