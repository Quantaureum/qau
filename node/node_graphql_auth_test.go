// Quantaureum Node source, version 1.0.0.
package node

import (
	"testing"
)

// AUDIT regression tests for the GraphQL handler configuration.
//
// run-3 qau.graphql/forced-auth-unwired-fail-closed-independent-model:
// startGraphQLServer used to build the handler from DefaultHandlerConfig()
// alone, with no credential source. On a non-loopback listener that made
// every request fail with 401 and gave the operator no way to authenticate.
//
// qau.graphql/loopback-listener-ignores-api-key: the fix for the above
// consulted QAU_GRAPHQL_API_KEY only AFTER a loopback early-return, so the
// documented key had no effect on the DEFAULT listen address (loopback): the
// endpoint stayed fail-closed while the same key worked after rebinding.
// The key now applies to every listener. With no key configured, loopback
// explicitly disables auth (read-only handler) with a loud warning, while a
// non-loopback bind keeps the fail-closed posture.
func newGraphQLTestNode() *Node {
	return &Node{config: &Config{}}
}

func TestGraphQLHandlerConfig_LoopbackUsesConfiguredKey(t *testing.T) {
	t.Setenv("QAU_GRAPHQL_API_KEY", "secret-key")

	cfg := newGraphQLTestNode().graphqlHandlerConfig("127.0.0.1:8547")
	if cfg.APIKey != "secret-key" {
		t.Fatalf("loopback listener must honor QAU_GRAPHQL_API_KEY, got %q", cfg.APIKey)
	}
	if cfg.AuthDisabled {
		t.Fatal("auth must stay enabled when a key is configured")
	}
}

func TestGraphQLHandlerConfig_LoopbackWithoutKeyDisablesAuthExplicitly(t *testing.T) {
	t.Setenv("QAU_GRAPHQL_API_KEY", "")

	for _, addr := range []string{"127.0.0.1:8547", "localhost:8547", "[::1]:8547"} {
		cfg := newGraphQLTestNode().graphqlHandlerConfig(addr)
		if cfg.APIKey != "" {
			t.Fatalf("%s: no key configured, unexpected APIKey %q", addr, cfg.APIKey)
		}
		// Shipped default: the loopback endpoint must be usable locally
		// instead of silently failing closed. Auth-disabled mode is
		// read-only in the handler (mutations still require a key).
		if !cfg.AuthDisabled {
			t.Fatalf("%s: loopback without a key must set AuthDisabled explicitly, got silent fail-closed", addr)
		}
	}
}

func TestGraphQLHandlerConfig_NonLoopbackUsesConfiguredKey(t *testing.T) {
	t.Setenv("QAU_GRAPHQL_API_KEY", "secret-key")

	cfg := newGraphQLTestNode().graphqlHandlerConfig("0.0.0.0:8547")
	if cfg.APIKey != "secret-key" {
		t.Fatalf("non-loopback listener must use QAU_GRAPHQL_API_KEY, got %q", cfg.APIKey)
	}
	if cfg.AuthDisabled {
		t.Fatal("non-loopback listener must never disable authentication")
	}
}

func TestGraphQLHandlerConfig_NonLoopbackWithoutKeyStaysFailClosed(t *testing.T) {
	t.Setenv("QAU_GRAPHQL_API_KEY", "")

	for _, addr := range []string{"0.0.0.0:8547", ":8547", "192.0.2.10:8547"} {
		cfg := newGraphQLTestNode().graphqlHandlerConfig(addr)
		if cfg.APIKey != "" {
			t.Fatalf("%s: no key configured, unexpected APIKey %q", addr, cfg.APIKey)
		}
		// With no key and AuthDisabled=false, Handler.isAuthenticated returns
		// false for every request: the endpoint stays fail-closed (401).
		if cfg.AuthDisabled {
			t.Fatalf("%s: missing API key must fail closed, not open", addr)
		}
	}
}
