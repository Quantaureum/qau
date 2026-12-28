// Quantaureum Node source, version 1.0.0.
package rpc

import "testing"

// Regression test for rpc/debug-trace-unbounded-step-capture
// (fresh-2026-12-16 run-11): opts == nil and limit <= 0 must still bound the
// StructLogger step limit at maxTraceDepth.
func TestRun11DebugTraceConfigLimitBounded(t *testing.T) {
	cases := []struct {
		name string
		opts *TraceOpts
		want int
	}{
		{"nil opts", nil, maxTraceDepth},
		{"zero limit", &TraceOpts{}, maxTraceDepth},
		{"negative limit", &TraceOpts{Limit: -3}, maxTraceDepth},
		{"above cap", &TraceOpts{Limit: maxTraceDepth * 4}, maxTraceDepth},
		{"explicit limit", &TraceOpts{Limit: 123}, 123},
		{"at cap", &TraceOpts{Limit: maxTraceDepth}, maxTraceDepth},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := newTraceConfig(tc.opts)
			if cfg.Limit != tc.want {
				t.Fatalf("TraceConfig.Limit = %d, want %d", cfg.Limit, tc.want)
			}
		})
	}
}
