package rpc

import "testing"

// R30: IPv6 clients rotating addresses inside their own /64 must share one
// rate-limit identity so they cannot evade quotas and bans.
func TestR30_RateLimitIPv6AggregatesByPrefix64(t *testing.T) {
	a := rateLimitIPKey("2001:db8:1:2::10")
	b := rateLimitIPKey("2001:db8:1:2:ffff:ffff:ffff:ffff")
	if a != b {
		t.Fatalf("expected same /64 bucket, got %q vs %q", a, b)
	}
	if a != "2001:db8:1:2::/64" {
		t.Fatalf("unexpected prefix key %q", a)
	}
	other := rateLimitIPKey("2001:db8:1:3::1")
	if other == a {
		t.Fatal("different /64 prefixes must not share a bucket")
	}
	if got := rateLimitIPKey("203.0.113.7"); got != "203.0.113.7" {
		t.Fatalf("IPv4 key changed: %q", got)
	}
	if got := rateLimitIPKey("::ffff:203.0.113.7"); got != "203.0.113.7" {
		t.Fatalf("IPv4-mapped key not normalized: %q", got)
	}
}
