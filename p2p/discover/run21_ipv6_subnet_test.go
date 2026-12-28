// Quantaureum Node source, version 1.0.0.
package discover

import "testing"

func TestRun21_ipToSubnetAggregatesIPv6To64(t *testing.T) {
	a := ipToSubnet("2001:db8:abcd:1234::1")
	b := ipToSubnet("2001:db8:abcd:1234:ffff:ffff:ffff:ffff")
	if a != b {
		t.Fatalf("same /64 produced different buckets: %q vs %q", a, b)
	}
	c := ipToSubnet("2001:db8:abcd:1235::1")
	if c == a {
		t.Fatalf("different /64 collided: %q", a)
	}
	if got := ipToSubnet("192.0.2.55"); got != "192.0.2.0" {
		t.Fatalf("IPv4 subnet = %q, want 192.0.2.0", got)
	}
}
