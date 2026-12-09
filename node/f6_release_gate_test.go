// Quantaureum Node source, version 1.0.0.
package node

import "testing"

// R97d/A: the M4-F6 release gate. Production evidence: a rebuild that
// "succeeded" via the R87-M4-RESTART skip-forward ("nothing to rebuild") has
// verified NOTHING — releasing the blacklist on such a result armed a
// refuse/re-escalate wedge that held a sync node at one height forever
// (50k+ refusals, 2 escalations, no self-heal).
func TestF6ReleaseVerifiedRequiresCoverage(t *testing.T) {
	cases := []struct {
		name     string
		ok       bool
		verified uint64
		to       uint64
		want     bool
	}{
		{"verified rebuild covering the range releases", true, 225121, 225121, true},
		{"verified rebuild overshooting also releases", true, 225621, 225121, true},
		{"skip-forward success without coverage must NOT release", true, 0, 225121, false},
		{"partial coverage must NOT release", true, 225120, 225121, false},
		{"failed rebuild never releases", false, 225121, 225121, false},
	}
	for _, c := range cases {
		if got := f6ReleaseVerified(c.ok, c.verified, c.to); got != c.want {
			t.Errorf("%s: f6ReleaseVerified(%v, %d, %d) = %v, want %v",
				c.name, c.ok, c.verified, c.to, got, c.want)
		}
	}
}

// R97d/B: the R115B restart-rebuild silencer. When the state is already
// committed through currentHeight, rebuildState can only skip-forward and
// verify nothing — spawning it every tick re-armed an identical log line
// forever (observed: the same "restart with unverified range" line for 14h)
// while never verifying anything.
func TestShouldSkipNoopRebuild(t *testing.T) {
	cases := []struct {
		name          string
		lastCommitted uint64
		currentHeight uint64
		want          bool
	}{
		// The wedge shape: committed through head but unverified — the
		// rebuild would no-op, so it must be skipped.
		{"committed through head -> skip", 225121, 225121, true},
		{"committed beyond head -> skip", 225121, 225100, true},
		// Genuine work remains: rebuild must still run.
		{"committed below head -> spawn", 225120, 225121, false},
		// Genesis-only: committed == head == 0, nothing to rebuild — but the
		// outer shouldRestartRebuild already filters currentHeight==0, so this
		// row only pins the predicate's own arithmetic (no live harm either way).
		{"genesis-only committed==head==0 -> skip", 0, 0, true},
	}
	for _, c := range cases {
		if got := shouldSkipNoopRebuild(c.lastCommitted, c.currentHeight); got != c.want {
			t.Errorf("%s: shouldSkipNoopRebuild(%d, %d) = %v, want %v",
				c.name, c.lastCommitted, c.currentHeight, got, c.want)
		}
	}
}
