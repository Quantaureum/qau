// Quantaureum Node source, version 1.0.0.
package config

import (
	"flag"
	"os"
	"testing"

	"github.com/quantaureum/qau/node"
)

func defineRun05CLI(t *testing.T, args []string) *CLI {
	t.Helper()
	oldCmd := flag.CommandLine
	oldArgs := os.Args
	flag.CommandLine = flag.NewFlagSet("qaud-test", flag.ContinueOnError)
	os.Args = append([]string{"qaud-test"}, args...)
	defer func() {
		flag.CommandLine = oldCmd
		os.Args = oldArgs
	}()
	return DefineFlags()
}

// Regression test for
// cmd/qaud/flag-defaults-override-config-disable-switches
// (fresh-2026-12-16 run-05): boolean flags that were not passed on the command
// line must not overwrite config-file values with their defaults.
func TestRun05_OmittedBoolFlagsKeepConfigValues(t *testing.T) {
	cfg := node.DefaultConfig()
	cfg.RPCEnabled = false
	cfg.WSEnabled = false
	cfg.FrontendEnabled = false
	cfg.HealthEnabled = false
	cfg.MetricsEnabled = true
	cfg.EnableDHT = false
	cfg.ParallelExecution.Enabled = false
	cfg.PruningConfig.Enabled = false
	cfg.KeyRotation.Enabled = false

	cli := defineRun05CLI(t, nil)

	applyFlagOverrides(cfg, cli)

	if cfg.RPCEnabled {
		t.Error("omitted --rpc must not re-enable rpcEnabled=false from config")
	}
	if cfg.WSEnabled {
		t.Error("omitted --ws must not re-enable wsEnabled=false from config")
	}
	if cfg.FrontendEnabled {
		t.Error("omitted --frontend must not re-enable frontendEnabled=false from config")
	}
	if cfg.HealthEnabled {
		t.Error("omitted --health must not re-enable healthEnabled=false from config")
	}
	if !cfg.MetricsEnabled {
		t.Error("omitted --metrics must not overwrite metricsEnabled=true from config")
	}
	if cfg.EnableDHT {
		t.Error("omitted --discovery must not re-enable enableDHT=false from config")
	}
	if cfg.ParallelExecution.Enabled {
		t.Error("omitted --parallel must not re-enable parallelExecution.enabled=false from config")
	}
	if cfg.PruningConfig.Enabled {
		t.Error("omitted --prune must not re-enable pruningConfig.enabled=false from config")
	}
	if cfg.KeyRotation.Enabled {
		t.Error("omitted --keyrotation must not re-enable keyRotation.enabled=false from config")
	}
}

func TestRun05_ExplicitBoolFlagsOverrideConfig(t *testing.T) {
	cfg := node.DefaultConfig()
	cfg.RPCEnabled = false
	cfg.EnableDHT = false
	cfg.MetricsEnabled = false

	cli := defineRun05CLI(t, []string{"--rpc=true", "--discovery=true", "--metrics=false"})

	applyFlagOverrides(cfg, cli)

	if !cfg.RPCEnabled {
		t.Error("explicit --rpc=true must override config rpcEnabled=false")
	}
	if !cfg.EnableDHT {
		t.Error("explicit --discovery=true must override config enableDHT=false")
	}
	if cfg.MetricsEnabled {
		t.Error("explicit --metrics=false must override config metricsEnabled=true")
	}
}
