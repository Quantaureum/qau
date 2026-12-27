package cmd

import "testing"

// R28: key import must take the raw key from either a file/stdin or the legacy
// positional argument, never both and never neither.
func TestR28_KeyImportRequiresSingleKeySource(t *testing.T) {
	cmd := newKeyImportCmd()
	if err := cmd.Args(cmd, []string{}); err != nil {
		t.Fatalf("zero positional args should be allowed with --key-file: %v", err)
	}
	if err := cmd.Args(cmd, []string{"a", "b"}); err == nil {
		t.Fatal("two positional args must be rejected")
	}
	if err := cmd.RunE(cmd, nil); err == nil {
		t.Fatal("neither positional key nor --key-file must be rejected")
	}
	if err := cmd.Flags().Set("key-file", "/tmp/does-not-matter"); err != nil {
		t.Fatalf("set key-file: %v", err)
	}
	if err := cmd.RunE(cmd, []string{"deadbeef"}); err == nil {
		t.Fatal("both positional key and --key-file must be rejected")
	}
	if cmd.Flags().Lookup("key-file") == nil {
		t.Fatal("--key-file flag must exist")
	}
}
