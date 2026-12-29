package version

import "testing"

func TestFormat(t *testing.T) {
	origVersion, origCommit, origBuildDate := Version, Commit, BuildDate
	t.Cleanup(func() {
		Version, Commit, BuildDate = origVersion, origCommit, origBuildDate
	})

	Version = "0.1.8"
	Commit = "abc1234"
	BuildDate = "2026-12-29T01:00:00Z"

	got := Format("latticeve")
	want := "latticeve 0.1.8 (commit abc1234, built 2026-12-29T01:00:00Z)"
	if got != want {
		t.Fatalf("Format() = %q, want %q", got, want)
	}
}
