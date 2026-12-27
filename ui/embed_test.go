package ui

import "testing"

func TestAssetsIncludesUnderscoreApp(t *testing.T) {
	assets, err := Assets()
	if err != nil {
		t.Fatalf("Assets() error: %v", err)
	}
	for _, name := range []string{"index.html", "mark.svg", "_app/version.json"} {
		f, err := assets.Open(name)
		if err != nil {
			t.Fatalf("open %s: %v", name, err)
		}
		_ = f.Close()
	}
}
