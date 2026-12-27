package ui

import (
	"embed"
	"io/fs"
)

//go:embed all:build
var dist embed.FS

// Assets returns the embedded static SPA rooted at ui/build.
func Assets() (fs.FS, error) {
	return fs.Sub(dist, "build")
}
