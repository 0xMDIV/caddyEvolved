package api

import (
	"os"
	"regexp"
	"testing"
)

// browserOnly keeps tokens out but does not ask for a login itself.
func TestBrowserOnlyNeedsAuth(t *testing.T) {
	src, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range regexp.MustCompile(`HandleFunc\(("[^"]+"), s\.browserOnly`).FindAllSubmatch(src, -1) {
		t.Errorf("%s ohne s.auth", m[1])
	}
}
