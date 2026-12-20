package api

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRotateCopyTruncate(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.log")
	os.WriteFile(p, []byte(strings.Repeat("x", 100)), 0o640)
	os.WriteFile(p+".1", []byte("old"), 0o640)
	f, _ := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0) // like coraza, kept open
	defer f.Close()
	if rotated, err := rotateCopyTruncate(p, 50, 3); !rotated || err != nil {
		t.Fatal(rotated, err)
	}
	f.WriteString("new\n")
	if b, _ := os.ReadFile(p); string(b) != "new\n" {
		t.Errorf("aktuelle Datei: %q", b)
	}
	if b, _ := os.ReadFile(p + ".1"); len(b) != 100 {
		t.Errorf(".1: %d Bytes", len(b))
	}
	if b, _ := os.ReadFile(p + ".2"); string(b) != "old" {
		t.Errorf(".2: %q", b)
	}
	if rotated, _ := rotateCopyTruncate(p, 50, 3); rotated {
		t.Error("kleine Datei rotiert")
	}
}
