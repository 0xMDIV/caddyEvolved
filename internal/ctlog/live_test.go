//go:build live

package ctlog

import (
	"net/http"
	"testing"
)

func TestLive(t *testing.T) {
	got, err := Lookup(t.Context(), http.DefaultClient, DefaultURL, "example.com")
	if err != nil {
		t.Skip(err)
	}
	for _, c := range got[:min(3, len(got))] {
		t.Logf("%s %s %v %s", c.Serial, Organization(c.Issuer), c.Names, c.NotAfter)
	}
}
