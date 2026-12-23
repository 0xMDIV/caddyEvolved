package ctlog

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestBaseAndOrganization(t *testing.T) {
	for in, want := range map[string]string{
		"a.b.example.com": "example.com", "*.example.co.uk": "example.co.uk", "me.duckdns.org": "me.duckdns.org", "x.me.duckdns.org": "me.duckdns.org",
		"nas.lan": "", "localhost": "", "192.168.1.1": "", "com": "", "duckdns.org": "",
	} {
		if got := Base(in); got != want {
			t.Errorf("Base(%s) = %q, erwartet %q", in, got, want)
		}
	}
	for in, want := range map[string]string{"C=US, O=Let's Encrypt, CN=R11": "Let's Encrypt", `C=US, O="DigiCert, Inc.", CN=x`: "DigiCert, Inc.", "CN=x": "CN=x"} {
		if got := Organization(in); got != want {
			t.Errorf("%s: %q", in, got)
		}
	}
}

func TestLookup(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("q") == "%.example.com" {
			w.Write([]byte(`[{"id":2,"issuer_name":"O=X","name_value":"a.example.com\nb.example.com","common_name":"a.example.com","serial_number":"00AB","not_before":"2026-12-01T00:00:00","not_after":"2027-03-01T00:00:00"},
				{"id":3,"issuer_name":"O=X","name_value":"a.example.com","serial_number":"ab","not_before":"2026-12-01T00:00:00","not_after":"2027-03-01T00:00:00"}]`))
			return
		}
		w.Write([]byte(`[]`))
	}))
	defer srv.Close()
	got, err := Lookup(t.Context(), srv.Client(), srv.URL+"/", "example.com")
	if err != nil || len(got) != 1 || got[0].Serial != "ab" || len(got[0].Names) != 2 || got[0].NotAfter.Year() != 2027 {
		t.Errorf("%+v %v", got, err)
	}
}
