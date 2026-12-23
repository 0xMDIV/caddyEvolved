package builder

import (
	"strings"
	"testing"
	"time"
)

const vulnSample = `{"config":{"scanner_name":"govulncheck","scan_level":"symbol"}}
{"osv":{"id":"GO-2026-1","aliases":["CVE-2026-9","GHSA-x"],"summary":"Loch"}}
{"osv":{"id":"GO-2026-2","summary":"Anderes"}}
{"osv":{"id":"GO-2026-3","summary":"Unbeteiligt"}}
{"finding":{"osv":"GO-2026-2","trace":[{"module":"example.com/a","version":"v1.0.0"}]}}
{"finding":{"osv":"GO-2026-1","fixed_version":"v1.27.4","trace":[{"module":"stdlib","version":"v1.27.3"}]}}
{"finding":{"osv":"GO-2026-1","fixed_version":"v1.27.4","trace":[{"module":"stdlib","version":"v1.27.3","package":"net/http","function":"Serve"}]}}
`

func TestParseVulns(t *testing.T) {
	got, err := parseVulns(strings.NewReader(vulnSample))
	if err != nil || len(got) != 2 {
		t.Fatal(got, err)
	}
	if v := got[0]; v.ID != "GO-2026-1" || !v.InBinary || v.Fixed != "v1.27.4" || len(v.CVEs) != 1 || v.Summary != "Loch" {
		t.Errorf("%+v", v)
	}
	if got[1].InBinary || got[1].Fixed != "" {
		t.Errorf("%+v", got[1])
	}
	for _, bad := range []string{"", "kaputt", `{"progress":{}}`} {
		if _, err := parseVulns(strings.NewReader(bad)); err == nil {
			t.Errorf("%q gilt als geprüft", bad)
		}
	}
}

func TestOldGoIsReplacedAfterFinding(t *testing.T) {
	m, err := New(Config{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if m.goHasVuln("go1.27.3") {
		t.Error("ohne Prüfung")
	}
	vulns, _ := parseVulns(strings.NewReader(vulnSample))
	m.builds["a"] = &Build{ID: "a", CreatedAt: time.Now(), Status: StatusSucceeded, VulnCheck: VulnFound, Vulns: vulns}
	if !m.goHasVuln("go1.27.3") || m.goHasVuln("go1.27.4") || m.goHasVuln("go1.28") {
		t.Error("Vergleich falsch")
	}
}
