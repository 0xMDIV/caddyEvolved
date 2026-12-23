package api

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"caddyevolved/internal/builder"
)

func TestReportVulns(t *testing.T) {
	s, _ := presetServer(t)
	got := make(chan alarmMessage, 9)
	s.alarms.send = func(_ context.Context, _ AlarmTarget, m alarmMessage) error { got <- m; return nil }
	os.WriteFile(s.alarmFile(), []byte(`{"targets":[{"id":"x","kind":"webhook","url":"http://x"}],"occasions":{"vuln":true},"cooldownMin":5}`), 0o600)
	unused := builder.Vuln{ID: "GO-1", Module: "a", Summary: "ungenutzt"}
	s.reportVulns(builder.Build{ID: "0", VulnCheck: builder.VulnFailed, Vulns: nil})
	s.reportVulns(builder.Build{ID: "1", VulnCheck: builder.VulnFound, Vulns: []builder.Vuln{unused}})
	s.reportVulns(builder.Build{ID: "2", VulnCheck: builder.VulnFound, Vulns: []builder.Vuln{unused, {ID: "GO-2", CVEs: []string{"CVE-7"}, Module: "b", InBinary: true}}})
	s.reportVulns(builder.Build{ID: "3", VulnCheck: builder.VulnNone})
	for i, want := range []string{"Build 2: 1 bekannte", "ohne bekannte"} {
		select {
		case m := <-got:
			if !strings.Contains(m.Summary, want) || i == 0 && (!strings.Contains(m.Detail, "CVE-7") || strings.Contains(m.Detail, "ungenutzt")) {
				t.Errorf("%+v", m)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Meldung fehlt: " + want)
		}
	}
}
