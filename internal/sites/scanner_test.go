package sites

import (
	"regexp"
	"strings"
	"testing"
)

func TestScannerModes(t *testing.T) {
	p := &ScannerPolicy{Action: "report", Groups: []string{"wordpress", "debug"}, Except: []string{"/debug/health"}}
	for _, action := range []string{"report", "block", "ban"} {
		p.Action = action
		got := renderScanner(p)
		if !strings.Contains(got, "not path /.well-known/acme-challenge/* /debug/health") || !strings.Contains(got, "/wp-login.php") || strings.Contains(got, "respond") != (action != "report") || strings.Contains(got, "cev_block trap") != (action == "ban") {
			t.Fatal(got)
		}
	}
	p.Except = []string{"/x\nabort"}
	if len(p.validate()) == 0 || renderScanner(p) != "" {
		t.Fatal("invalid matcher accepted")
	}
}
func TestPrivateRuntimeFilters(t *testing.T) {
	if !strings.Contains(RenderGlobal(Options{Roll: LogRoll{Private: true}}), "error regexp") {
		t.Fatal("missing error filter")
	}
	if strings.Contains(RenderGlobal(Options{}), "error regexp") {
		t.Fatal("changed default logs")
	}
	for _, text := range []string{"abc [data \"private\"]", "Authorization: Bearer private", "/webhook/private", "?q=private", "eyJabc.private.test"} {
		if strings.Contains(regexp.MustCompile(privateMessage).ReplaceAllString(text, "REDACTED"), "private") {
			t.Error(text)
		}
	}
	if got := regexp.MustCompile(privateURI).ReplaceAllString("/api/auth/login?q=private", "?REDACTED"); got != "/api/auth/login?REDACTED" {
		t.Fatal(got)
	}
}

func TestPrivateAccessLog(t *testing.T) {
	got := renderLog("/var/log/access.log", LogRoll{Private: true})
	for _, tag := range []string{"request>headers delete", "resp_headers delete", "webhook", "REDACTED"} {
		if !strings.Contains(got, tag) {
			t.Error(tag)
		}
	}
}
