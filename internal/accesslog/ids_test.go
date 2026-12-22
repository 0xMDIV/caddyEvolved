package accesslog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNormalizeID(t *testing.T) {
	for old, want := range map[string]string{
		"geblockt": "blocked", "fehler": "error", "ki-crawler": "ai-crawler",
		"geschuetzt": "protected-path", "falle": "trap", "verstoesse": "repeated-violations",
		"404": "too-many-not-found", "firewall-land": "firewall-country", "acl-land": "acl-country",
		"403": "waf", "admin-gesperrt": "admin-path-blocked",
		"blocked": "blocked", "bot": "bot", "firewall-ip": "firewall-ip", "autoban": "autoban", "": "",
	} {
		if got := NormalizeID(old); got != want {
			t.Errorf("NormalizeID(%q) = %q, wollen %q", old, got, want)
		}
	}
}

// Lines written before the update carry the German names; readers must see
// only the new ids, so rotated logs keep counting under the same key.
func TestParseNormalizesOldBlockNames(t *testing.T) {
	raw := strings.Replace(logLine(1760140800, "a.example.com", "/.env", "curl/8", 404, 1, 0), `"status":404`, `"status":404,"cev_block":"geschuetzt"`, 1)
	e, ok := Parse([]byte(raw))
	if !ok {
		t.Fatal("nicht geparst")
	}
	if e.Block != "protected-path" {
		t.Errorf("Block = %q", e.Block)
	}
	if !contains(e.Tags, "blocked") || contains(e.Tags, "geblockt") {
		t.Errorf("Tags = %v", e.Tags)
	}
}

func TestQueryAcceptsOldAndNewTagNames(t *testing.T) {
	cur := filepath.Join(t.TempDir(), "access.log")
	var b strings.Builder
	for i := 0; i < 3; i++ {
		b.WriteString(logLine(1760140800+float64(i), "a.example.com", "/x", "Mozilla/5.0", 403, 1, 0) + "\n")
	}
	b.WriteString(logLine(1760140900, "a.example.com", "/y", "Mozilla/5.0", 200, 1, 0) + "\n")
	os.WriteFile(cur, []byte(b.String()), 0o644)
	n1 := Query(cur, Filter{Tag: "blocked"}, 10, 0).Matched
	n2 := Query(cur, Filter{Tag: "geblockt"}, 10, 0).Matched
	if n1 != 3 || n2 != 3 {
		t.Errorf("blocked=%d geblockt=%d, wollen 3/3", n1, n2)
	}
	if r := Query(cur, Filter{}, 10, 0); r.Tags["geblockt"] != 0 || r.Tags["blocked"] != 3 {
		t.Errorf("Tag-Zählung: %v", r.Tags)
	}
}
