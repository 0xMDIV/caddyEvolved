package sites

import (
	"strings"
	"testing"
)

func TestGuardOpenPaths(t *testing.T) {
	s := Site{ID: "nc", Domains: []string{"cloud.example.com"}, Mode: ModeProxy, Upstreams: []string{"10.0.0.9:80"}, Enabled: true,
		GuardOpenPaths: []string{"/remote.php/dav/", " /remote.php/webdav/* "}}
	s.Normalize()
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	out := RenderWith(s, nil, Options{GuardExtra: []string{"/private/*"}})
	if strings.Count(out, "not path /remote.php/dav /remote.php/dav/* /remote.php/webdav /remote.php/webdav/*") != 2 {
		t.Errorf("Ausnahme fehlt in beiden Regeln:\n%s", out)
	}
	if i := strings.Index(out, "@cev_custom {"); i < 0 || strings.Contains(out[i:i+120], "not path") {
		t.Error("eigene Muster dürfen nicht ausgenommen werden")
	}
	open := s.GuardOpenPaths
	for p, want := range map[string]bool{
		"/remote.php/dav/files/u/backup.sql": false, "/remote.php/dav/files/u/.gitignore": false, "/remote.php/webdav/a.log": false,
		"/backup.sql": true, "/.env": true, "/remote.php/davX/a.sql": true, "/remote.php/dav/../../.env": true, "/private/x": true,
	} {
		if got := GuardBlocksSite(p, []string{"/private/*"}, open); got != want {
			t.Errorf("%s: %v, erwartet %v", p, got, want)
		}
	}
	for _, bad := range []string{"/remote.php", "/a/*/b", "/a/.git", "remote.php/dav"} {
		s.GuardOpenPaths = []string{bad}
		s.Normalize()
		if err := s.Validate(); err == nil {
			t.Errorf("%q angenommen", bad)
		}
	}
	// Default: nothing open.
	// "/" and "/*" clean to nothing: they open nothing.
	s.GuardOpenPaths = []string{"/", "/*"}
	s.Normalize()
	if len(s.GuardOpenPaths) != 0 || strings.Contains(RenderWith(s, nil, Options{}), "not path /") {
		t.Error("ohne Option ausgenommen")
	}
}
