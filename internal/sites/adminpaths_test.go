package sites

import (
	"strings"
	"testing"
)

func TestAdminPaths(t *testing.T) {
	s := Site{ID: "v", Domains: []string{"v.example.com"}, Mode: ModeProxy, Upstreams: []string{"127.0.0.1:1"}, AdminPaths: &AdminPaths{Paths: []string{" /admin* ", ""}}}
	s.Normalize()
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	out := Render(s)
	if !strings.Contains(out, "/admin*\n\t}\n\thandle @cev_admin {\n\t\tlog_append cev_block admin-path-blocked\n\t\trespond 404\n") {
		t.Errorf("%s", out)
	}
	if !s.BlocksPaths([]string{"/admin*"}) || !s.BlocksPaths([]string{"/admin/users"}) || s.BlocksPaths([]string{"/metrics"}) {
		t.Error("BlocksPaths")
	}
	s.AdminPaths.AllowLAN = true
	if !strings.Contains(Render(s), "not client_ip private_ranges") {
		t.Error("LAN-Ausnahme fehlt")
	}
	for _, p := range []string{"/", "/*", "admin", "/a b", "/a{"} {
		if len((&AdminPaths{Paths: []string{p}}).validate()) == 0 {
			t.Errorf("%q angenommen", p)
		}
	}
	s.AdminPaths = &AdminPaths{}
	if s.Normalize(); s.AdminPaths != nil {
		t.Error("leer bleibt stehen")
	}
}
