package sites

import (
	"fmt"
	"slices"
	"strings"

	"caddyevolved/internal/ipspec"
)

// AdminPaths blocks an app's admin pages (404) – the structured form of the
// hand-written @vw_admin rule.
type AdminPaths struct {
	Paths []string `json:"paths"`
	// AllowLAN lets the own network through.
	AllowLAN bool `json:"allowLan,omitempty"`
}

func (s *Site) normalizeAdminPaths() {
	if s.AdminPaths == nil {
		return
	}
	paths := cleanList(s.AdminPaths.Paths)
	if len(paths) == 0 {
		s.AdminPaths = nil
		return
	}
	s.AdminPaths = &AdminPaths{Paths: paths, AllowLAN: s.AdminPaths.AllowLAN}
}

func (a *AdminPaths) validate() []string {
	if a == nil {
		return nil
	}
	var problems []string
	for _, p := range a.Paths {
		if err := ValidGuardPattern(p); err != nil || !strings.HasPrefix(p, "/") || strings.Trim(p, "/*") == "" {
			problems = append(problems, fmt.Sprintf("Gesperrter Pfad %q: wie /admin oder /admin*", p))
		}
	}
	return problems
}

func renderAdminPaths(s Site, opt Options) string {
	if s.AdminPaths == nil || s.Mode == ModeRedirect {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\t# Gesperrte Verwaltungsseiten\n\t@cev_admin {\n\t\tpath %s %s\n", guardPad, strings.Join(s.AdminPaths.Paths, " "))
	if s.AdminPaths.AllowLAN {
		fmt.Fprintf(&b, "\t\tnot client_ip %s\n", strings.Join(opt.caddyRanges([]string{ipspec.Private}), " "))
	}
	b.WriteString("\t}\n\thandle @cev_admin {\n\t\tlog_append cev_block admin-path-blocked\n\t\trespond 404\n\t}\n")
	return b.String()
}

// BlocksPaths reports whether the site refuses all of paths, with the
// setting or with an own rule tagged admin-path-blocked.
func (s Site) BlocksPaths(paths []string) bool {
	if strings.Contains(s.Extra, "admin-path-blocked") {
		return true
	}
	if s.AdminPaths == nil {
		return false
	}
	for _, p := range paths {
		if !slices.ContainsFunc(s.AdminPaths.Paths, func(have string) bool {
			prefix, wild := strings.CutSuffix(have, "*")
			return have == p || wild && strings.HasPrefix(p, prefix)
		}) {
			return false
		}
	}
	return true
}
