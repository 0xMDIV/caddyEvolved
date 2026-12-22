package sites

import (
	"fmt"
	"strings"
)

// WAFProbe is one request the build self-test sends through a site's WAF.
// The method is one the site allows, so anything but a pass is a broken WAF
// configuration (e.g. the CRS 4.31 method list format).
type WAFProbe struct {
	Site   string
	Method string
	Host   string
	Port   int
}

// crsDefaultMethods is what CRS allows when a site sets no method list.
var crsDefaultMethods = []string{"GET", "HEAD", "POST", "OPTIONS"}

// WAFSelfTest renders a standalone Caddyfile with one loopback server per
// enabled site that has a WAF: only the site's coraza_waf block in front of a
// fixed answer, without firewall, ACL or LAN bypass, so the probes take the
// path an external client takes. port(i) gives the port of the i-th server.
func WAFSelfTest(list []Site, port func(i int) int) (string, []WAFProbe) {
	var b strings.Builder
	b.WriteString("{\n\tadmin off\n\tauto_https off\n\tpersist_config off\n}\n")
	var probes []WAFProbe
	n := 0
	for _, s := range list {
		if !s.Enabled || s.WAF == nil || !s.WAF.Enabled || s.Raw != "" {
			continue
		}
		w := *s.WAF
		w.Methods = append([]string(nil), w.Methods...)
		tmp := Site{WAF: &w}
		tmp.normalizeSecurity()
		if tmp.WAF == nil {
			continue
		}
		p := port(n)
		n++
		fmt.Fprintf(&b, "\nhttp://:%d {\n\tbind 127.0.0.1\n\troute {\n", p)
		renderWAF(&b, tmp.WAF, Options{})
		b.WriteString("\t\trespond \"cev-selftest-ok\" 200\n\t}\n}\n")
		methods := tmp.WAF.Methods
		if len(methods) == 0 {
			methods = crsDefaultMethods
		}
		host := strings.ReplaceAll(firstOr(s.Domains, "localhost"), "*", "selftest")
		for _, m := range methods {
			probes = append(probes, WAFProbe{Site: s.ID, Method: m, Host: host, Port: p})
		}
	}
	return b.String(), probes
}
