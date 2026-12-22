package sites

import (
	"strings"
	"testing"
)

func TestWAFSelfTestConfig(t *testing.T) {
	list := []Site{
		{ID: "vault", Domains: []string{"vault.example.com"}, Enabled: true,
			WAF: &WAF{Enabled: true, Mode: "block", Methods: []string{"GET", "HEAD", "POST", "PUT", "DELETE"}}},
		{ID: "plain", Domains: []string{"plain.example.com"}, Enabled: true},
		{ID: "off", Domains: []string{"off.example.com"}, Enabled: false, WAF: &WAF{Enabled: true}},
		{ID: "gym", Domains: []string{"gym.example.com"}, Enabled: true, WAF: &WAF{Enabled: true, Mode: "detect"}},
	}
	cfg, probes := WAFSelfTest(list, func(i int) int { return 40000 + i })
	for _, want := range []string{
		"admin off", "auto_https off",
		"http://:40000 {", "bind 127.0.0.1", "coraza_waf {",
		"tx.allowed_methods=|GET| |HEAD| |POST| |PUT| |DELETE|",
		"respond \"cev-selftest-ok\" 200",
		"http://:40001 {",
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("fehlt %q in\n%s", want, cfg)
		}
	}
	if strings.Contains(cfg, "40002") || strings.Contains(cfg, "plain") {
		t.Errorf("Sites ohne WAF/aus gehören nicht in den Selbsttest:\n%s", cfg)
	}
	var got []string
	for _, p := range probes {
		got = append(got, p.Site+":"+p.Method+":"+p.Host)
	}
	want := "vault:GET:vault.example.com vault:HEAD:vault.example.com vault:POST:vault.example.com vault:PUT:vault.example.com vault:DELETE:vault.example.com " +
		"gym:GET:gym.example.com gym:HEAD:gym.example.com gym:POST:gym.example.com gym:OPTIONS:gym.example.com"
	if strings.Join(got, " ") != want {
		t.Errorf("Proben = %s", strings.Join(got, " "))
	}
	if probes[0].Port != 40000 || probes[5].Port != 40001 {
		t.Errorf("Ports: %+v", probes)
	}
}
