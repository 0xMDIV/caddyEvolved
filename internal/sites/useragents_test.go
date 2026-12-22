package sites

import (
	"regexp"
	"strings"
	"testing"
)

func TestAgentBlocks(t *testing.T) {
	o := Options{Global: Global{Firewall: Firewall{Enabled: true, BlockScannerAgents: true, BlockAICrawlerAgents: true, ExtraAICrawlerAgents: []string{"Evil Crawler"}, Allow: []string{"192.0.2.1"}}}}
	o.Global.Firewall.Normalize()
	if p := o.Global.Firewall.validate(); len(p) != 0 {
		t.Fatal(p)
	}
	out := RenderFirewall(o)
	for _, want := range []string{"@cev_fw_scanner_ua {\n\theader_regexp User-Agent `(?i)(?:sqlmap|", "\tnot client_ip 192.0.2.1\n", "log_append @cev_fw_scanner_ua cev_block scanner-user-agent", "log_append @cev_fw_ai_ua cev_block ai-crawler-user-agent", `Evil\sCrawler`} {
		if !strings.Contains(out, want) {
			t.Errorf("fehlt %q:\n%s", want, out)
		}
	}
	scan := regexp.MustCompile(agentRegexp(ScannerAgents))
	ai := regexp.MustCompile(agentRegexp(append(AICrawlerAgents, "Evil Crawler")))
	for ua, want := range map[string][2]bool{
		"sqlmap/1.8#stable (https://sqlmap.org)":                                                          {true, false},
		"Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:Port Check)":                                    {true, false},
		"Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)":                 {true, false},
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com)": {false, true},
		"Mozilla/5.0 (compatible; ClaudeBot/1.0; +claudebot@anthropic.com)":                               {false, true},
		"Evil Crawler 1.0": {false, true},
		"Bitwarden_Mobile/2026.12.0 (Android 15; SDK 35)":   {false, false},
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) Firefox": {false, false},
		"okhttp/4.12.0": {false, false},
	} {
		if scan.MatchString(ua) != want[0] || ai.MatchString(ua) != want[1] {
			t.Errorf("%q: scanner %v ai %v, wollen %v", ua, scan.MatchString(ua), ai.MatchString(ua), want)
		}
	}
	bad := Firewall{ExtraScannerAgents: []string{"x`y"}}
	if len(bad.validate()) == 0 {
		t.Error("Backtick angenommen")
	}
}
