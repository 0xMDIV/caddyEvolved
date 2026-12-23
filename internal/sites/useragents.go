package sites

import (
	"fmt"
	"regexp"
	"strings"
)

// User agents refused by the firewall when switched on. They complement
// the Defender plugin, which works with IP ranges: tools announce
// themselves by name, crawlers of AI and SEO companies too.

// ScannerAgents are attack and enumeration tools.
var ScannerAgents = []string{
	"sqlmap", "nikto", "Nuclei", "ffuf", "Fuzz Faster U Fool", "gobuster", "feroxbuster", "dirbuster", "wfuzz",
	"masscan", "zgrab", "Nmap Scripting Engine", "wpscan", "WhatWeb", "Acunetix", "Netsparker", "Invicti",
	"jaeles", "commix", "Hydra", "OpenVAS", "Arachni", "skipfish", "w3af", "XSStrike", "dirsearch",
}

// AICrawlerAgents are crawlers of AI and SEO data companies.
var AICrawlerAgents = []string{
	"GPTBot", "ChatGPT-User", "OAI-SearchBot", "ClaudeBot", "Claude-Web", "anthropic-ai", "CCBot", "Bytespider",
	"Amazonbot", "PetalBot", "DataForSeoBot", "PerplexityBot", "meta-externalagent", "FacebookBot", "Diffbot",
	"cohere-ai", "ImagesiftBot", "omgili", "Timpibot", "YouBot", "AhrefsBot", "SemrushBot", "MJ12bot", "DotBot",
	"BLEXBot", "Barkrowler", "SeekportBot",
}

var reAgent = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._/+-]{1,59}$`)

// agentRegexp builds one case-insensitive alternation for header_regexp.
func agentRegexp(names []string) string {
	parts := make([]string, 0, len(names))
	seen := map[string]bool{}
	for _, n := range names {
		k := strings.ToLower(n)
		if seen[k] {
			continue
		}
		seen[k] = true
		parts = append(parts, strings.ReplaceAll(regexp.QuoteMeta(n), " ", `\s`))
	}
	return "(?i)(?:" + strings.Join(parts, "|") + ")"
}

func validateAgents(what string, list []string) []string {
	var problems []string
	if len(list) > 200 {
		problems = append(problems, what+": höchstens 200 Einträge")
	}
	for _, a := range list {
		if !reAgent.MatchString(a) {
			problems = append(problems, fmt.Sprintf("%s %q: 2–60 Zeichen, Buchstaben, Ziffern, Leerzeichen und . _ / + -", what, a))
		}
	}
	return problems
}

// cleanLines trims entries and drops empty ones; names may hold spaces.
func cleanLines(in []string) []string {
	var out []string
	for _, v := range in {
		for _, l := range strings.Split(v, "\n") {
			if l = strings.TrimSpace(l); l != "" {
				out = append(out, l)
			}
		}
	}
	return out
}
