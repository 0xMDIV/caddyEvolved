package sites

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"caddyevolved/internal/blocklists"
	"caddyevolved/internal/ipspec"
)

// Firewall are host-wide rules every site applies before anything else:
// blocked addresses, public blocklists, countries and networks (ASN). The
// allowlist bypasses all of it, including WAF, bot filter, rate limit and
// CrowdSec. Site access lists and the sensitive-file guard still apply.
type Firewall struct {
	Enabled bool `json:"enabled"`
	// Allow are trusted addresses (whitelist), Block refused ones (blacklist).
	// Notation: internal/ipspec (addresses, CIDR, 192.168.10.*, aliases
	// like lan or home in Allow).
	Allow []string `json:"allow,omitempty"`
	Block []string `json:"block,omitempty"`
	// NeverBan are the operator's own never-ban entries, on top of the
	// automatic ones (server, home, lan, gateway, SSH and WebUI sessions):
	// no block of any kind applies to them, the WAF still does.
	NeverBan []string `json:"neverBan,omitempty"`
	// Lists are the active blocklists: catalog ids (blocklists.Catalog) or
	// ids of CustomLists.
	Lists []string `json:"lists,omitempty"`
	// CustomLists are lists the operator added by URL.
	CustomLists []CustomList `json:"customLists,omitempty"`
	// Countries are ISO codes. With AllowCountries set, only those pass;
	// private addresses always pass, the plugin would see them as unknown.
	BlockCountries []string `json:"blockCountries,omitempty"`
	AllowCountries []string `json:"allowCountries,omitempty"`
	// CountrySource picks where the country comes from (countrysource.go):
	// "" MaxMind, "cdn-header", "cdn-header-with-maxmind-fallback".
	CountrySource string `json:"countrySource,omitempty"`
	// CountryHeaderProvider is a proxy provider id or "custom" (own edge);
	// CountryHeader overrides the header name, CountryHeaderNets add
	// trusted direct sources (needed for "custom").
	CountryHeaderProvider string   `json:"countryHeaderProvider,omitempty"`
	CountryHeader         string   `json:"countryHeader,omitempty"`
	CountryHeaderNets     []string `json:"countryHeaderNets,omitempty"`
	// BlockASN are network operators, e.g. 14061 for DigitalOcean.
	BlockASN []int `json:"blockAsn,omitempty"`
	// Drop closes the connection instead of answering 403.
	Drop bool `json:"drop"`
	// BlockScannerAgents / BlockAICrawlerAgents refuse requests whose
	// User-Agent names an attack tool or an AI/SEO crawler (lists in
	// useragents.go); Extra* add own names to either list.
	BlockScannerAgents   bool     `json:"blockScannerAgents,omitempty"`
	BlockAICrawlerAgents bool     `json:"blockAiCrawlerAgents,omitempty"`
	ExtraScannerAgents   []string `json:"extraScannerAgents,omitempty"`
	ExtraAICrawlerAgents []string `json:"extraAiCrawlerAgents,omitempty"`
	// AutoBan blocks addresses by what they do, see AutoBan.
	AutoBan AutoBan `json:"autoBan"`
}

// CustomList is a blocklist the operator added: one IP or CIDR per line,
// comments after # or ;, as most published lists are.
type CustomList struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	URL  string `json:"url"`
	// Feed settings, see blocklists.List.
	Level         string `json:"level,omitempty"`
	Column        int    `json:"column,omitempty"`
	IntervalHours int    `json:"intervalHours,omitempty"`
	MaxAgeHours   int    `json:"maxAgeHours,omitempty"`
	Target        string `json:"target,omitempty"`
}

var reCustomList = regexp.MustCompile(`^` + blocklists.CustomPrefix + `[a-z0-9-]{1,40}$`)

// ListByID finds an active list in the catalog or among the custom ones.
func (f Firewall) ListByID(id string) (blocklists.List, bool) {
	if l, ok := blocklists.ByID(id); ok {
		return l, true
	}
	for _, c := range f.CustomLists {
		if c.ID == id {
			return blocklists.List{ID: c.ID, Name: c.Name, URLs: []string{c.URL}, Source: c.URL, Custom: true, Level: c.Level,
				Column: c.Column, IntervalHours: c.IntervalHours, MaxAgeHours: c.MaxAgeHours, Target: c.Target}, true
		}
	}
	return blocklists.List{}, false
}

// AutoBan blocks clients automatically: a request to a trap path (or to a
// protected file like /.env) bans at once, repeated refusals or 404s within
// a window ban too. caddyEvolved reads the access log, keeps the bans and
// renders them into the firewall file; a ban expires after Hours (0 =
// never), and with Escalate each repeat doubles it, the third is permanent.
type AutoBan struct {
	LoginFailures []LoginFailureRule `json:"loginFailures,omitempty"`
	Enabled       bool               `json:"enabled"`
	// Traps are path patterns (caddy's path matcher, * as wildcard) no real
	// visitor requests. They answer 404 for everyone and ban the client.
	Traps []string `json:"traps,omitempty"`
	// Guarded counts requests for protected files (.env, .git, …) as traps.
	Guarded bool `json:"guarded"`
	// Strikes refused requests (WAF, rate limit, 403) within StrikeMinutes
	// ban; 0 is off. NotFound does the same for 404s, the scanner pattern.
	Strikes         int  `json:"strikes"`
	StrikeMinutes   int  `json:"strikeMinutes"`
	NotFound        int  `json:"notFound"`
	NotFoundMinutes int  `json:"notFoundMinutes"`
	Hours           int  `json:"hours"`
	Escalate        bool `json:"escalate"`
	// V6Net bans the whole /64 of an IPv6 client: one host owns it and can
	// pick a new address from it at will.
	V6Net bool `json:"v6Net"`
}

// AutoBanOn reports whether bans are collected and enforced.
func (f Firewall) AutoBanOn() bool { return f.Enabled && f.AutoBan.Enabled }

var reTrap = regexp.MustCompile(`^[/*][^\s{}"'\x60\\]{0,200}$`)

// LoginFailureRule counts only exact POST responses from a configured host.
type LoginFailureRule struct {
	Host      string `json:"host"`
	Path      string `json:"path"`
	Status    int    `json:"status"`
	Threshold int    `json:"threshold"`
	Minutes   int    `json:"minutes"`
}

func (a AutoBan) validate() []string {
	var problems []string
	if len(a.LoginFailures) > 64 {
		problems = append(problems, "Maximum 64 failed login rules")
	}
	seenLogins := map[string]bool{}
	for _, r := range a.LoginFailures {
		id := fmt.Sprintf("%s|%s|%d", strings.ToLower(r.Host), strings.TrimSuffix(r.Path, "/"), r.Status)
		if seenLogins[id] {
			problems = append(problems, "Duplicate login failure rule")
		}
		seenLogins[id] = true
		if r.Host == "" || len(r.Host) > 253 || strings.ContainsAny(r.Host, " /*:") || !reWAFPath.MatchString(r.Path) || len(r.Path) > 256 || r.Path == "/" || r.Status < 400 || r.Status >= 500 || r.Threshold < 2 || r.Threshold > 100 || r.Minutes < 1 || r.Minutes > 10 {
			problems = append(problems, "Login rule requires a host, exact path, 4xx status, 2–100 failures and 1–10 minutes")
		}
	}
	if len(a.Traps) > 300 {
		problems = append(problems, "Auto-Bann: höchstens 300 Fallen")
	}
	for _, t := range a.Traps {
		if !reTrap.MatchString(t) {
			problems = append(problems, fmt.Sprintf("Auto-Bann: Falle %q – Pfad mit / (oder * wie *.php) am Anfang, ohne Leerzeichen und Klammern", t))
		}
	}
	check := func(v, lo, hi int, what string) {
		if v < lo || v > hi {
			problems = append(problems, fmt.Sprintf("Auto-Bann: %s zwischen %d und %d", what, lo, hi))
		}
	}
	check(a.Strikes, 0, 10000, "Verstöße")
	check(a.NotFound, 0, 10000, "404-Anzahl")
	if a.Strikes > 0 {
		check(a.StrikeMinutes, 1, 1440, "Zeitfenster (Minuten)")
	}
	if a.NotFound > 0 {
		check(a.NotFoundMinutes, 1, 1440, "Zeitfenster (Minuten)")
	}
	check(a.Hours, 0, 24*365, "Sperrdauer (Stunden)")
	return problems
}

// Normalize trims, upper-cases and sorts, so the rendered file stays stable.
func (f *Firewall) Normalize() {
	f.Allow = ipList(f.Allow)
	f.Block = ipList(f.Block)
	f.NeverBan = ipList(f.NeverBan)
	f.CountryHeaderNets = ipList(f.CountryHeaderNets)
	f.CountryHeader = strings.TrimSpace(f.CountryHeader)
	if f.CountrySource == CountryMaxMind {
		f.CountryHeaderProvider, f.CountryHeader, f.CountryHeaderNets = "", "", nil
	}
	f.Lists = cleanList(f.Lists)
	f.BlockCountries = upper(cleanList(f.BlockCountries))
	f.AllowCountries = upper(cleanList(f.AllowCountries))
	slices.Sort(f.Lists)
	f.Lists = slices.Compact(f.Lists)
	slices.Sort(f.BlockCountries)
	f.BlockCountries = slices.Compact(f.BlockCountries)
	slices.Sort(f.AllowCountries)
	f.AllowCountries = slices.Compact(f.AllowCountries)
	slices.Sort(f.BlockASN)
	f.BlockASN = slices.Compact(f.BlockASN)
	for i := range f.CustomLists {
		c := &f.CustomLists[i]
		c.ID, c.Name, c.URL = strings.TrimSpace(c.ID), strings.TrimSpace(c.Name), strings.TrimSpace(c.URL)
	}
	// An active id whose custom list is gone would fail validation forever.
	f.Lists = slices.DeleteFunc(f.Lists, func(id string) bool {
		_, ok := f.ListByID(id)
		return !ok && strings.HasPrefix(id, blocklists.CustomPrefix)
	})
	f.ExtraScannerAgents = cleanLines(f.ExtraScannerAgents)
	f.ExtraAICrawlerAgents = cleanLines(f.ExtraAICrawlerAgents)
	f.AutoBan.Traps = cleanList(f.AutoBan.Traps)
	slices.Sort(f.AutoBan.Traps)
	f.AutoBan.Traps = slices.Compact(f.AutoBan.Traps)
}

func (f Firewall) validate() []string {
	var problems []string
	problems = append(problems, ipProblems("Firewall-Freigabe", f.Allow, allowAliases...)...)
	problems = append(problems, ipProblems("Firewall-Sperre", f.Block)...)
	problems = append(problems, ipProblems("Never-Ban", f.NeverBan, ipspec.LAN, ipspec.Private, ipspec.Home, ipspec.Server, ipspec.SSHSessions)...)
	for _, id := range f.Lists {
		if _, ok := f.ListByID(id); !ok {
			problems = append(problems, fmt.Sprintf("Firewall: unbekannte Sperrliste %q", id))
		}
	}
	if len(f.CustomLists) > 30 {
		problems = append(problems, "Firewall: höchstens 30 eigene Sperrlisten")
	}
	seen := map[string]bool{}
	for _, c := range f.CustomLists {
		switch {
		case !reCustomList.MatchString(c.ID) || seen[c.ID]:
			problems = append(problems, fmt.Sprintf("Firewall: eigene Sperrliste %q braucht eine eindeutige ID", c.Name))
		case strings.TrimSpace(c.Name) == "" || len(c.Name) > 80:
			problems = append(problems, "Firewall: eigene Sperrliste braucht einen Namen (bis 80 Zeichen)")
		case !blocklists.ValidURL(c.URL):
			problems = append(problems, fmt.Sprintf("Firewall: Sperrliste %q – Adresse muss mit https:// oder http:// beginnen", c.Name))
		case c.Column < 0 || c.Column > 50:
			problems = append(problems, fmt.Sprintf("Firewall: Sperrliste %q – Spalte 1 bis 50", c.Name))
		case c.IntervalHours < 0 || c.IntervalHours > 168:
			problems = append(problems, fmt.Sprintf("Firewall: Sperrliste %q – Intervall 1 bis 168 Stunden", c.Name))
		case c.MaxAgeHours != 0 && (c.MaxAgeHours < 1 || c.MaxAgeHours > 24*90 || c.MaxAgeHours < c.IntervalHours):
			problems = append(problems, fmt.Sprintf("Firewall: Sperrliste %q – Ablauf muss mindestens so lang wie das Intervall sein (höchstens 90 Tage)", c.Name))
		case c.Target != "" && c.Target != "firewall" && c.Target != "crowdsec":
			problems = append(problems, fmt.Sprintf("Firewall: Sperrliste %q – Ziel firewall oder crowdsec", c.Name))
		case c.Level != "" && c.Level != "sicher" && c.Level != "mittel" && c.Level != "streng":
			problems = append(problems, fmt.Sprintf("Firewall: Sperrliste %q – Stufe sicher, mittel oder streng", c.Name))
		}
		seen[c.ID] = true
	}
	for _, c := range append(append([]string{}, f.BlockCountries...), f.AllowCountries...) {
		if !reCountry.MatchString(c) {
			problems = append(problems, fmt.Sprintf("Firewall: Ländercode %q ungültig (zwei Buchstaben, z. B. CN)", c))
		}
	}
	problems = append(problems, f.validateCountrySource()...)
	if len(f.BlockCountries) > 0 && len(f.AllowCountries) > 0 {
		problems = append(problems, "Firewall: Länder entweder sperren oder nur bestimmte erlauben, nicht beides")
	}
	for _, a := range f.BlockASN {
		if a < 1 || a > 4294967295 {
			problems = append(problems, fmt.Sprintf("Firewall: ASN %d ungültig", a))
		}
	}
	problems = append(problems, validateAgents("Scanner-User-Agent", f.ExtraScannerAgents)...)
	problems = append(problems, validateAgents("KI-Crawler-User-Agent", f.ExtraAICrawlerAgents)...)
	return append(problems, f.AutoBan.validate()...)
}

// UsesGeo / UsesASN report which database the rules need.
func (f Firewall) UsesGeo() bool { return f.UsesCountries() && f.CountrySource != CountryCDNHeader }

// UsesCountries reports whether country rules are set, whatever the source.
func (f Firewall) UsesCountries() bool {
	return f.Enabled && len(f.BlockCountries)+len(f.AllowCountries) > 0
}
func (f Firewall) UsesASN() bool { return f.Enabled && len(f.BlockASN) > 0 }

// firewallOn reports whether the site imports the firewall rules.
func (s Site) firewallOn(opt Options) bool {
	return opt.Global.Firewall.Enabled && !s.NoFirewall && opt.FirewallPath != ""
}

// trusted reports whether the site wraps its filters in an allowlist check.
func (s Site) trusted(opt Options) bool {
	return s.firewallOn(opt) && len(opt.Global.Firewall.Allow) > 0
}

// FirewallFile is the rule file every protected site imports in its route.
func (m *Manager) FirewallFile() string {
	return filepath.Join(filepath.Dir(m.caddyfile), "caddyevolved-firewall.caddy")
}

func (m *Manager) writeFirewall() error {
	return writeAtomic(m.FirewallFile(), []byte(RenderFirewall(m.opt)), 0o644)
}

func (m *Manager) firewallCurrent() bool {
	data, err := os.ReadFile(m.FirewallFile())
	return err == nil && string(data) == RenderFirewall(m.opt)
}

// RenderFirewall produces the rule file, already indented for a route block.
// Each rule tags the access log entry (cev_block), so Analytics can say why
// a request was refused.
func RenderFirewall(o Options) string {
	f := o.Global.Firewall
	var b strings.Builder
	b.WriteString("# Firewall – verwaltet von caddyEvolved (WebUI → Firewall). Wird überschrieben.\n")
	if !f.Enabled {
		return b.String()
	}
	deny := func(matcher, reason string) {
		fmt.Fprintf(&b, "\t\tlog_append %s cev_block %s\n", matcher, reason)
		if f.Drop {
			fmt.Fprintf(&b, "\t\tabort %s\n", matcher)
		} else {
			b.WriteString(refuse(o.Global.ErrorPages, matcher, "Zugriff verweigert"))
		}
	}
	// Exempt from every block: the allowlist and the never-ban networks.
	exempt := func(withPrivate bool) {
		var ranges []string
		if len(f.Allow) > 0 {
			ranges = o.caddyRanges(f.Allow)
		}
		ranges = append(ranges, o.NeverBan...)
		if withPrivate {
			ranges = append([]string{"private_ranges"}, ranges...)
		}
		if len(ranges) > 0 {
			writeIPLines(&b, "\t\t\tnot client_ip", ranges)
		}
	}

	// Country rules also spare guests; the site marked them (guests.go).
	exemptGeo := func(withPrivate bool) {
		exempt(withPrivate)
		if len(o.Guests) > 0 {
			b.WriteString("\t\t\tnot vars cev_guest 1\n")
		}
	}

	if f.AutoBanOn() && len(o.AutoBanned) > 0 {
		b.WriteString("\t\t@cev_fw_ban {\n")
		writeIPLines(&b, "\t\t\tclient_ip", o.AutoBanned)
		exempt(false)
		b.WriteString("\t\t}\n")
		deny("@cev_fw_ban", "autoban")
	}
	if f.AutoBanOn() && len(f.AutoBan.Traps) > 0 {
		// A trap answers 404 for everyone, like a path that does not exist;
		// the tag tells caddyEvolved to ban the client.
		b.WriteString("\t\t@cev_fw_trap {\n")
		for i := 0; i < len(f.AutoBan.Traps); i += 40 {
			fmt.Fprintf(&b, "\t\t\tpath %s\n", strings.Join(f.AutoBan.Traps[i:min(i+40, len(f.AutoBan.Traps))], " "))
		}
		b.WriteString("\t\t}\n\t\tlog_append @cev_fw_trap cev_block trap\n")
		if f.Drop {
			b.WriteString("\t\tabort @cev_fw_trap\n")
		} else {
			b.WriteString("\t\trespond @cev_fw_trap 404\n")
		}
	}

	agents := func(name, reason string, list []string) {
		fmt.Fprintf(&b, "\t\t@%s {\n\t\t\theader_regexp User-Agent `%s`\n", name, agentRegexp(list))
		exempt(false)
		b.WriteString("\t\t}\n")
		deny("@"+name, reason)
	}
	if f.BlockScannerAgents {
		agents("cev_fw_scanner_ua", "scanner-user-agent", append(slices.Clone(ScannerAgents), f.ExtraScannerAgents...))
	}
	if f.BlockAICrawlerAgents {
		agents("cev_fw_ai_ua", "ai-crawler-user-agent", append(slices.Clone(AICrawlerAgents), f.ExtraAICrawlerAgents...))
	}

	// Lists overlap a lot (FireHOL contains Spamhaus, …): each entry once.
	var blocked []string
	seenIP := map[string]bool{}
	add := func(l []string) {
		for _, r := range l {
			if !seenIP[r] {
				seenIP[r] = true
				blocked = append(blocked, r)
			}
		}
	}
	add(o.caddyRanges(f.Block))
	for _, id := range f.Lists {
		add(o.FirewallLists[id])
	}
	if len(blocked) > 0 {
		b.WriteString("\t\t@cev_fw_ip {\n")
		writeIPLines(&b, "\t\t\tclient_ip", blocked)
		exempt(false)
		b.WriteString("\t\t}\n")
		deny("@cev_fw_ip", "firewall-ip")
	}
	if f.UsesCountries() && f.CountrySource != CountryMaxMind {
		renderCountryFromHeader(&b, o, f, exemptGeo, deny)
	} else if f.UsesGeo() && o.Caps.Geo && o.GeoDB != "" {
		b.WriteString("\t\t@cev_fw_geo {\n")
		exemptGeo(true)
		renderMaxMindCountry(&b, o, f)
		b.WriteString("\t\t}\n")
		deny("@cev_fw_geo", "firewall-country")
	}
	if f.UsesASN() && o.Caps.Geo && o.ASNDB != "" {
		asns := make([]string, 0, len(f.BlockASN))
		for _, a := range f.BlockASN {
			asns = append(asns, fmt.Sprint(a))
		}
		b.WriteString("\t\t@cev_fw_asn {\n")
		exempt(true)
		fmt.Fprintf(&b, "\t\t\tnot maxmind_geolocation {\n\t\t\t\tdb_path %s\n\t\t\t\tdeny_asn %s\n\t\t\t}\n\t\t}\n",
			filepath.ToSlash(o.ASNDB), strings.Join(asns, " "))
		deny("@cev_fw_asn", "firewall-asn")
	}
	// Written from column 0: the file is imported inside route blocks, where
	// indentation means nothing, and caddy fmt then leaves it unchanged.
	return dedent(b.String(), "\t\t")
}

// writeIPLines splits long lists; caddy merges repeated client_ip lines.
func writeIPLines(b *strings.Builder, prefix string, ranges []string) {
	for i := 0; i < len(ranges); i += 40 {
		fmt.Fprintf(b, "%s %s\n", prefix, strings.Join(ranges[i:min(i+40, len(ranges))], " "))
	}
}

// dedent removes prefix from the start of every line.
func dedent(s, prefix string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = strings.TrimPrefix(l, prefix)
	}
	return strings.Join(lines, "\n")
}

func slashPath(p string) string { return filepath.ToSlash(p) }
