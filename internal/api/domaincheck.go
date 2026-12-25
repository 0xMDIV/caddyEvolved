package api

import (
	"context"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"caddyevolved/internal/certs"
	"caddyevolved/internal/cloudflare"
	"caddyevolved/internal/ctlog"
	"caddyevolved/internal/dnscheck"
	"caddyevolved/internal/events"
	"caddyevolved/internal/sites"
)

// DNS safety (H3): CAA, DNSSEC and, with access to Cloudflare, records that
// point here without a site or show the address past the proxy.

// caaNames are the CAA names of the CAs caddy uses by default.
var caaNames = map[string]string{"letsencrypt": "letsencrypt.org", "zerossl": "sectigo.com"}

type domainCheck struct {
	Domain string `json:"domain"`
	Error  string `json:"error,omitempty"`
	DNSSEC string `json:"dnssec"`
	// CAAState: missing (anyone may issue), ok, extra (more CAs than used)
	// or blocked (a used CA may not issue).
	CAAState string         `json:"caaState"`
	CAA      []dnscheck.CAA `json:"caa"`
	CAAAt    string         `json:"caaAt,omitempty"`
	Wanted   []string       `json:"wanted"`
	Missing  []string       `json:"missing"`
	Extra    []string       `json:"extra"`
	// Others are issuers of other valid certificates, known from the CT
	// watch; a CAA record would stop their renewal.
	Others []string `json:"others"`
	// Zone is set when the records can be read and changed at Cloudflare.
	Zone     string      `json:"zone,omitempty"`
	Orphans  []dnsRecord `json:"orphans"`
	Disabled []dnsRecord `json:"disabled"`
	Exposed  []dnsRecord `json:"exposed"`
}

type dnsRecord struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	Content string `json:"content"`
}

func (s *Server) resolver() dnscheck.Resolver {
	if len(s.dnsServers) > 0 {
		return dnscheck.Resolver{Servers: s.dnsServers}
	}
	return dnscheck.Default
}

// wantedCAs are the CAs whose certificates caddy holds for the domain;
// Let's Encrypt, caddy's first choice, when there is none yet.
func wantedCAs(domain string, have []certs.Cert) (cas []string, wildcard bool) {
	for _, c := range have {
		ca := caaNames[c.Source]
		if ca == "" || c.Staging {
			continue
		}
		for _, d := range c.Domains {
			if ctlog.Base(d) != domain {
				continue
			}
			wildcard = wildcard || strings.HasPrefix(d, "*.")
			if !slices.Contains(cas, ca) {
				cas = append(cas, ca)
			}
		}
	}
	if len(cas) == 0 {
		cas = []string{"letsencrypt.org"}
	}
	slices.Sort(cas)
	return cas, wildcard
}

func (s *Server) checkDomain(ctx context.Context, domain string, have []certs.Cert, others []string) domainCheck {
	out := domainCheck{Domain: domain, CAA: []dnscheck.CAA{}, Missing: []string{}, Extra: []string{}, Orphans: []dnsRecord{}, Exposed: []dnsRecord{}, Others: others}
	var wildcard bool
	out.Wanted, wildcard = wantedCAs(domain, have)
	r := s.resolver()
	var err error
	if out.DNSSEC, err = r.DNSSEC(ctx, domain); err != nil {
		out.Error = errText(err)
		return out
	}
	if out.DNSSEC == dnscheck.Broken {
		return out // nothing else can be asked
	}
	records, at, err := r.CAA(ctx, domain)
	if err != nil {
		out.Error = errText(err)
		return out
	}
	if records != nil {
		out.CAA, out.CAAAt = records, at
	}
	cas, restricted := dnscheck.Allowed(records, false)
	wild, wildRestricted := dnscheck.Allowed(records, true)
	switch {
	case !restricted:
		out.CAAState = "missing"
	default:
		out.CAAState = "ok"
		for _, w := range out.Wanted {
			if !slices.Contains(cas, w) || wildcard && wildRestricted && !slices.Contains(wild, w) {
				out.Missing = append(out.Missing, w)
			}
		}
		for _, c := range cas {
			if !slices.Contains(out.Wanted, c) {
				out.Extra = append(out.Extra, c)
			}
		}
		if len(out.Extra) > 0 {
			out.CAAState = "extra"
		}
		if len(out.Missing) > 0 {
			out.CAAState = "blocked"
		}
	}
	return out
}

// strayRecords finds names that lead to this server: orphans have no site,
// exposed ones reveal the address Cloudflare hides for others.
func strayRecords(records []cloudflare.Record, here func(netip.Addr) bool, target string, list []sites.Site) (orphans, exposed []dnsRecord) {
	pointing := map[string]cloudflare.Record{}
	for _, r := range records {
		if a, err := netip.ParseAddr(r.Content); (r.Type == "A" || r.Type == "AAAA") && err == nil && here(a) || r.Type == "CNAME" && target != "" && strings.EqualFold(r.Content, target) {
			pointing[strings.ToLower(r.Name)] = r
		}
	}
	for again := true; again; { // CNAMEs may lead over several names
		again = false
		for _, r := range records {
			name := strings.ToLower(r.Name)
			if _, done := pointing[name]; done || r.Type != "CNAME" {
				continue
			}
			if _, ok := pointing[strings.ToLower(r.Content)]; ok {
				pointing[name], again = r, true
			}
		}
	}
	proxied := false
	for _, r := range pointing {
		proxied = proxied || r.Proxied
	}
	for name, r := range pointing {
		served := slices.ContainsFunc(list, func(x sites.Site) bool {
			return slices.ContainsFunc(x.Domains, func(d string) bool {
				return siteCovers(sites.Site{Domains: []string{name}}, []string{certHost(d)})
			}) || strings.HasPrefix(name, "*.") && siteCovers(x, []string{name})
		})
		rec := dnsRecord{Name: name, Type: r.Type, Content: r.Content}
		switch {
		case !served:
			orphans = append(orphans, rec)
		case proxied && !r.Proxied:
			exposed = append(exposed, rec)
		}
	}
	byName := func(a, b dnsRecord) int { return strings.Compare(a.Name, b.Name) }
	slices.SortFunc(orphans, byName)
	slices.SortFunc(exposed, byName)
	return orphans, exposed
}

// checkDomains runs all checks; zoneErr says why records are missing.
func (s *Server) checkDomains(ctx context.Context) (out []domainCheck, zoneErr string) {
	domains := s.baseDomains(nil)
	have, _ := certs.List(s.Paths.CaddyStorage)
	list, _ := s.Sites.List()
	others := map[string][]string{}
	for _, c := range s.loadCTState().Certs {
		if org := ctlog.Organization(c.Issuer); c.State != ctOwn && !slices.Contains(others[c.Domain], org) {
			others[c.Domain] = append(others[c.Domain], org)
		}
	}
	out = make([]domainCheck, len(domains))
	var wg sync.WaitGroup
	gate := make(chan struct{}, 5)
	for i, d := range domains {
		o := others[d]
		if o == nil {
			o = []string{}
		}
		slices.Sort(o)
		wg.Go(func() {
			gate <- struct{}{}
			defer func() { <-gate }()
			out[i] = s.checkDomain(ctx, d, have, o)
		})
	}
	wg.Wait()

	cfg, source := s.cloudflareConfig()
	if source == "" {
		return out, "none"
	}
	client := s.cloudflareClient(cfg)
	zones, err := client.Zones(ctx)
	if err != nil {
		return out, errText(err)
	}
	target, _ := s.cloudflareTarget(ctx, cfg)
	env := s.NeverBan.Env()
	here := func(a netip.Addr) bool {
		if t, err := netip.ParseAddr(target); err == nil && t == a {
			return true
		}
		return slices.ContainsFunc(append(slices.Clone(env.Home), env.Server...), func(p netip.Prefix) bool { return !a.IsPrivate() && p.Contains(a) })
	}
	for i := range out {
		z, ok := cloudflare.ZoneFor(zones, out[i].Domain)
		if !ok {
			continue
		}
		records, err := client.Records(ctx, z.ID)
		if err != nil {
			zoneErr = errText(err)
			continue
		}
		out[i].Zone = z.Name
		active := slices.DeleteFunc(slices.Clone(list), func(st sites.Site) bool { return !st.Enabled })
		o, e := strayRecords(records, here, target, list)
		inactive, _ := strayRecords(records, here, target, active)
		out[i].Disabled = slices.DeleteFunc(inactive, func(rec dnsRecord) bool { return slices.Contains(o, rec) })
		out[i].Orphans, out[i].Exposed = append(out[i].Orphans, o...), append(out[i].Exposed, e...)
	}
	return out, zoneErr
}

func (s *Server) handleDomainCheck(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 50*time.Second)
	defer cancel()
	list, zoneErr := s.checkDomains(ctx)
	writeJSON(w, http.StatusOK, map[string]any{"domains": list, "cloudflare": zoneErr})
}

// handleSetCAA allows the used CAs at Cloudflare; existing records stay.
func (s *Server) handleSetCAA(w http.ResponseWriter, r *http.Request) {
	domain := r.PathValue("domain")
	if !slices.Contains(s.baseDomains(nil), domain) {
		writeErr(w, http.StatusNotFound, "not_found", "Keine Site nutzt diese Domain")
		return
	}
	cfg, source := s.cloudflareConfig()
	if source == "" {
		writeErr(w, http.StatusConflict, "cf_unconfigured", "Kein Cloudflare-API-Token eingerichtet (Einstellungen → Cloudflare)")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	client := s.cloudflareClient(cfg)
	zones, err := client.Zones(ctx)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "cf_failed", errText(err))
		return
	}
	z, ok := cloudflare.ZoneFor(zones, domain)
	if !ok {
		writeErr(w, http.StatusConflict, "cf_zone", "Die Domain liegt nicht in diesem Cloudflare-Konto")
		return
	}
	have, _ := certs.List(s.Paths.CaddyStorage)
	wanted, _ := wantedCAs(domain, have)
	added, err := client.AllowCAs(ctx, z.ID, domain, wanted)
	s.Events.Record(events.Event{Kind: events.KindCert, Step: "caa", OK: err == nil, Summary: "CAA für " + domain + ": " + strings.Join(added, ", "), Error: errText(err)})
	if err != nil {
		writeErr(w, http.StatusBadGateway, "cf_failed", errText(err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"added": added, "wanted": wanted})
}
