package sites

import (
	"fmt"
	"net/url"
	"strings"
)

// StatusPage is the content of a site with ModeStatus (I5): a public page
// with the uptime of chosen sites, written by caddyEvolved.
type StatusPage struct {
	Title   string        `json:"title,omitempty"`
	Entries []StatusEntry `json:"entries"`
}

// StatusEntry shows a site under a public name.
type StatusEntry struct {
	Site string `json:"site"`
	Name string `json:"name"`
}

func (p *StatusPage) normalize() {
	if p == nil {
		return
	}
	p.Title = strings.TrimSpace(p.Title)
	for i := range p.Entries {
		p.Entries[i].Name = strings.TrimSpace(p.Entries[i].Name)
	}
}

func (s Site) validateStatus() []string {
	if s.Mode != ModeStatus {
		return nil
	}
	if s.Status == nil || len(s.Status.Entries) == 0 || len(s.Status.Entries) > 100 {
		return []string{"Statusseite: mindestens eine Site auswählen (höchstens 100)"}
	}
	if len([]rune(s.Status.Title)) > 100 {
		return []string{"Statusseite: Titel höchstens 100 Zeichen"}
	}
	for _, e := range s.Status.Entries {
		if !reID.MatchString(e.Site) || e.Name == "" || len([]rune(e.Name)) > 60 {
			return []string{"Statusseite: jede Site braucht einen Namen (höchstens 60 Zeichen)"}
		}
	}
	return nil
}

// renderStatus hands the page to caddyEvolved on this host.
func renderStatus(s Site, opt Options) string {
	u, err := url.Parse(opt.CFAccessVerify)
	if opt.CFAccessVerify == "" || err != nil {
		return "\trespond 503\n"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\trewrite * /api/status-page?site=%s\n\treverse_proxy %s {\n\t\tmethod GET\n", s.ID, u.Scheme+"://"+u.Host)
	if u.Scheme == "https" {
		b.WriteString("\t\ttransport http {\n\t\t\ttls_insecure_skip_verify\n\t\t}\n")
	}
	b.WriteString("\t}\n")
	return b.String()
}
