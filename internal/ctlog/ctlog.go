// Package ctlog looks up certificates in the public Certificate
// Transparency logs through crt.sh and names the domains worth watching.
package ctlog

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"
)

// DefaultURL is crt.sh.
const DefaultURL = "https://crt.sh/"

// maxBody bounds one answer; crt.sh sends a few hundred bytes per entry.
const maxBody = 32 << 20

// Cert is one logged certificate (its precertificate has the same serial).
type Cert struct {
	Serial    string    `json:"serial"`
	Issuer    string    `json:"issuer"`
	Names     []string  `json:"names"`
	NotBefore time.Time `json:"notBefore"`
	NotAfter  time.Time `json:"notAfter"`
	ID        int64     `json:"id"` // crt.sh entry
}

// Serial brings a hex serial number into one spelling.
func Serial(s string) string {
	return strings.TrimLeft(strings.ToLower(strings.ReplaceAll(s, ":", "")), "0")
}

type row struct {
	ID        int64  `json:"id"`
	Issuer    string `json:"issuer_name"`
	Common    string `json:"common_name"`
	Names     string `json:"name_value"`
	NotBefore string `json:"not_before"`
	NotAfter  string `json:"not_after"`
	Serial    string `json:"serial_number"`
}

// Lookup returns the certificates still valid for domain and everything
// below it.
func Lookup(ctx context.Context, c *http.Client, base, domain string) ([]Cert, error) {
	found := map[string]*Cert{}
	for _, q := range []string{domain, "%." + domain} {
		rows, err := fetch(ctx, c, base+"?exclude=expired&output=json&q="+url.QueryEscape(q))
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			serial := Serial(r.Serial)
			if serial == "" {
				continue
			}
			x := found[serial]
			if x == nil {
				x = &Cert{Serial: serial, Issuer: r.Issuer, ID: r.ID, NotBefore: parseTime(r.NotBefore), NotAfter: parseTime(r.NotAfter)}
				found[serial] = x
			}
			for _, n := range strings.Fields(strings.ToLower(r.Names + " " + r.Common)) {
				if !slices.Contains(x.Names, n) {
					x.Names = append(x.Names, n)
				}
			}
		}
	}
	out := make([]Cert, 0, len(found))
	for _, x := range found {
		slices.Sort(x.Names)
		out = append(out, *x)
	}
	slices.SortFunc(out, func(a, b Cert) int {
		if d := b.NotBefore.Compare(a.NotBefore); d != 0 {
			return d
		}
		return strings.Compare(a.Serial, b.Serial)
	})
	return out, nil
}

func parseTime(s string) time.Time {
	t, _ := time.Parse("2006-01-02T15:04:05", strings.TrimSuffix(s, "Z"))
	return t
}

func fetch(ctx context.Context, c *http.Client, u string) ([]row, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("crt.sh: HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxBody {
		return nil, errors.New("crt.sh: Antwort zu groß")
	}
	var rows []row
	if err := json.Unmarshal(data, &rows); err != nil {
		return nil, errors.New("crt.sh: unerwartete Antwort")
	}
	return rows, nil
}

// Organization is the readable part of an issuer name, e.g. "Let's Encrypt"
// from "C=US, O=Let's Encrypt, CN=R11".
func Organization(issuer string) string {
	_, rest, ok := strings.Cut(", "+issuer, ", O=")
	if !ok {
		return issuer
	}
	if q, quoted := strings.CutPrefix(rest, `"`); quoted {
		org, _, _ := strings.Cut(q, `"`)
		return org
	}
	org, _, _ := strings.Cut(rest, ", ")
	return org
}

// Base is the registrable domain of a public host name, "" for local names
// and addresses. Names of a DynDNS service count one by one, because their
// suffix belongs to the service.
func Base(host string) string {
	host = strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(host), "*."), ".")
	suffix, icann := publicsuffix.PublicSuffix(host)
	if !icann && !strings.Contains(suffix, ".") {
		return ""
	}
	d, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return ""
	}
	return d
}
