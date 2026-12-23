// Package neverban keeps the addresses no blocking function may ever hit:
// the server itself, its local networks and gateway, the home connection
// (public IPv4 and IPv6 prefix), active SSH sessions, the WebUI session and
// the operator's own entries. Every ban path asks Check first; a ban that
// is refused this way is recorded, not silently dropped.
package neverban

import (
	"context"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"caddyevolved/internal/ipspec"
)

// Why a network is protected.
const (
	WhyServer  = "server"
	WhyLAN     = "lan"
	WhyGateway = "gateway"
	WhyHome    = "home"
	WhySSH     = "ssh-session"
	WhyWebUI   = "webui-session"
	WhyManual  = "manual"
)

// Entry is one protected network and the reason.
type Entry struct {
	Net  string `json:"net"`
	Why  string `json:"why"`
	Spec string `json:"spec,omitempty"` // the manual entry it came from
}

// Prevented is a ban that did not happen.
type Prevented struct {
	TS     time.Time `json:"ts"`
	IP     string    `json:"ip"`
	Why    string    `json:"why"`
	Source string    `json:"source"` // autoban, firewall, agent, …
	Reason string    `json:"reason,omitempty"`
}

// Detector finds the automatic entries; tests replace it.
type Detector interface {
	Local() (server, lan, gateway []netip.Prefix)
	Home(ctx context.Context) []netip.Prefix
	SSH() []netip.Prefix
}

// Guard is the never-ban list.
type Guard struct {
	mu       sync.Mutex
	det      Detector
	manual   []string
	env      ipspec.Env
	gateway  []netip.Prefix
	webui    map[netip.Addr]time.Time
	prev     []Prevented
	now      func() time.Time
	onChange func()
}

// webUITTL keeps a WebUI address protected after its last request.
const webUITTL = 12 * time.Hour

// New creates a guard; call Refresh to detect.
func New(det Detector) *Guard {
	return &Guard{det: det, webui: map[netip.Addr]time.Time{}, now: time.Now}
}

// OnStableChange is called when server, LAN or home change (the firewall
// file must be written again).
func (g *Guard) OnStableChange(fn func()) {
	g.mu.Lock()
	g.onChange = fn
	g.mu.Unlock()
}

// SetManual sets the operator's entries (ipspec notation).
func (g *Guard) SetManual(list []string) {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.manual = slices.Clone(list)
	g.mu.Unlock()
}

// Refresh detects the automatic entries again. home needs a lookup on the
// network; withHome=false keeps the last known value.
func (g *Guard) Refresh(ctx context.Context, withHome bool) {
	if g == nil || g.det == nil {
		return
	}
	server, lan, gw := g.det.Local()
	ssh := g.det.SSH()
	var home []netip.Prefix
	if withHome {
		home = g.det.Home(ctx)
	}
	g.mu.Lock()
	// A failed lookup keeps the last address, IPv4 and IPv6 each for itself:
	// the /64 comes from the interface even when asking for the IPv4 failed.
	for _, v4 := range []bool{true, false} {
		family := func(p netip.Prefix) bool { return p.Addr().Is4() == v4 }
		if slices.ContainsFunc(home, family) {
			continue
		}
		for _, p := range g.env.Home {
			if family(p) {
				home = append(home, p)
			}
		}
	}
	slices.SortFunc(home, netip.Prefix.Compare) // the order is no change
	before := stable(g.env)
	g.env = ipspec.Env{Server: server, LAN: lan, Home: home, SSH: ssh}
	g.gateway = gw
	changed := before != stable(g.env)
	fn := g.onChange
	g.mu.Unlock()
	if changed && fn != nil {
		fn()
	}
}

func stable(e ipspec.Env) string {
	var s []string
	for _, l := range [][]netip.Prefix{e.Server, e.LAN, e.Home} {
		for _, p := range l {
			s = append(s, p.String())
		}
		s = append(s, "|")
	}
	return strings.Join(s, " ")
}

// Env is what the aliases stand for right now.
func (g *Guard) Env() ipspec.Env {
	if g == nil {
		return ipspec.Env{}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.env
}

// SeenWebUI protects the address of a signed-in browser for a while.
func (g *Guard) SeenWebUI(ip string) {
	if g == nil {
		return
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return
	}
	g.mu.Lock()
	g.webui[a.Unmap()] = g.now()
	g.mu.Unlock()
}

// Entries lists every protected network with its reason.
func (g *Guard) Entries() []Entry {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.entries()
}

func (g *Guard) entries() []Entry {
	var out []Entry
	add := func(ps []netip.Prefix, why, spec string) {
		for _, p := range ps {
			out = append(out, Entry{Net: p.String(), Why: why, Spec: spec})
		}
	}
	add(g.env.Server, WhyServer, "")
	add(g.env.LAN, WhyLAN, "")
	add(g.gateway, WhyGateway, "")
	add(g.env.Home, WhyHome, "")
	add(g.env.SSH, WhySSH, "")
	cut := g.now().Add(-webUITTL)
	for a, t := range g.webui {
		if t.Before(cut) {
			delete(g.webui, a)
			continue
		}
		add([]netip.Prefix{netip.PrefixFrom(a, a.BitLen())}, WhyWebUI, "")
	}
	for _, m := range g.manual {
		ps, _ := ipspec.Expand(m, g.env)
		add(ps, WhyManual, m)
	}
	sort.SliceStable(out, func(i, j int) bool { return order(out[i].Why) < order(out[j].Why) })
	return out
}

func order(why string) int {
	return slices.Index([]string{WhyServer, WhyHome, WhyLAN, WhyGateway, WhySSH, WhyWebUI, WhyManual}, why)
}

// Check reports whether ip (or a network like an IPv6 /64) touches a
// protected network, and why.
func (g *Guard) Check(ip string) (string, bool) {
	if g == nil {
		return "", false
	}
	target, ok := parse(ip)
	if !ok {
		return "", false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	entries := g.entries()
	// A protected network holding all of target names it best; otherwise
	// any overlap counts (a /24 block would cover the server's address).
	for _, e := range entries {
		p := netip.MustParsePrefix(e.Net)
		if p.Bits() <= target.Bits() && p.Contains(target.Addr()) {
			return e.Why, true
		}
	}
	for _, e := range entries {
		if netip.MustParsePrefix(e.Net).Overlaps(target) {
			return e.Why, true
		}
	}
	return "", false
}

func parse(s string) (netip.Prefix, bool) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), true
	}
	if a, err := netip.ParseAddr(s); err == nil {
		a = a.Unmap().WithZone("")
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	return netip.Prefix{}, false
}

// Refuse checks ip and records a prevented ban; true means: do not ban.
func (g *Guard) Refuse(ip, source, reason string) (string, bool) {
	why, hit := g.Check(ip)
	if !hit {
		return "", false
	}
	g.mu.Lock()
	g.prev = append(g.prev, Prevented{TS: g.now(), IP: ip, Why: why, Source: source, Reason: reason})
	if len(g.prev) > 200 {
		g.prev = g.prev[len(g.prev)-200:]
	}
	g.mu.Unlock()
	return why, true
}

// PreventedList returns the prevented bans, newest first.
func (g *Guard) PreventedList() []Prevented {
	if g == nil {
		return []Prevented{}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]Prevented, len(g.prev))
	for i, p := range g.prev {
		out[len(g.prev)-1-i] = p
	}
	return out
}

// StableRanges are the networks written into the firewall file (exempt from
// every block, including countries and networks): server, LAN, gateway,
// home and the manual entries. SSH and WebUI sessions change too often for
// a reload; they still stop every ban.
func (g *Guard) StableRanges() []string {
	if g == nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, e := range g.Entries() {
		if e.Why == WhySSH || e.Why == WhyWebUI || seen[e.Net] {
			continue
		}
		seen[e.Net] = true
		p := netip.MustParsePrefix(e.Net)
		if p.IsSingleIP() {
			out = append(out, p.Addr().String())
		} else {
			out = append(out, e.Net)
		}
	}
	return out
}
