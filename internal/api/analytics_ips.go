package api

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// Cache exact egress addresses only. Never infer a whole IPv6 subnet or use
// the requesting browser's address, VM interfaces or forwarded headers.
type analyticsIPs struct {
	mu      sync.Mutex
	expires time.Time
	addrs   []netip.Addr
	lookup  func(context.Context, string) netip.Addr
}

func (s *Server) hiddenIPs(r *http.Request) []netip.Addr {
	if r.URL.Query().Get("hideServer") != "1" {
		return nil
	}
	cache := &s.analyticsIPs
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if time.Now().Before(cache.expires) {
		return cache.addrs
	}
	lookup := cache.lookup
	if lookup == nil {
		lookup = egressIP
	}
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	v6 := make(chan netip.Addr, 1)
	go func() { v6 <- lookup(ctx, "tcp6") }()
	var found []netip.Addr
	for _, a := range []netip.Addr{lookup(ctx, "tcp4"), <-v6} {
		if a.IsGlobalUnicast() && !a.IsPrivate() && !netip.MustParsePrefix("100.64.0.0/10").Contains(a) {
			found = append(found, a)
		}
	}
	if r.Context().Err() == nil {
		cache.addrs = found
		cache.expires = time.Now().Add(10 * time.Minute)
		if len(found) == 0 {
			cache.expires = time.Now().Add(time.Minute)
		}
	}
	return found
}

func egressIP(ctx context.Context, network string) netip.Addr {
	// Use a direct connection for each family so a proxy cannot substitute
	// its own address. No log data or client IPs are sent.
	url := "https://api.ipify.org"
	if network == "tcp6" {
		url = "https://api6.ipify.org"
	}
	client := http.Client{
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, addr)
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return netip.Addr{}
	}
	resp, err := client.Do(req)
	if err != nil {
		return netip.Addr{}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64))
	if err != nil || resp.StatusCode != http.StatusOK {
		return netip.Addr{}
	}
	a, err := netip.ParseAddr(strings.TrimSpace(string(body)))
	if err != nil || a.Zone() != "" || a.Unmap().Is4() != (network == "tcp4") {
		return netip.Addr{}
	}
	return a.Unmap()
}
