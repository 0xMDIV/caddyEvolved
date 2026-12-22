//go:build integration

package sites

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Acceptance D10: a connection from outside the edge networks is dropped;
// one from an allowed network gets the site. Tested with loopback as the
// only allowed source vs. a non-loopback address of this host.
func TestIntegrationEdgeOnly(t *testing.T) {
	bin := integrationBins(t)[0]
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	defer backend.Close()
	other := nonLoopback(t)
	port := freePort(t)
	s := Site{ID: "e", Domains: []string{fmt.Sprintf(":%d", port)}, Mode: ModeProxy, Upstreams: []string{strings.TrimPrefix(backend.URL, "http://")}, TLS: TLSOff, Enabled: true,
		// Only loopback counts as "edge"; LAN off, so the container's own
		// address stands for the public internet.
		EdgeOnly: &EdgeOnly{Enabled: true, Networks: []string{"127.0.0.0/8"}, NoLAN: true}}
	s.Normalize()
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	base := startCaddy(t, bin, t.TempDir(), RenderWith(s, nil, Options{}), port)
	resp, err := http.Get(base + "/")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("über die Edge: %v %v", resp, err)
	}
	resp.Body.Close()
	c := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	r2, err := c.Get(fmt.Sprintf("http://%s/", net.JoinHostPort(other, fmt.Sprint(port))))
	if err == nil {
		r2.Body.Close()
		t.Fatalf("direkt: Antwort %d statt getrennter Verbindung", r2.StatusCode)
	}
	// Even with a forged header the direct connection decides.
	req, _ := http.NewRequest("GET", fmt.Sprintf("http://%s/", net.JoinHostPort(other, fmt.Sprint(port))), nil)
	req.Header.Set("X-Forwarded-For", "127.0.0.1")
	req.Header.Set("CF-Connecting-IP", "127.0.0.1")
	if r3, err := c.Do(req); err == nil {
		r3.Body.Close()
		t.Fatalf("gefälschter Header: Antwort %d", r3.StatusCode)
	}
}

func nonLoopback(t *testing.T) string {
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() {
			return n.IP.String()
		}
	}
	t.Skip("keine Nicht-Loopback-Adresse")
	return ""
}
