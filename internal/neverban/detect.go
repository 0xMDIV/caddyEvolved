package neverban

import (
	"bufio"
	"context"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

// System detects on the machine caddyEvolved runs on.
type System struct {
	// HomeURLs answer with the caller's public IPv4 as plain text. Empty
	// disables the lookup (the home IPv4 is then only known when an
	// interface holds it).
	HomeURLs []string
	// SSHPorts are the ports sshd listens on (default 22).
	SSHPorts []int
	// Proc is the procfs root ("/proc").
	Proc string
}

// DefaultHomeURLs are asked in turn for the public IPv4.
var DefaultHomeURLs = []string{"https://api.ipify.org", "https://ipv4.icanhazip.com"}

// Local reads the interfaces: every address (server), the networks of
// private and link-local addresses (lan) and the default gateways.
func (s System) Local() (server, lan, gateway []netip.Prefix) {
	ifs, _ := net.Interfaces()
	seen := map[netip.Prefix]bool{}
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipn.IP)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			if ip.IsLoopback() {
				continue
			}
			server = append(server, netip.PrefixFrom(ip, ip.BitLen()))
			ones, _ := ipn.Mask.Size()
			if ip.IsPrivate() || ip.IsLinkLocalUnicast() {
				p := netip.PrefixFrom(ip, ones).Masked()
				if !seen[p] {
					seen[p] = true
					lan = append(lan, p)
				}
			}
		}
	}
	gateway = s.gateways()
	return server, lan, gateway
}

func (s System) proc() string {
	if s.Proc != "" {
		return s.Proc
	}
	return "/proc"
}

// gateways reads the IPv4 default routes from /proc/net/route.
func (s System) gateways() []netip.Prefix {
	f, err := os.Open(s.proc() + "/net/route")
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []netip.Prefix
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 3 || f[1] != "00000000" || f[2] == "00000000" {
			continue
		}
		if a, ok := hexAddr(f[2]); ok {
			out = append(out, netip.PrefixFrom(a, 32))
		}
	}
	return out
}

// Home asks for the public IPv4 and derives the IPv6 /64 of every global
// address of the server.
func (s System) Home(ctx context.Context) []netip.Prefix {
	var out []netip.Prefix
	server, _, _ := s.Local()
	seen := map[netip.Prefix]bool{}
	for _, p := range server {
		a := p.Addr()
		if a.Is4() && a.IsGlobalUnicast() && !a.IsPrivate() && !cgnat.Contains(a) {
			out = append(out, p) // public IPv4 directly on an interface
		}
		if a.Is6() && a.IsGlobalUnicast() && !a.IsPrivate() {
			n, _ := a.Prefix(64)
			if !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	for _, u := range s.HomeURLs {
		if a, ok := lookup(ctx, u); ok {
			p := netip.PrefixFrom(a, 32)
			if !seen[p] {
				out = append(out, p)
			}
			break
		}
	}
	return out
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

func lookup(ctx context.Context, url string) (netip.Addr, bool) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return netip.Addr{}, false
	}
	req.Header.Set("User-Agent", "caddyEvolved")
	resp, err := (&http.Client{Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, DialContext: (&net.Dialer{}).DialContext, ForceAttemptHTTP2: true}}).Do(req)
	if err != nil {
		return netip.Addr{}, false
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
	a, err := netip.ParseAddr(strings.TrimSpace(string(body)))
	if err != nil || resp.StatusCode != 200 || !a.Is4() || !a.IsGlobalUnicast() {
		return netip.Addr{}, false
	}
	return a, true
}

// SSH lists the remote addresses of established connections to sshd,
// from /proc/net/tcp and tcp6 (no ss/netstat needed).
func (s System) SSH() []netip.Prefix {
	ports := s.SSHPorts
	if len(ports) == 0 {
		ports = []int{22}
	}
	seen := map[netip.Addr]bool{}
	var out []netip.Prefix
	for _, name := range []string{"tcp", "tcp6"} {
		f, err := os.Open(s.proc() + "/net/" + name)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Scan() // header
		for sc.Scan() {
			fs := strings.Fields(sc.Text())
			if len(fs) < 4 || fs[3] != "01" { // ESTABLISHED
				continue
			}
			_, lport, ok1 := hostPort(fs[1])
			raddr, _, ok2 := hostPort(fs[2])
			if !ok1 || !ok2 || !containsInt(ports, lport) || raddr.IsLoopback() || seen[raddr] {
				continue
			}
			seen[raddr] = true
			out = append(out, netip.PrefixFrom(raddr, raddr.BitLen()))
		}
		f.Close()
	}
	return out
}

func containsInt(l []int, v int) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

// hostPort decodes "0100007F:0016" (little-endian words, as the kernel
// prints them) into address and port.
func hostPort(s string) (netip.Addr, int, bool) {
	h, p, ok := strings.Cut(s, ":")
	if !ok {
		return netip.Addr{}, 0, false
	}
	port, err := strconv.ParseUint(p, 16, 16)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	a, ok := hexAddr(h)
	return a, int(port), ok
}

func hexAddr(h string) (netip.Addr, bool) {
	b, err := hex.DecodeString(h)
	if err != nil || (len(b) != 4 && len(b) != 16) {
		return netip.Addr{}, false
	}
	// Each 32-bit word is in host (little-endian) order.
	for i := 0; i < len(b); i += 4 {
		b[i], b[i+1], b[i+2], b[i+3] = b[i+3], b[i+2], b[i+1], b[i]
	}
	a, _ := netip.AddrFromSlice(b)
	return a.Unmap(), true
}
