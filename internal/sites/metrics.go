package sites

import (
	"fmt"
	"net/netip"
	"strings"
)

// Metrics switches on caddy's Prometheus metrics (D14). They are served on
// a listener of their own that answers only the allowed networks – the LAN
// by default – never on the public sites.
type Metrics struct {
	Enabled bool     `json:"enabled,omitempty"`
	Port    int      `json:"port,omitempty"`
	Allow   []string `json:"allow,omitempty"`
}

// MetricsDefaultAllow are loopback and the private networks.
var MetricsDefaultAllow = []string{"127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"}

// MetricsFileName is the snippet of the metrics listener in the sites dir.
const MetricsFileName = "_caddyevolved-metrics.caddy"

func (m *Metrics) normalize() {
	if m.Port == 0 {
		m.Port = 9180
	}
	m.Allow = cleanList(m.Allow)
	if len(m.Allow) == 0 {
		m.Allow = append([]string(nil), MetricsDefaultAllow...)
	}
}

func (m Metrics) validate() []string {
	if !m.Enabled {
		return nil
	}
	var problems []string
	if m.Port < 1024 || m.Port > 65535 || m.Port == 2019 {
		problems = append(problems, "Metriken: Port 1024–65535 (nicht 2019, das ist die Admin-API)")
	}
	for _, a := range m.Allow {
		p, err := netip.ParsePrefix(a)
		if err != nil {
			addr, aerr := netip.ParseAddr(a)
			if aerr != nil {
				problems = append(problems, fmt.Sprintf("Metriken: %q ist keine IP und kein Bereich", a))
				continue
			}
			p = netip.PrefixFrom(addr, addr.BitLen())
		}
		// LAN only: private networks, or one public host / a small net.
		small := (p.Addr().Is4() && p.Bits() >= 24) || (p.Addr().Is6() && p.Bits() >= 64)
		if !p.Addr().IsPrivate() && !p.Addr().IsLoopback() && !small {
			problems = append(problems, fmt.Sprintf("Metriken: %q ist zu weit offen – nur LAN-Netze oder einzelne Hosts (mindestens /24)", a))
		}
	}
	return problems
}

func (o Options) metricsOn() bool { return o.Global.Metrics.Enabled }

// renderMetricsGlobal is the global option: metrics per site.
func renderMetricsGlobal(o Options) string {
	if !o.metricsOn() {
		return ""
	}
	return "metrics {\n\tper_host\n}\n"
}

// RenderMetricsSite is the listener: plain HTTP on its own port, metrics
// for the allowed networks (by the direct connection, not a header), 403
// for everyone else, and no access log.
func RenderMetricsSite(o Options) string {
	if !o.metricsOn() {
		return ""
	}
	m := o.Global.Metrics
	var b strings.Builder
	b.WriteString("# Prometheus-Metriken von caddy – verwaltet von caddyEvolved (nur aus dem LAN).\n")
	fmt.Fprintf(&b, "http://:%d {\n", m.Port)
	fmt.Fprintf(&b, "\t@cev_metrics_lan remote_ip %s\n", strings.Join(m.Allow, " "))
	b.WriteString("\thandle @cev_metrics_lan {\n\t\tmetrics /metrics\n\t}\n")
	b.WriteString("\trespond 403\n}\n")
	return b.String()
}
