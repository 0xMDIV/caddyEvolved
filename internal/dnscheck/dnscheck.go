// Package dnscheck asks a validating public resolver for what protects a
// domain: CAA records and DNSSEC.
package dnscheck

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	typeDS  = dnsmessage.Type(43)
	typeCAA = dnsmessage.Type(257)
)

// Resolver asks Servers one after the other until one answers.
type Resolver struct{ Servers []string }

// Default uses resolvers that check DNSSEC.
var Default = Resolver{Servers: []string{"1.1.1.1:53", "9.9.9.9:53"}}

func (r Resolver) query(ctx context.Context, name string, typ dnsmessage.Type) (dnsmessage.Header, []dnsmessage.Resource, error) {
	var lastErr error = errors.New("kein DNS-Server")
	for _, s := range r.Servers {
		h, a, err := ask(ctx, s, name, typ)
		if err == nil {
			return h, a, nil
		}
		lastErr = err
	}
	return dnsmessage.Header{}, nil, lastErr
}

func ask(ctx context.Context, server, name string, typ dnsmessage.Type) (h dnsmessage.Header, answers []dnsmessage.Resource, err error) {
	n, err := dnsmessage.NewName(strings.TrimSuffix(name, ".") + ".")
	if err != nil {
		return h, nil, err
	}
	const id = 1 // one question per connection
	b := dnsmessage.NewBuilder(make([]byte, 2, 512), dnsmessage.Header{ID: id, RecursionDesired: true, AuthenticData: true})
	_ = b.StartQuestions()
	if err := b.Question(dnsmessage.Question{Name: n, Type: typ, Class: dnsmessage.ClassINET}); err != nil {
		return h, nil, err
	}
	msg, err := b.Finish()
	if err != nil {
		return h, nil, err
	}
	binary.BigEndian.PutUint16(msg, uint16(len(msg)-2))
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	// TCP: no truncated answers.
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp", server)
	if err != nil {
		return h, nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write(msg); err != nil {
		return h, nil, err
	}
	var size [2]byte
	if _, err := io.ReadFull(c, size[:]); err != nil {
		return h, nil, err
	}
	buf := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(c, buf); err != nil {
		return h, nil, err
	}
	var p dnsmessage.Parser
	if h, err = p.Start(buf); err != nil {
		return h, nil, err
	}
	if h.ID != id || !h.Response {
		return h, nil, errors.New("DNS: unpassende Antwort")
	}
	if err := p.SkipAllQuestions(); err != nil {
		return h, nil, err
	}
	answers, err = p.AllAnswers()
	return h, answers, err
}

// CAA is one record, e.g. {0, "issue", "letsencrypt.org"}.
type CAA struct {
	Critical bool   `json:"critical,omitempty"`
	Tag      string `json:"tag"`
	Value    string `json:"value"`
}

func parseCAA(d []byte) (CAA, bool) {
	if len(d) < 2 || len(d) < 2+int(d[1]) {
		return CAA{}, false
	}
	n := 2 + int(d[1])
	return CAA{Critical: d[0]&128 != 0, Tag: strings.ToLower(string(d[2:n])), Value: string(d[n:])}, true
}

// CAA returns the records in force for name and where they are: a CA climbs
// from the name to its parents until it finds some.
func (r Resolver) CAA(ctx context.Context, name string) ([]CAA, string, error) {
	for at := strings.TrimPrefix(name, "*."); strings.Contains(at, "."); {
		h, answers, err := r.query(ctx, at, typeCAA)
		if err != nil {
			return nil, "", err
		}
		if h.RCode != dnsmessage.RCodeSuccess && h.RCode != dnsmessage.RCodeNameError {
			return nil, "", fmt.Errorf("DNS: %s für %s", h.RCode, at)
		}
		var out []CAA
		for _, a := range answers {
			if u, ok := a.Body.(*dnsmessage.UnknownResource); ok && a.Header.Type == typeCAA {
				if c, ok := parseCAA(u.Data); ok {
					out = append(out, c)
				}
			}
		}
		if len(out) > 0 {
			return out, at, nil
		}
		_, at, _ = strings.Cut(at, ".")
	}
	return nil, "", nil
}

// Allowed lists the CAs that may issue; restricted is false when any may.
func Allowed(records []CAA, wildcard bool) (cas []string, restricted bool) {
	tag := "issue"
	if wildcard && slices.ContainsFunc(records, func(c CAA) bool { return c.Tag == "issuewild" }) {
		tag = "issuewild"
	}
	for _, c := range records {
		if c.Tag != tag {
			continue
		}
		restricted = true
		ca, _, _ := strings.Cut(c.Value, ";")
		if ca = strings.ToLower(strings.TrimSpace(ca)); ca != "" && !slices.Contains(cas, ca) {
			cas = append(cas, ca)
		}
	}
	return cas, restricted
}

// DNSSEC states.
const (
	Signed   = "on"
	Unsigned = "off"
	Broken   = "broken" // signed, but validation fails: many cannot reach it
)

// DNSSEC reports whether the zone is signed and valid.
func (r Resolver) DNSSEC(ctx context.Context, zone string) (string, error) {
	h, _, err := r.query(ctx, zone, dnsmessage.TypeSOA)
	if err != nil {
		return "", err
	}
	if h.RCode == dnsmessage.RCodeServerFailure {
		return Broken, nil
	}
	if h.AuthenticData {
		return Signed, nil
	}
	h, answers, err := r.query(ctx, zone, typeDS)
	if err != nil {
		return "", err
	}
	if h.AuthenticData && slices.ContainsFunc(answers, func(a dnsmessage.Resource) bool { return a.Header.Type == typeDS }) {
		return Signed, nil
	}
	return Unsigned, nil
}
