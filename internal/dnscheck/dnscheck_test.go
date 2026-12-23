package dnscheck

import (
	"encoding/binary"
	"io"
	"net"
	"slices"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// fakeDNS answers CAA questions from zone and marks "signed" as validated.
func fakeDNS(t *testing.T, caa map[string][]string, signed, broken string) Resolver {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			var size [2]byte
			io.ReadFull(c, size[:])
			buf := make([]byte, binary.BigEndian.Uint16(size[:]))
			io.ReadFull(c, buf)
			var m dnsmessage.Message
			m.Unpack(buf)
			q := m.Questions[0]
			name := strings.TrimSuffix(q.Name.String(), ".")
			m.Response, m.AuthenticData = true, name == signed
			if name == broken {
				m.RCode = dnsmessage.RCodeServerFailure
			}
			if q.Type == typeCAA {
				for _, v := range caa[name] {
					tag, value, _ := strings.Cut(v, " ")
					data := append([]byte{0, byte(len(tag))}, tag+value...)
					m.Answers = append(m.Answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: typeCAA, Class: q.Class}, Body: &dnsmessage.UnknownResource{Type: typeCAA, Data: data}})
				}
			}
			out, _ := m.Pack()
			c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...))
			c.Close()
		}
	}()
	return Resolver{Servers: []string{"127.0.0.1:1", l.Addr().String()}} // the first does not answer
}

func TestCAAClimbsAndParses(t *testing.T) {
	r := fakeDNS(t, map[string][]string{"example.com": {"issue letsencrypt.org; validationmethods=dns-01", "issuewild ;", "iodef mailto:x@example.com"}}, "example.com", "kaputt.example")
	got, at, err := r.CAA(t.Context(), "a.b.example.com")
	if err != nil || at != "example.com" || len(got) != 3 {
		t.Fatal(got, at, err)
	}
	if cas, restricted := Allowed(got, false); !restricted || !slices.Equal(cas, []string{"letsencrypt.org"}) {
		t.Errorf("%v", cas)
	}
	if cas, restricted := Allowed(got, true); !restricted || len(cas) != 0 {
		t.Errorf("Wildcard: %v", cas)
	}
	if got, at, err := r.CAA(t.Context(), "example.org"); err != nil || at != "" || got != nil {
		t.Error(got, at, err)
	}
	for zone, want := range map[string]string{"example.com": Signed, "example.org": Unsigned, "kaputt.example": Broken} {
		if got, err := r.DNSSEC(t.Context(), zone); got != want {
			t.Errorf("%s: %s %v", zone, got, err)
		}
	}
}
