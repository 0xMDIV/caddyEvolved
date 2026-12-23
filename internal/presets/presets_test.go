package presets

import (
	"encoding/json"
	"errors"
	"testing"

	"caddyevolved/internal/sites"
)

func mk(id, global, site string, includes ...string) ConfigPreset {
	p := ConfigPreset{Version: 1, ID: id, Name: id, Description: "d", Level: LevelSafe, Includes: includes}
	if global != "" {
		p.Global = json.RawMessage(global)
	}
	if site != "" {
		p.Site = json.RawMessage(site)
	}
	return p
}

func TestMergePatch(t *testing.T) {
	var doc, p any
	json.Unmarshal([]byte(`{"a":1,"b":{"c":2,"d":3},"e":[1,2]}`), &doc)
	json.Unmarshal([]byte(`{"b":{"c":null,"x":9},"e":[3],"f":"n"}`), &p)
	out, _ := json.Marshal(MergePatch(doc, p))
	if string(out) != `{"a":1,"b":{"d":3,"x":9},"e":[3],"f":"n"}` {
		t.Errorf("MergePatch = %s", out)
	}
}

func TestApplyToChosenSites(t *testing.T) {
	list := []sites.Site{
		{ID: "a", Domains: []string{"a.example.com"}, Mode: "proxy", Upstreams: []string{"127.0.0.1:1"}, TLS: "auto", Enabled: true},
		{ID: "b", Domains: []string{"b.example.com"}, Mode: "proxy", Upstreams: []string{"127.0.0.1:2"}, TLS: "auto", Enabled: true},
	}
	p := mk("t", `{"firewall":{"drop":true}}`, `{"waf":{"enabled":true,"mode":"detect"},"compress":true}`)
	res, err := Apply(nil, p, sites.Global{}, list, []string{"b"})
	if err != nil {
		t.Fatal(err)
	}
	if !res.GlobalChanged || !res.Global.Firewall.Drop {
		t.Error("global nicht angewendet")
	}
	if len(res.ChangedSites) != 1 || res.ChangedSites[0] != "b" || res.Sites[1].WAF == nil || !res.Sites[1].Compress || res.Sites[0].WAF != nil {
		t.Errorf("Sites: %v %+v", res.ChangedSites, res.Sites)
	}
	// Applying again changes nothing.
	again, _ := Apply(nil, p, res.Global, res.Sites, []string{"b"})
	if again.GlobalChanged || len(again.ChangedSites) != 0 {
		t.Errorf("zweites Anwenden ändert: %+v", again.ChangedSites)
	}
	if _, err := Apply(nil, p, sites.Global{}, list, []string{"x"}); err == nil {
		t.Error("unbekannte Site ohne Fehler")
	}
}

func TestUnknownFieldIsRefused(t *testing.T) {
	_, err := Apply(nil, mk("t", "", `{"securityHeadersFromTheFuture":"strict"}`), sites.Global{}, []sites.Site{{ID: "a"}}, nil)
	if !errors.Is(err, ErrUnknownField) {
		t.Errorf("err = %v", err)
	}
}

func TestIncludesInOrderAndCycles(t *testing.T) {
	all := []ConfigPreset{
		mk("one", `{"firewall":{"drop":true}}`, ""),
		mk("two", `{"firewall":{"drop":false,"enabled":true}}`, ""),
		mk("all", "", "", "one", "two"),
		mk("loop-a", "", "", "loop-b"),
		mk("loop-b", "", "", "loop-a"),
	}
	res, err := Apply(all, all[2], sites.Global{}, nil, nil)
	if err != nil || res.Global.Firewall.Drop || !res.Global.Firewall.Enabled {
		t.Errorf("includes: %v %+v", err, res.Global.Firewall)
	}
	if _, err := Apply(all, all[3], sites.Global{}, nil, nil); err == nil {
		t.Error("Zyklus ohne Fehler")
	}
}

func TestShippedPresetsLoad(t *testing.T) {
	list, errs := Load("")
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	for _, p := range list {
		// Every shipped preset must apply to an empty setup and a site.
		site := sites.Site{ID: "s", Domains: []string{"s.example.com"}, Mode: "proxy", Upstreams: []string{"127.0.0.1:1"}, TLS: "auto", Enabled: true}
		if p.WildcardFromSites { // needs to know the DNS provider
			site.TLS, site.DNSProvider = sites.TLSDNS, "cloudflare"
		}
		res, err := Apply(list, p, sites.Global{}, []sites.Site{site}, nil)
		if err != nil {
			t.Errorf("%s: %v", p.ID, err)
			continue
		}
		for _, s := range res.Sites {
			s.Normalize()
			if err := s.Validate(); err != nil {
				t.Errorf("%s: Site ungültig: %v", p.ID, err)
			}
			if p.WAFProfile != "" && (s.WAF == nil || s.WAF.Profile != p.WAFProfile || !s.WAF.Enabled) {
				t.Errorf("%s: WAF-Profil nicht gesetzt: %+v", p.ID, s.WAF)
			}
		}
		if p.WildcardFromSites && (len(res.Global.Wildcards) != 1 || res.Global.Wildcards[0].Domain != "example.com") {
			t.Errorf("%s: %+v", p.ID, res.Global.Wildcards)
		}
		if p.Source != "builtin" {
			t.Errorf("%s: Quelle %q", p.ID, p.Source)
		}
	}
}

func TestValidate(t *testing.T) {
	for _, bad := range []ConfigPreset{
		{Version: 1, ID: "Bad_ID", Name: "n", Description: "d", Level: LevelSafe, Global: json.RawMessage(`{}`)},
		{Version: 2, ID: "x", Name: "n", Description: "d", Level: LevelSafe, Global: json.RawMessage(`{}`)},
		{Version: 1, ID: "x", Name: "n", Description: "d", Level: "extreme", Global: json.RawMessage(`{}`)},
		{Version: 1, ID: "x", Name: "n", Description: "d", Level: LevelSafe},
		{Version: 1, ID: "x", Name: "n", Description: "d", Level: LevelSafe, Site: json.RawMessage(`[1]`)},
	} {
		if bad.Validate() == nil {
			t.Errorf("gültig: %+v", bad)
		}
	}
}
