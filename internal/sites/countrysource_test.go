package sites

import (
	"strings"
	"testing"
)

func TestCountrySourceRender(t *testing.T) {
	f := Firewall{Enabled: true, AllowCountries: []string{"DE", "AT"}, CountrySource: CountryCDNWithFallback, CountryHeaderProvider: "cloudflare"}
	f.Normalize()
	if p := f.validate(); len(p) != 0 {
		t.Fatal(p)
	}
	o := Options{Global: Global{Firewall: f}, Caps: Caps{Geo: true}, GeoDB: "/var/lib/geo/country.mmdb", ProxyRanges: map[string][]string{"cloudflare": {"173.245.48.0/20"}}}
	out := RenderFirewall(o)
	for _, want := range []string{
		"@cev_fw_geo_cdn {\n\tremote_ip 173.245.48.0/20\n\theader CF-IPCountry *\n}",
		"not header_regexp CF-IPCountry `(?i)^(AT|DE)$`",
		"log_append @cev_fw_geo_cdn cev_country {http.request.header.CF-IPCountry}",
		"\tnot {\n\t\tremote_ip 173.245.48.0/20\n\t\theader CF-IPCountry *\n\t}\n\tnot maxmind_geolocation",
		"allow_countries AT DE",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("%q fehlt:\n%s", want, out)
		}
	}
	if strings.Contains(out, "@cev_fw_geo_unknown") {
		t.Error("Fallback-Modus darf Unbekannte nicht sperren")
	}
	if !f.UsesGeo() {
		t.Error("Fallback braucht die Datenbank")
	}

	f.CountrySource, f.AllowCountries, f.BlockCountries = CountryCDNHeader, nil, []string{"CN"}
	o.Global.Firewall = f
	out = RenderFirewall(o)
	if !strings.Contains(out, "header_regexp CF-IPCountry `(?i)^(CN|XX|T1)$`") || !strings.Contains(out, "@cev_fw_geo_unknown") || strings.Contains(out, "maxmind") {
		t.Errorf("nur Header:\n%s", out)
	}
	if f.UsesGeo() {
		t.Error("nur Header lädt keine Datenbank")
	}

	// Plain MaxMind stays as before.
	f.CountrySource = CountryMaxMind
	f.Normalize()
	o.Global.Firewall = f
	if out := RenderFirewall(o); strings.Contains(out, "CF-IPCountry") || !strings.Contains(out, "deny_countries CN") {
		t.Errorf("MaxMind:\n%s", out)
	}
}

func TestCountrySourceValidate(t *testing.T) {
	for name, f := range map[string]Firewall{
		"Quelle":       {CountrySource: "egal"},
		"Anbieter":     {CountrySource: CountryCDNHeader},
		"eigener Edge": {CountrySource: CountryCDNHeader, CountryHeaderProvider: "custom", CountryHeader: "X-Country"},
		"Header-Name":  {CountrySource: CountryCDNHeader, CountryHeaderProvider: "fastly"},
		"T1 erlauben":  {CountrySource: CountryCDNHeader, CountryHeaderProvider: "cloudflare", AllowCountries: []string{"T1"}},
	} {
		f.Enabled = true
		f.Normalize()
		if len(f.validate()) == 0 {
			t.Errorf("%s: angenommen", name)
		}
	}
	ok := Firewall{Enabled: true, CountrySource: CountryCDNHeader, CountryHeaderProvider: "custom", CountryHeader: "X-Country", CountryHeaderNets: []string{"203.0.113.7"}}
	ok.Normalize()
	if p := ok.validate(); len(p) != 0 {
		t.Error(p)
	}
}
