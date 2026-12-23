package accesslog

import "testing"

func TestCrowdSecBlockReason(t *testing.T) {
	base := `{"ts":1760140800,"msg":"handled request","request":{"host":"a.example.com","uri":"/","client_ip":"45.155.205.1","method":"GET","headers":{}},`
	for raw, want := range map[string]string{
		base + `"status":403,"cev_crowdsec":"CAPI"}`:                            "crowdsec",
		base + `"status":403,"cev_crowdsec":null}`:                              "",
		base + `"status":200,"cev_crowdsec":null}`:                              "",
		base + `"status":403,"cev_crowdsec":"cscli","cev_block":"firewall-ip"}`: "firewall-ip",
	} {
		e, ok := Parse([]byte(raw))
		if !ok || e.Block != want {
			t.Errorf("%s: %q, wollen %q", raw, e.Block, want)
		}
	}
}
