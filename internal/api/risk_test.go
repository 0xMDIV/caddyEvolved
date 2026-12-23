package api

import "testing"

func TestToolRisk(t *testing.T) {
	valid := map[string]bool{RiskRead: true, RiskSafeWrite: true, RiskWrite: true, RiskNever: true}
	for _, tl := range mcpTools {
		r := riskOf(tl, map[string]any{})
		if !valid[r] {
			t.Errorf("%s: Risiko %q", tl.Name, r)
		}
		if tl.ReadOnly && r != RiskRead {
			t.Errorf("%s liest nur, Risiko %s", tl.Name, r)
		}
		if !tl.ReadOnly && r == RiskRead {
			t.Errorf("%s ändert, gilt aber als read", tl.Name)
		}
	}
	never := []string{"delete_site", "delete_access_list", "service_action", "activate_build", "rollback_build", "setup_crowdsec", "update_firewall", "update_global_options", "create_site", "set_site_enabled", "update_access_list", "undo_preset", "restore_version"}
	for _, n := range never {
		tl, _ := mcpToolByName(n)
		if riskOf(tl, nil) != RiskNever {
			t.Errorf("%s muss never-autonomous sein", n)
		}
	}
	fw, _ := mcpToolByName("firewall_ip")
	if riskOf(fw, map[string]any{"action": "allow"}) != RiskNever || riskOf(fw, map[string]any{"action": "unblock"}) != RiskNever || riskOf(fw, map[string]any{"action": "block"}) != RiskWrite {
		t.Error("firewall_ip: allow = never, block = write")
	}
	ban, _ := mcpToolByName("ban_ip")
	if riskOf(ban, map[string]any{"hours": 24.0}) != RiskSafeWrite || riskOf(ban, map[string]any{"hours": 25.0}) != RiskWrite || riskOf(ban, map[string]any{}) != RiskWrite {
		t.Error("ban_ip: ≤ 24 h safe-write, sonst write")
	}
	for _, n := range []string{"update_site", "apply_preset", "purge_cloudflare_cache"} {
		tl, _ := mcpToolByName(n)
		if riskOf(tl, nil) != RiskWrite {
			t.Errorf("%s: write erwartet, %s", n, riskOf(tl, nil))
		}
	}
}
