package accesslog

// Block reasons written by the generated config (log_append cev_block) or
// guessed from the status. IDs are English kebab-case; the UI translates.
const (
	BlockProtectedPath   = "protected-path"
	BlockTrap            = "trap"
	BlockFirewallIP      = "firewall-ip"
	BlockFirewallCountry = "firewall-country"
	BlockFirewallASN     = "firewall-asn"
	BlockACLIP           = "acl-ip"
	BlockACLCountry      = "acl-country"
	BlockAutoBan         = "autoban"
	BlockRateLimit       = "ratelimit"
	BlockWAF             = "waf"
	BlockScannerUA       = "scanner-user-agent"
	BlockCrowdSec        = "crowdsec"
	BlockAICrawlerUA     = "ai-crawler-user-agent"
	BlockEdgeOnly        = "edge-only"
	BlockCFAccess        = "cf-access"
)

// oldIDs maps the names used before 0.23 to the current ids, so rotated
// logs, stored statistics and old filters keep working.
var oldIDs = map[string]string{
	"geblockt":       TagBlocked,
	"fehler":         TagError,
	"ki-crawler":     TagAI,
	"geschuetzt":     BlockProtectedPath,
	"falle":          BlockTrap,
	"verstoesse":     "repeated-violations",
	"404":            "too-many-not-found",
	"firewall-land":  BlockFirewallCountry,
	"acl-land":       BlockACLCountry,
	"403":            BlockWAF,
	"admin-gesperrt": "admin-path-blocked",
}

// NormalizeID returns the current id for a tag or block reason; unknown
// values pass unchanged.
func NormalizeID(id string) string {
	if n, ok := oldIDs[id]; ok {
		return n
	}
	return id
}
