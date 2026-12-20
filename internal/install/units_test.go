package install

import (
	"strings"
	"testing"
)

// The daemon runs caddy validate/reload itself; without the env file a DNS
// module sees an empty {env.CF_API_TOKEN} and the reload fails.
func TestDaemonUnitLoadsEnvFile(t *testing.T) {
	body, err := renderUnit("d", daemonUnitTmpl, unitData{DaemonBin: "/usr/local/bin/caddyevolved", EnvFile: "/etc/caddyevolved/env"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(body, "\nEnvironmentFile=-/etc/caddyevolved/env\n") {
		t.Errorf("EnvironmentFile fehlt:\n%s", body)
	}
}
