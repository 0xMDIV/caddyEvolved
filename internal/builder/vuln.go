package builder

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/version"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// VulnModule is the scanner of the Go project; it asks vuln.go.dev for the
// modules in the binary.
var VulnModule = "golang.org/x/vuln/cmd/govulncheck@latest"

// Results of the check.
const (
	VulnNone   = "ok"
	VulnFound  = "found"
	VulnFailed = "failed" // not checked, see VulnError
)

// Vuln is a known vulnerability of a module in the binary.
type Vuln struct {
	ID      string   `json:"id"` // GO-2026-1234
	CVEs    []string `json:"cves,omitempty"`
	Summary string   `json:"summary"`
	Module  string   `json:"module"`
	Version string   `json:"version"`
	Fixed   string   `json:"fixed,omitempty"` // "" = no fix yet
	// InBinary: the vulnerable functions are compiled in. Otherwise only
	// other parts of the module are used.
	InBinary bool `json:"inBinary"`
}

// parseVulns reads govulncheck's JSON stream.
func parseVulns(r io.Reader) ([]Vuln, error) {
	type osv struct {
		ID      string   `json:"id"`
		Aliases []string `json:"aliases"`
		Summary string   `json:"summary"`
	}
	type finding struct {
		OSV   string `json:"osv"`
		Fixed string `json:"fixed_version"`
		Trace []struct {
			Module   string `json:"module"`
			Version  string `json:"version"`
			Function string `json:"function"`
		} `json:"trace"`
	}
	known := map[string]osv{}
	found := map[string]*Vuln{}
	complete := false
	dec := json.NewDecoder(r)
	for {
		var m struct {
			Config  *struct{} `json:"config"`
			OSV     *osv      `json:"osv"`
			Finding *finding  `json:"finding"`
		}
		err := dec.Decode(&m)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("govulncheck: %w", err)
		}
		complete = complete || m.Config != nil
		if m.OSV != nil {
			known[m.OSV.ID] = *m.OSV
		}
		if f := m.Finding; f != nil && len(f.Trace) > 0 {
			t := f.Trace[0]
			key := f.OSV + " " + t.Module
			v := found[key]
			if v == nil {
				v = &Vuln{ID: f.OSV, Module: t.Module, Version: t.Version, Fixed: f.Fixed}
				found[key] = v
			}
			v.InBinary = v.InBinary || t.Function != ""
		}
	}
	if !complete {
		return nil, errors.New("govulncheck: leere Antwort")
	}
	out := make([]Vuln, 0, len(found))
	for _, v := range found {
		o := known[v.ID]
		v.Summary = o.Summary
		for _, a := range o.Aliases {
			if strings.HasPrefix(a, "CVE-") {
				v.CVEs = append(v.CVEs, a)
			}
		}
		out = append(out, *v)
	}
	slices.SortFunc(out, func(a, b Vuln) int {
		if a.InBinary != b.InBinary {
			if a.InBinary {
				return -1
			}
			return 1
		}
		return cmp.Or(strings.Compare(a.Module, b.Module), strings.Compare(a.ID, b.ID))
	})
	return out, nil
}

func (m *Manager) vulnBin() string { return filepath.Join(m.toolBin(), "govulncheck") }

// checkVulns scans the binary. A failed check never fails the build: the
// database may be unreachable.
func (m *Manager) checkVulns(ctx context.Context, bin string, log func(string)) ([]Vuln, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	if _, err := os.Stat(m.vulnBin()); err != nil {
		log("govulncheck fehlt – go install " + VulnModule)
		cmd := exec.CommandContext(ctx, m.goBin(), "install", VulnModule)
		cmd.Env = append(m.buildEnv(), "GOBIN="+m.toolBin())
		if err := m.stream(cmd, log); err != nil {
			return nil, fmt.Errorf("govulncheck installieren: %w", err)
		}
	}
	cmd := exec.CommandContext(ctx, m.vulnBin(), "-mode=binary", "-format=json", bin)
	cmd.Env = m.buildEnv()
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("govulncheck: %w: %s", err, tail(errOut.String(), 500))
	}
	return parseVulns(&out)
}

// recordVulns runs the check and stores it with the build.
func (m *Manager) recordVulns(ctx context.Context, id, bin string, log func(string)) {
	log("Bekannte Schwachstellen prüfen (vuln.go.dev)")
	vulns, err := m.checkVulns(ctx, bin, log)
	state, msg := VulnNone, ""
	switch {
	case err != nil:
		state, msg = VulnFailed, err.Error()
		log("Nicht geprüft: " + msg)
	case len(vulns) > 0:
		state = VulnFound
		for _, v := range vulns {
			fix := "noch keine Korrektur"
			if v.Fixed != "" {
				fix = "behoben in " + v.Fixed
			}
			log(fmt.Sprintf("  %s %s %s@%s: %s (%s)", v.ID, strings.Join(v.CVEs, " "), v.Module, v.Version, v.Summary, fix))
		}
	default:
		log("Keine bekannten Schwachstellen")
	}
	m.update(id, func(b *Build) { b.VulnCheck, b.VulnError, b.Vulns = state, msg, vulns })
}

// goHasVuln: the newest check found a hole in Go itself that a newer Go
// fixes, so the toolchain must not stay as it is.
func (m *Manager) goHasVuln(installed string) bool {
	for _, b := range m.List() { // newest first
		if b.VulnCheck != VulnNone && b.VulnCheck != VulnFound {
			continue
		}
		return slices.ContainsFunc(b.Vulns, func(v Vuln) bool {
			return v.Module == "stdlib" && v.Fixed != "" && version.Compare(installed, "go"+strings.TrimPrefix(v.Fixed, "v")) < 0
		})
	}
	return false
}
