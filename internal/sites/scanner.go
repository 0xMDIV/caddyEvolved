package sites

import (
	"fmt"
	"strings"
)

type ScannerPolicy struct {
	Action string   `json:"action"`
	Groups []string `json:"groups"`
	Except []string `json:"except,omitempty"`
}

var scannerGroups = map[string]string{
	"general":   "/phpmyadmin /phpmyadmin/* /pma/* /cgi-bin/* /vendor/phpunit/* /boaform/*",
	"wordpress": "/wp-admin /wp-admin/* /wp-login.php /xmlrpc.php /wp-includes/*",
	"php":       "*.php",
	"java":      "/actuator /actuator/* /manager/html /manager/html/* /jmx-console/* /solr/*",
	"debug":     "/debug /debug/* /server-status /server-status/*",
}

func (p *ScannerPolicy) validate() []string {
	if p == nil {
		return nil
	}
	if p.Action != "report" && p.Action != "block" && p.Action != "ban" {
		return []string{"Invalid scanner action"}
	}
	if len(p.Groups) == 0 || len(p.Groups) > len(scannerGroups) || len(p.Except) > 32 {
		return []string{"Select scanner groups and at most 32 exceptions"}
	}
	for _, g := range p.Groups {
		if scannerGroups[g] == "" {
			return []string{"Unknown scanner group"}
		}
	}
	for _, path := range p.Except {
		if !reWAFPath.MatchString(path) || len(path) > 256 {
			return []string{"Invalid scanner exception"}
		}
	}
	return nil
}
func renderScanner(p *ScannerPolicy) string {
	if p == nil || len(p.validate()) > 0 {
		return ""
	}
	var paths []string
	for _, g := range p.Groups {
		paths = append(paths, scannerGroups[g])
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\t@cev_scanner {\n\t\tpath %s\n\t\tnot path /.well-known/acme-challenge/* %s\n\t}\n", strings.Join(paths, " "), strings.Join(p.Except, " "))
	if p.Action == "report" {
		b.WriteString("\tlog_append @cev_scanner cev_scanner report\n")
	} else {
		reason := "scanner"
		if p.Action == "ban" {
			reason = "trap"
		}
		fmt.Fprintf(&b, "\tlog_append @cev_scanner cev_block %s\n\trespond @cev_scanner 404\n", reason)
	}
	return b.String()
}
