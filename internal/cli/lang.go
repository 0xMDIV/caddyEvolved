package cli

import (
	"io"
	"os"
	"strings"

	"caddyevolved/i18n"
)

// terminalLanguage follows CADDYEVOLVED_LANG, then the usual locale
// variables; without a known language it is English.
func terminalLanguage() string {
	for _, name := range []string{"CADDYEVOLVED_LANG", "LC_ALL", "LC_MESSAGES", "LANG"} {
		v, _, _ := strings.Cut(os.Getenv(name), ".")
		if v == "" {
			continue
		}
		return i18n.Default.Match(strings.ReplaceAll(v, "_", "-"))
	}
	return i18n.Source
}

// RunLocalized is Run in the language of the terminal. Commands whose
// output is data (API answers, logs) print it as it is.
func RunLocalized(args []string, stdout, stderr io.Writer) int {
	lang := terminalLanguage()
	out := i18n.TerminalWriter(lang, stdout)
	if len(args) > 0 && (args[0] == "do" || args[0] == "logs") {
		out = stdout
	}
	return Run(args, out, i18n.TerminalWriter(lang, stderr))
}
