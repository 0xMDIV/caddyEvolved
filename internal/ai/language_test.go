package ai

import (
	"strings"
	"testing"
)

func TestSystemPromptFollowsLanguage(t *testing.T) {
	e := &Engine{Language: "de", Glossary: []string{"Site", "WAF"}}
	s := e.system("/firewall")
	if !strings.Contains(s, "Answer in German") || !strings.Contains(s, "Keep these technical terms in English: Site, WAF.") {
		t.Errorf("de: %s", s)
	}
	if s := (&Engine{}).system(""); !strings.Contains(s, "Answer in English") || strings.Contains(s, "technical terms") {
		t.Errorf("Standard: %s", s)
	}
}
