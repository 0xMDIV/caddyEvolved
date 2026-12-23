package ai

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"caddyevolved/internal/aiaudit"
)

type fakeProvider struct {
	replies []Message
	seen    [][]Message
}

func (f *fakeProvider) Turn(_ context.Context, _ string, _ []ToolDef, h []Message) (Message, error) {
	f.seen = append(f.seen, slices.Clone(h))
	if len(f.replies) == 0 {
		return Message{Role: RoleAssistant, Text: "fertig"}, nil
	}
	r := f.replies[0]
	f.replies = f.replies[1:]
	return r, nil
}

func (f *fakeProvider) Models(context.Context) ([]string, error) { return nil, nil }

type fakeExec struct{ ran []string }

func (f *fakeExec) Tools() []ToolSpec {
	return []ToolSpec{{Name: "list_sites", ReadOnly: true}, {Name: "delete_site"}}
}

func (f *fakeExec) Run(_ context.Context, tool string, _ json.RawMessage) RunResult {
	f.ran = append(f.ran, tool)
	return RunResult{Text: "ok " + tool, Method: "GET", Path: "/api/x", Status: 200}
}

func (f *fakeExec) Describe(string, json.RawMessage) (string, string, error) {
	return "DELETE", "/api/sites/x", nil
}

func call(id, name, args string) ToolCall {
	return ToolCall{ID: id, Name: name, Args: json.RawMessage(args)}
}

func setup(t *testing.T, replies ...Message) (*Engine, *fakeProvider, *fakeExec, *Store, *aiaudit.Log) {
	t.Helper()
	log, err := aiaudit.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p, x := &fakeProvider{replies: replies}, &fakeExec{}
	st := NewStore(t.TempDir(), time.Now().Add(-time.Minute))
	return &Engine{Provider: p, Exec: x, Audit: log, Actor: "session abcd", Model: "test"}, p, x, st, log
}

func kinds(l *aiaudit.Log) []string {
	e, _, _ := l.List(0, 100, "")
	var k []string
	for i := len(e) - 1; i >= 0; i-- {
		k = append(k, e[i].Kind)
	}
	return k
}

// toolMessages returns the tool-result messages of the history.
func toolMessages(c *Chat) []Message {
	var out []Message
	for _, m := range c.History {
		if m.Role == RoleTool {
			out = append(out, m)
		}
	}
	return out
}

func TestReadToolRunsWithoutApproval(t *testing.T) {
	e, _, x, st, _ := setup(t, Message{Role: RoleAssistant, Calls: []ToolCall{call("1", "list_sites", `{}`)}})
	c, _ := st.Create()
	if err := e.Send(context.Background(), c, "zeig sites", "/sites"); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(x.ran, []string{"list_sites"}) {
		t.Fatalf("ran %v", x.ran)
	}
	tm := toolMessages(c)
	if len(tm) != 1 || tm[0].Results[0].Content != "ok list_sites" || c.History[len(c.History)-1].Text != "fertig" {
		t.Fatalf("history %+v", c.History)
	}
}

func TestWriteToolBecomesProposal(t *testing.T) {
	e, p, x, st, log := setup(t, Message{Role: RoleAssistant, Text: "Ich lösche x.", Calls: []ToolCall{call("1", "delete_site", `{"id":"x"}`)}})
	c, _ := st.Create()
	e.Send(context.Background(), c, "lösch x", "")
	if len(x.ran) != 0 || len(c.Proposals) != 1 || c.Proposals[0].State != StatePending || c.Proposals[0].Method != "DELETE" || c.Proposals[0].Summary != "Ich lösche x." {
		t.Fatalf("ran %v proposals %+v", x.ran, c.Proposals)
	}
	if len(p.seen) != 1 {
		t.Fatalf("Schleife lief ohne Freigabe weiter: %d Runden", len(p.seen))
	}
	if !slices.Contains(kinds(log), aiaudit.KindProposal) {
		t.Fatalf("audit %v", kinds(log))
	}
}

func TestApproveRunsAndContinues(t *testing.T) {
	e, _, x, st, log := setup(t, Message{Role: RoleAssistant, Calls: []ToolCall{call("1", "delete_site", `{"id":"x"}`)}})
	c, _ := st.Create()
	e.Send(context.Background(), c, "lösch x", "")
	if err := e.Decide(context.Background(), c, c.Proposals[0].ID, true); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(x.ran, []string{"delete_site"}) || c.Proposals[0].State != StateApproved || c.History[len(c.History)-1].Text != "fertig" {
		t.Fatalf("ran %v state %s last %+v", x.ran, c.Proposals[0].State, c.History[len(c.History)-1])
	}
	k := kinds(log)
	if !slices.Contains(k, aiaudit.KindApproved) || !slices.Contains(k, aiaudit.KindExecuted) {
		t.Fatalf("audit %v", k)
	}
}

func TestRejectSendsErrorResult(t *testing.T) {
	e, _, x, st, _ := setup(t, Message{Role: RoleAssistant, Calls: []ToolCall{call("1", "delete_site", `{"id":"x"}`)}})
	c, _ := st.Create()
	e.Send(context.Background(), c, "lösch x", "")
	e.Decide(context.Background(), c, c.Proposals[0].ID, false)
	tm := toolMessages(c)
	if len(x.ran) != 0 || len(tm) != 1 || !tm[0].Results[0].IsError || tm[0].Results[0].Content != "Vom Nutzer abgelehnt – nicht ausgeführt." {
		t.Fatalf("ran %v tool %+v", x.ran, tm)
	}
}

func TestMixedReadWriteSingleResultMessage(t *testing.T) {
	e, _, x, st, _ := setup(t, Message{Role: RoleAssistant, Calls: []ToolCall{call("a", "list_sites", `{}`), call("b", "delete_site", `{"id":"x"}`)}})
	c, _ := st.Create()
	e.Send(context.Background(), c, "aufräumen", "")
	if !slices.Equal(x.ran, []string{"list_sites"}) || len(toolMessages(c)) != 0 {
		t.Fatalf("vor Freigabe: ran %v tool %d", x.ran, len(toolMessages(c)))
	}
	e.Decide(context.Background(), c, c.Proposals[0].ID, true)
	tm := toolMessages(c)
	if len(tm) != 1 || len(tm[0].Results) != 2 || tm[0].Results[0].ID != "a" || tm[0].Results[1].ID != "b" {
		t.Fatalf("tool messages %+v", tm)
	}
}

func TestDecideTwiceConflict(t *testing.T) {
	e, _, _, st, _ := setup(t, Message{Role: RoleAssistant, Calls: []ToolCall{call("1", "delete_site", `{}`)}})
	c, _ := st.Create()
	e.Send(context.Background(), c, "x", "")
	id := c.Proposals[0].ID
	e.Decide(context.Background(), c, id, true)
	if err := e.Decide(context.Background(), c, id, true); !errors.Is(err, ErrDecided) {
		t.Fatalf("zweites Decide: %v", err)
	}
}

func TestExpiredProposalNotRun(t *testing.T) {
	e, _, x, st, log := setup(t, Message{Role: RoleAssistant, Calls: []ToolCall{call("1", "delete_site", `{}`)}})
	c, _ := st.Create()
	e.Send(context.Background(), c, "x", "")
	st.Save(c)
	later := NewStore(st.dir, time.Now().Add(time.Second)) // daemon restarted
	c2, err := later.Get(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Decide(context.Background(), c2, c2.Proposals[0].ID, true); !errors.Is(err, ErrExpired) {
		t.Fatalf("Decide: %v", err)
	}
	if len(x.ran) != 0 || c2.Proposals[0].State != StateExpired || !slices.Contains(kinds(log), aiaudit.KindExpired) {
		t.Fatalf("ran %v state %s", x.ran, c2.Proposals[0].State)
	}
}

// Nobody watches an agent run: its proposals live for days and across a
// restart, and expired ones are no longer counted as open.
func TestAgentProposalsLiveLonger(t *testing.T) {
	_, _, _, st, _ := setup(t)
	c, _ := st.Create()
	c.Agent = true
	c.Proposals = []Proposal{{ID: "a", State: StatePending, Created: time.Now().Add(-20 * time.Hour)}, {ID: "b", State: StatePending, Created: time.Now().Add(-100 * time.Hour)}}
	st.Save(c)
	later := NewStore(st.dir, time.Now())
	c, _ = later.Get(c.ID)
	if c.expired(c.Proposals[0]) || !c.expired(c.Proposals[1]) || c.Pending() != 1 {
		t.Errorf("a %v b %v offen %d", c.expired(c.Proposals[0]), c.expired(c.Proposals[1]), c.Pending())
	}
	c.Agent = false
	if c.Pending() != 0 {
		t.Error("verfallene Vorschläge gelten als offen")
	}
}

func TestSendAfterExpiryClosesOpenCalls(t *testing.T) {
	e, p, _, st, _ := setup(t, Message{Role: RoleAssistant, Calls: []ToolCall{call("1", "delete_site", `{}`)}})
	c, _ := st.Create()
	e.Send(context.Background(), c, "x", "")
	c.Proposals[0].Created = time.Now().Add(-2 * time.Hour)
	e.Send(context.Background(), c, "neue Frage", "")
	last := p.seen[len(p.seen)-1]
	var sawTool bool
	for _, m := range last {
		if m.Role == RoleTool && m.Results[0].ID == "1" && m.Results[0].IsError {
			sawTool = true
		}
	}
	if !sawTool || c.Proposals[0].State != StateExpired {
		t.Fatalf("offener Aufruf nicht geschlossen: %+v", last)
	}
}

func TestWriteAILogNote(t *testing.T) {
	e, _, _, st, log := setup(t, Message{Role: RoleAssistant, Calls: []ToolCall{call("1", ToolWriteLog, `{"text":"Site x gelöscht, weil ungenutzt"}`)}})
	c, _ := st.Create()
	e.Send(context.Background(), c, "x", "")
	entries, _, _ := log.List(0, 10, c.ID)
	var note string
	for _, en := range entries {
		if en.Kind == aiaudit.KindNote {
			note = en.Text
		}
	}
	if note != "Site x gelöscht, weil ungenutzt" {
		t.Fatalf("note %q", note)
	}
}

func TestUnknownToolIsError(t *testing.T) {
	e, _, x, st, _ := setup(t, Message{Role: RoleAssistant, Calls: []ToolCall{call("1", "rm_rf", `{}`)}})
	c, _ := st.Create()
	e.Send(context.Background(), c, "x", "")
	tm := toolMessages(c)
	if len(x.ran) != 0 || len(tm) != 1 || !tm[0].Results[0].IsError {
		t.Fatalf("unbekanntes Werkzeug: ran %v tool %+v", x.ran, tm)
	}
}

func TestStoreListDelete(t *testing.T) {
	st := NewStore(t.TempDir(), time.Now())
	c, _ := st.Create()
	c.Title = "Hallo"
	st.Save(c)
	l, _ := st.List()
	if len(l) != 1 || l[0].Title != "Hallo" {
		t.Fatalf("list %+v", l)
	}
	if err := st.Delete(c.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Get(c.ID); err == nil {
		t.Fatal("gelöscht, aber noch da")
	}
	if _, err := st.Get("../../etc/passwd"); err == nil {
		t.Fatal("Pfad außerhalb angenommen")
	}
}

type failingExec struct{ fakeExec }

func (f *failingExec) Run(_ context.Context, tool string, _ json.RawMessage) RunResult {
	return RunResult{Text: "HTTP 422: abgelehnt", IsError: true, Method: "POST", Path: "/api/x", Status: 422}
}

func TestApprovedButFailedIsMarked(t *testing.T) {
	e, _, _, st, _ := setup(t, Message{Role: RoleAssistant, Calls: []ToolCall{call("1", "delete_site", `{}`)}})
	e.Exec = &failingExec{}
	c, _ := st.Create()
	e.Send(context.Background(), c, "x", "")
	e.Decide(context.Background(), c, c.Proposals[0].ID, true)
	if p := c.Proposals[0]; p.State != StateApproved || !p.Failed || p.Result != "HTTP 422: abgelehnt" {
		t.Fatalf("proposal %+v", p)
	}
}

func TestNoAuditRefuses(t *testing.T) {
	e, p, _, st, _ := setup(t)
	e.Audit = nil
	c, _ := st.Create()
	if err := e.Send(context.Background(), c, "x", ""); !errors.Is(err, ErrNoAudit) || len(p.seen) != 0 {
		t.Fatalf("ohne Protokoll: %v, Runden %d", err, len(p.seen))
	}
}

func TestApproveAbortsWhenAuditFails(t *testing.T) {
	dir := t.TempDir()
	log, _ := aiaudit.Open(dir)
	e, _, x, st, _ := setup(t, Message{Role: RoleAssistant, Calls: []ToolCall{call("1", "delete_site", `{}`)}})
	e.Audit = log
	c, _ := st.Create()
	e.Send(context.Background(), c, "x", "")
	// The protocol file becomes unwritable.
	os.Remove(filepath.Join(dir, "ai-audit.jsonl"))
	os.Mkdir(filepath.Join(dir, "ai-audit.jsonl"), 0o700)
	if err := e.Decide(context.Background(), c, c.Proposals[0].ID, true); err == nil {
		t.Fatal("Freigabe ohne Protokolleintrag")
	}
	if len(x.ran) != 0 || c.Proposals[0].State != StatePending {
		t.Fatalf("trotzdem ausgeführt: ran %v state %s", x.ran, c.Proposals[0].State)
	}
}

func TestNonObjectArgsRejected(t *testing.T) {
	e, _, x, st, _ := setup(t, Message{Role: RoleAssistant, Calls: []ToolCall{call("1", "delete_site", `"kaputt"`)}})
	c, _ := st.Create()
	e.Send(context.Background(), c, "x", "")
	tm := toolMessages(c)
	if len(c.Proposals) != 0 || len(x.ran) != 0 || len(tm) != 1 || !tm[0].Results[0].IsError {
		t.Fatalf("ungültige Argumente: proposals %d tool %+v", len(c.Proposals), tm)
	}
}

func TestPageContextKeptAfterApproval(t *testing.T) {
	e, p, _, st, _ := setup(t, Message{Role: RoleAssistant, Calls: []ToolCall{call("1", "delete_site", `{}`)}})
	var systems []string
	e.Provider = providerFunc(func(system string, h []Message) (Message, error) {
		systems = append(systems, system)
		return p.Turn(context.Background(), system, nil, h)
	})
	c, _ := st.Create()
	e.Send(context.Background(), c, "x", "/firewall")
	e.Decide(context.Background(), c, c.Proposals[0].ID, true)
	if len(systems) != 2 || !strings.Contains(systems[1], "/firewall") {
		t.Fatalf("Seitenkontext verloren: %q", systems)
	}
}

type providerFunc func(system string, h []Message) (Message, error)

func (f providerFunc) Turn(_ context.Context, system string, _ []ToolDef, h []Message) (Message, error) {
	return f(system, h)
}
func (f providerFunc) Models(context.Context) ([]string, error) { return nil, nil }

func TestUsageAndOnTurn(t *testing.T) {
	turns := 0
	p := providerFunc(func(system string, h []Message) (Message, error) {
		turns++
		return Message{Role: RoleAssistant, Calls: []ToolCall{{ID: "c" + strings.Repeat("x", turns), Name: "list_sites", Args: json.RawMessage(`{}`)}}, Usage: &Usage{In: 600, Out: 100}}, nil
	})
	log, _ := aiaudit.Open(t.TempDir())
	e := &Engine{Provider: p, Exec: &fakeExec{}, Audit: log}
	spent := 0
	e.OnTurn = func(u Usage) error {
		spent += u.Total()
		if spent > 1000 {
			return errors.New("Budget erreicht")
		}
		return nil
	}
	c := &Chat{ID: "u"}
	err := e.Send(context.Background(), c, "los", "")
	if err == nil || err.Error() != "Budget erreicht" || turns != 2 || c.Tokens.Total() != 1400 {
		t.Fatalf("err=%v turns=%d tokens=%+v", err, turns, c.Tokens)
	}
	last := c.Display[len(c.Display)-1]
	if last.Kind != "error" || last.Text != "Budget erreicht" {
		t.Errorf("%+v", last)
	}
}

func TestAutoRunsWithoutProposal(t *testing.T) {
	e, _, x, _, _ := setup(t, Message{Role: RoleAssistant, Calls: []ToolCall{call("1", "delete_site", `{}`)}}, Message{Role: RoleAssistant, Text: "fertig"})
	e.Exec = autoExec{x}
	c := &Chat{ID: "a"}
	if err := e.Send(context.Background(), c, "x", ""); err != nil {
		t.Fatal(err)
	}
	if len(c.Proposals) != 0 || !slices.Equal(x.ran, []string{"delete_site"}) {
		t.Errorf("Auto: %v / %v", c.Proposals, x.ran)
	}
}

type autoExec struct{ *fakeExec }

func (a autoExec) Tools() []ToolSpec {
	return []ToolSpec{{Name: "delete_site", Auto: true}}
}
