package analytics

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func line(ts time.Time, host, uri string, status int, dur float64) string {
	return fmt.Sprintf(`{"level":"info","ts":%f,"logger":"http.log.access.log0","msg":"handled request","request":{"remote_ip":"10.0.0.7","client_ip":"10.0.0.7","proto":"HTTP/2.0","method":"GET","host":"%s","uri":"%s","headers":{"User-Agent":["curl/8"],"Referer":["https://ref.example/x"]}},"bytes_read":0,"duration":%f,"size":512,"status":%d}`+"\n",
		float64(ts.UnixNano())/1e9, host, uri, dur, status)
}

func TestIngestAndQuery(t *testing.T) {
	s := New(filepath.Join(t.TempDir(), "a.json"))
	now := time.Now()
	s.Ingest([]byte(line(now, "app.example.com:443", "/a?x=1", 200, 0.012)))
	s.Ingest([]byte(line(now, "app.example.com", "/a", 403, 0.001)))
	s.Ingest([]byte(line(now, "other.lan", "/b", 502, 0.3)))
	s.Ingest([]byte(`{"level":"info","msg":"started background certificate maintenance"}`))

	rep := s.Query(time.Hour, nil)
	if rep.Totals.Requests != 3 || rep.Totals.S5xx != 1 || rep.Totals.Blocked != 1 {
		t.Fatalf("totals = %+v", rep.Totals.Bucket)
	}
	if rep.Step != "1m" || len(rep.Series) < 60 {
		t.Errorf("step %s, %d Punkte", rep.Step, len(rep.Series))
	}
	app := s.Query(time.Hour, []string{"app.example.com"})
	if app.Totals.Requests != 2 {
		t.Errorf("Filter nach Host: %d", app.Totals.Requests)
	}
	if got := app.Top["paths"]; len(got) != 1 || got[0].Key != "/a" || got[0].Count != 2 {
		t.Errorf("Top-Pfade (Query-String muss weg): %+v", got)
	}
	if got := app.Top["referers"]; len(got) != 1 || got[0].Key != "ref.example" {
		t.Errorf("Referer: %+v", got)
	}
	if long := s.Query(7*24*time.Hour, nil); long.Step != "1h" || long.Totals.Requests != 3 {
		t.Errorf("Stundenreihe: %s %d", long.Step, long.Totals.Requests)
	}
	if r := s.Recent(10, nil); len(r) != 3 || r[0].Host != "other.lan" {
		t.Errorf("recent: %+v", r)
	}
}

func TestFollowResumesAndSurvivesRoll(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "access.log")
	snap := filepath.Join(dir, "a.json")
	os.WriteFile(log, []byte(line(time.Now(), "a.lan", "/", 200, 0.01)), 0o644)

	run := func(s *Store, d time.Duration) {
		ctx, cancel := context.WithTimeout(context.Background(), d)
		defer cancel()
		s.Follow(ctx, log)
	}
	s := New(snap)
	run(s, 1500*time.Millisecond)
	if n := s.Query(time.Hour, nil).Totals.Requests; n != 1 {
		t.Fatalf("erster Lauf: %d", n)
	}
	// A restart must not count the same lines twice.
	s2 := New(snap)
	f, _ := os.OpenFile(log, os.O_APPEND|os.O_WRONLY, 0o644)
	f.WriteString(line(time.Now(), "a.lan", "/2", 200, 0.01))
	f.Close()
	run(s2, 1500*time.Millisecond)
	if n := s2.Query(time.Hour, nil).Totals.Requests; n != 2 {
		t.Fatalf("nach Neustart: %d (erwartet 2)", n)
	}
	// Roll: the old file is renamed, a new one appears under the same name.
	os.Rename(log, log+".1")
	os.WriteFile(log, []byte(line(time.Now(), "a.lan", "/3", 200, 0.01)), 0o644)
	s3 := New(snap)
	run(s3, 1500*time.Millisecond)
	if n := s3.Query(time.Hour, nil).Totals.Requests; n != 3 {
		t.Fatalf("nach Rotation: %d (erwartet 3)", n)
	}
}

// TestTrafficAndTags: bytes in and out per site, tag counts in the top lists.
func TestTrafficAndTags(t *testing.T) {
	s := New(filepath.Join(t.TempDir(), "a.json"))
	now := time.Now().UTC()
	big := strings.Replace(line(now, "big.example.com", "/upload", 200, 0.01), `"bytes_read":0`, `"bytes_read":4096`, 1)
	s.Ingest([]byte(big))
	s.Ingest([]byte(line(now, "big.example.com", "/announce?info_hash=x", 200, 0.01)))
	s.Ingest([]byte(line(now, "small.example.com", "/", 200, 0.01)))
	r := s.Query(time.Hour, nil)
	if len(r.Traffic) != 2 || r.Traffic[0].Host != "big.example.com" || r.Traffic[0].BytesIn != 4096 || r.Traffic[0].BytesOut != 1024 {
		t.Fatalf("traffic: %+v", r.Traffic)
	}
	if r.Totals.BytesIn != 4096 || r.Totals.Bytes != 1536 {
		t.Fatalf("totals in %d out %d", r.Totals.BytesIn, r.Totals.Bytes)
	}
	if len(r.Top["tags"]) != 1 || r.Top["tags"][0].Key != "torrent" || r.Top["tags"][0].Count != 1 {
		t.Fatalf("tags: %+v", r.Top["tags"])
	}
}

// A websocket logs its whole lifetime as duration; one hour-long
// connection must not turn a 100 ms average into minutes.
func TestLongLivedConnectionsSkipLatency(t *testing.T) {
	s := New(filepath.Join(t.TempDir(), "a.json"))
	now := time.Now()
	for range 10 {
		s.Ingest([]byte(line(now, "vault.example.com", "/api/sync", 200, 0.1)))
	}
	s.Ingest([]byte(line(now, "vault.example.com", "/notifications/hub", 101, 3600)))
	sse := strings.Replace(line(now, "vault.example.com", "/events", 200, 1800), `"User-Agent":["curl/8"]`, `"User-Agent":["curl/8"],"Accept":["text/event-stream"]`, 1)
	s.Ingest([]byte(sse))
	rep := s.Query(time.Hour, nil)
	if rep.Totals.Requests != 12 {
		t.Fatalf("requests = %d", rep.Totals.Requests)
	}
	if rep.Totals.AvgMs < 99 || rep.Totals.AvgMs > 101 {
		t.Errorf("avgMs = %v, erwartet ~100 (durSum %v)", rep.Totals.AvgMs, rep.Totals.DurSum)
	}
	if rep.Totals.P95Ms > 250 {
		t.Errorf("p95Ms = %v", rep.Totals.P95Ms)
	}
	if rep.Totals.Streams != 2 {
		t.Errorf("streams = %d, erwartet 2", rep.Totals.Streams)
	}
}

func TestOldNamesMergeIntoNewIDs(t *testing.T) {
	snap := filepath.Join(t.TempDir(), "a.json")
	h := time.Now().Unix() / 3600
	os.WriteFile(snap, []byte(fmt.Sprintf(`{"tops":{"%d":{"a.example.com":{"blocks":{"geschuetzt":785,"firewall-land":617,"403":4},"tags":{"geblockt":2848,"ki-crawler":3}}}}}`, h)), 0o600)
	s := New(snap)
	now := time.Now()
	g := strings.Replace(line(now, "a.example.com", "/.env", 404, 0.01), `"status":404`, `"status":404,"cev_block":"protected-path"`, 1)
	s.Ingest([]byte(g))
	rep := s.Query(24*time.Hour, nil)
	got := map[string]int64{}
	for _, e := range rep.Top["blocks"] {
		got[e.Key] = e.Count
	}
	if got["protected-path"] != 786 || got["firewall-country"] != 617 || got["waf"] != 4 || got["geschuetzt"] != 0 {
		t.Errorf("blocks = %v", got)
	}
	tags := map[string]int64{}
	for _, e := range rep.Top["tags"] {
		tags[e.Key] = e.Count
	}
	if tags["blocked"] != 2849 || tags["ai-crawler"] != 3 || tags["geblockt"] != 0 {
		t.Errorf("tags = %v", tags)
	}
	if BlockReason("", 403) != "waf" {
		t.Errorf("BlockReason 403 = %q", BlockReason("", 403))
	}
}
