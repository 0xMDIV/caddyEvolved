package daystats

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var berlin, _ = time.LoadLocation("Europe/Berlin")

func logLine(ts time.Time, host, uri string, status int, dur float64, block string) string {
	extra := ""
	if block != "" {
		extra = fmt.Sprintf(`,"cev_block":%q`, block)
	}
	return fmt.Sprintf(`{"level":"info","ts":%f,"msg":"handled request","request":{"remote_ip":"203.0.113.7","client_ip":"203.0.113.7","proto":"HTTP/2.0","method":"GET","host":"%s","uri":"%s","headers":{"User-Agent":["curl/8"]}},"bytes_read":0,"duration":%f,"size":100,"status":%d%s}`+"\n",
		float64(ts.UnixNano())/1e9, host, uri, dur, status, extra)
}

func newStore(t *testing.T, dir string) *Store {
	t.Helper()
	s, err := Open(Config{Dir: dir, Location: berlin, Country: func(ip string) string { return "DE" }})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// Day boundaries follow the configured zone: 23:30 UTC on 19.12. is
// already the 20th in Berlin.
func TestDayBoundaryAndTotals(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "access.log")
	d0 := time.Date(2026, 12, 19, 23, 30, 0, 0, time.UTC)
	var b strings.Builder
	b.WriteString(logLine(d0.Add(-2*time.Hour), "a.example.com", "/x", 200, 0.1, ""))
	b.WriteString(logLine(d0, "a.example.com", "/x", 200, 0.3, ""))
	b.WriteString(logLine(d0.Add(time.Minute), "a.example.com", "/.env", 404, 0.01, "geschuetzt"))
	os.WriteFile(log, []byte(b.String()), 0o644)
	s := newStore(t, filepath.Join(dir, "stats"))
	if err := s.CatchUp(log); err != nil {
		t.Fatal(err)
	}
	r := s.Query(time.Date(2026, 12, 19, 0, 0, 0, 0, berlin), time.Date(2026, 12, 20, 0, 0, 0, 0, berlin), nil)
	if len(r.Days) != 2 || r.Days[0].Date != "2026-12-19" || r.Days[0].Requests != 1 || r.Days[1].Requests != 2 {
		t.Fatalf("Tage: %+v", r.Days)
	}
	if r.Totals.Requests != 3 || r.Totals.Blocks["protected-path"] != 1 || r.Totals.Tags["blocked"] != 1 {
		t.Errorf("Summen: %+v", r.Totals)
	}
	if r.Totals.Top["countries"]["DE"] != 3 || r.Totals.Top["paths"]["/x"] != 2 {
		t.Errorf("Top: %+v", r.Totals.Top)
	}
}

// Restart and rotation must neither lose nor double-count.
func TestRestartAndRotationCountOnce(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "access.log")
	stats := filepath.Join(dir, "stats")
	day := time.Date(2026, 12, 20, 10, 0, 0, 0, berlin)
	write := func(path string, from, n int) {
		var b strings.Builder
		for i := from; i < from+n; i++ {
			b.WriteString(logLine(day.Add(time.Duration(i)*time.Second), "a.example.com", "/", 200, 0.01, ""))
		}
		f, _ := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
		f.WriteString(b.String())
		f.Close()
	}
	count := func(s *Store) int64 {
		return s.Query(day, day, nil).Totals.Requests
	}
	write(log, 0, 10)
	s := newStore(t, stats)
	s.CatchUp(log)
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	if n := count(s); n != 10 {
		t.Fatalf("erster Lauf %d", n)
	}
	// Restart: same lines again plus new ones.
	write(log, 10, 5)
	s2 := newStore(t, stats)
	s2.CatchUp(log)
	if n := count(s2); n != 15 {
		t.Fatalf("nach Neustart %d, erwartet 15", n)
	}
	s2.Flush()
	// Rotation: the old file is gzipped away, a new one starts.
	data, _ := os.ReadFile(log)
	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	w.Write(data)
	w.Close()
	os.WriteFile(filepath.Join(dir, "access-2026-12-20T10-00-20.000.log.gz"), gz.Bytes(), 0o644)
	os.Remove(log)
	write(log, 15, 3)
	s3 := newStore(t, stats)
	s3.CatchUp(log)
	if n := count(s3); n != 18 {
		t.Fatalf("nach Rotation %d, erwartet 18", n)
	}
	// Live entries via Add are deduplicated the same way.
	s3.AddLine([]byte(logLine(day.Add(17*time.Second), "a.example.com", "/", 200, 0.01, "")))
	s3.AddLine([]byte(logLine(day.Add(18*time.Second), "a.example.com", "/", 200, 0.01, "")))
	if n := count(s3); n != 19 {
		t.Fatalf("live %d, erwartet 19", n)
	}
}

func TestRetentionDeletesOldDays(t *testing.T) {
	dir := t.TempDir()
	stats := filepath.Join(dir, "stats")
	s := newStore(t, stats)
	s.SetRetention(30)
	now := time.Now().In(berlin)
	s.AddLine([]byte(logLine(now.AddDate(0, 0, -40), "a.example.com", "/", 200, 0.01, "")))
	s.AddLine([]byte(logLine(now.AddDate(0, 0, -5), "a.example.com", "/", 200, 0.01, "")))
	s.Flush()
	if _, err := os.Stat(filepath.Join(stats, now.AddDate(0, 0, -40).Format("2006-01-02")+".json")); !os.IsNotExist(err) {
		t.Errorf("Tag vor 40 Tagen nicht gelöscht: %v", err)
	}
	if _, err := os.Stat(filepath.Join(stats, now.AddDate(0, 0, -5).Format("2006-01-02")+".json")); err != nil {
		t.Errorf("Tag vor 5 Tagen fehlt: %v", err)
	}
}

// Days before the first stored day are "no data", not zero.
func TestMissingDaysAreMarked(t *testing.T) {
	dir := t.TempDir()
	s := newStore(t, filepath.Join(dir, "stats"))
	d := time.Date(2026, 12, 18, 12, 0, 0, 0, berlin)
	s.AddLine([]byte(logLine(d, "a.example.com", "/", 200, 0.01, "")))
	r := s.Query(d.AddDate(0, 0, -2), d.AddDate(0, 0, 1), nil)
	if len(r.Days) != 4 {
		t.Fatalf("Tage %d", len(r.Days))
	}
	if !r.Days[0].NoData || !r.Days[1].NoData || r.Days[2].NoData || r.Days[3].NoData {
		t.Errorf("NoData falsch: %+v", r.Days)
	}
}

func TestOldAddressesAreShortened(t *testing.T) {
	dir := t.TempDir()
	stats := filepath.Join(dir, "stats")
	s := newStore(t, stats)
	now := time.Now().In(berlin)
	old, recent := now.AddDate(0, 0, -20), now.AddDate(0, 0, -3)
	s.AddLine([]byte(logLine(old, "a.example.com", "/", 200, 0.01, "")))
	s.AddLine([]byte(logLine(recent, "a.example.com", "/", 200, 0.01, "")))
	s.Flush()
	if err := s.SetAnonDays(14); err != nil {
		t.Fatal(err)
	}
	s.Flush()
	read := func(at time.Time) string {
		b, _ := os.ReadFile(filepath.Join(stats, at.Format("2006-01-02")+".json"))
		return string(b)
	}
	if !strings.Contains(read(old), "/24") {
		t.Errorf("alter Tag nicht gekürzt: %s", read(old))
	}
	var d day
	readJSON(filepath.Join(stats, recent.Format("2006-01-02")+".json"), &d)
	for ip := range d.Hosts["a.example.com"].Top["ips"] {
		if strings.Contains(ip, "/") {
			t.Errorf("junger Tag gekürzt: %s", ip)
		}
	}
	// Settings survive a retention change and a restart.
	s.SetRetention(100)
	if s2 := newStore(t, stats); s2.AnonDays() != 14 || s2.Retention() != 100 {
		t.Errorf("%d %d", s2.AnonDays(), s2.Retention())
	}
}

func TestShortIP(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.7": "203.0.113.0/24", "::ffff:203.0.113.7": "203.0.113.0/24",
		"2001:db8:932e:f900::5": "2001:db8:932e::/48", "203.0.113.0/24": "203.0.113.0/24", "": "",
	} {
		if got := shortIP(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}
