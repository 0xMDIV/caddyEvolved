package uptime

import (
	"path/filepath"
	"testing"
	"time"
)

// Acceptance I5: a stopped backend is an incident with start and end.
func TestUptime(t *testing.T) {
	path := filepath.Join(t.TempDir(), "u.json")
	s := Open(path)
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	step := func(down bool, n int) {
		for range n {
			now = now.Add(20 * time.Second)
			s.Observe("a", down, "weg", now, time.Minute)
		}
	}
	step(false, 91) // the first only starts the clock: 30 min up
	step(true, 31)
	started := now.Add(-30 * 20 * time.Second)
	step(false, 59)
	s = Open(path) // the change was saved
	r := s.Get("a", now)
	if len(r.Incidents) != 1 || !r.Incidents[0].Start.Equal(started) || r.Incidents[0].End.Sub(r.Incidents[0].Start) != 31*20*time.Second || r.Incidents[0].Error != "weg" {
		t.Fatalf("%+v", r.Incidents)
	}
	if r.Down || r.Day == nil || *r.Day > 90 || *r.Day < 70 || r.Days[0] != nil || r.Days[89] == nil {
		t.Errorf("%+v", r)
	}
	// A gap counts for nothing, a restart in an outage does not split it.
	step(true, 2)
	before := *s.Get("a", now).Quarter
	now = now.Add(5 * time.Hour)
	s.Observe("a", true, "weg", now, time.Minute)
	if got := s.Get("a", now); *got.Quarter != before || len(got.Incidents) != 2 || !got.Incidents[0].End.IsZero() || !got.Down {
		t.Errorf("%+v", got)
	}
	s.Pause("a", now)
	if got := s.Get("a", now); got.Incidents[0].End.IsZero() || got.Known {
		t.Errorf("Pause: %+v", got)
	}
	now = now.Add(100 * 24 * time.Hour)
	step(false, 2)
	s.Save()
	if got := s.Get("a", now); len(got.Incidents) != 0 || *got.Quarter != 100 {
		t.Errorf("alt: %+v", got)
	}
}
