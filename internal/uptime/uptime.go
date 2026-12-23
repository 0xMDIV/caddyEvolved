// Package uptime keeps how long each backend was reachable (I5): seconds up
// and down per hour for 90 days, and the incidents.
package uptime

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"
)

const (
	keep         = 90 * 24 * time.Hour
	maxIncidents = 200 // per site
)

// Incident is one outage; End is zero while it lasts.
type Incident struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end,omitzero"`
	Error string    `json:"error,omitempty"`
}

type site struct {
	// Hours maps the unix hour to seconds up and down.
	Hours     map[int64][2]int `json:"hours"`
	Incidents []Incident       `json:"incidents"`
	// Last is the newest observation.
	Last time.Time `json:"last,omitzero"`
	Down bool      `json:"down,omitempty"`
}

// Store is the history file.
type Store struct {
	mu    sync.Mutex
	path  string
	sites map[string]*site
	saved time.Time
}

// Open loads path; a missing file is an empty history.
func Open(path string) *Store {
	s := &Store{path: path, sites: map[string]*site{}, saved: time.Now()}
	if data, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(data, &s.sites)
	}
	for _, x := range s.sites {
		if x.Hours == nil {
			x.Hours = map[int64][2]int{}
		}
	}
	return s
}

// Observe notes a state at now. Longer gaps than maxGap are not counted:
// nobody looked then. An outage that began before the gap goes on if the
// site is still down.
func (s *Store) Observe(id string, down bool, reason string, now time.Time, maxGap time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	x := s.sites[id]
	if x == nil {
		x = &site{Hours: map[int64][2]int{}}
		s.sites[id] = x
	}
	if gap := now.Sub(x.Last); gap > 0 && gap <= maxGap {
		h := x.Hours[now.Unix()/3600]
		i := 0
		if x.Down {
			i = 1
		}
		h[i] += int(gap.Round(time.Second) / time.Second)
		x.Hours[now.Unix()/3600] = h
	}
	open := len(x.Incidents) > 0 && x.Incidents[len(x.Incidents)-1].End.IsZero()
	switch {
	case down && !open:
		x.Incidents = append(x.Incidents, Incident{Start: now.UTC().Truncate(time.Second), Error: reason})
	case !down && open:
		x.Incidents[len(x.Incidents)-1].End = now.UTC().Truncate(time.Second)
	}
	changed := x.Down != down || down != open
	x.Last, x.Down = now, down
	if len(x.Incidents) > maxIncidents {
		x.Incidents = slices.Delete(x.Incidents, 0, len(x.Incidents)-maxIncidents)
	}
	if changed || now.Sub(s.saved) > 5*time.Minute {
		s.save(now)
	}
}

// Pause is an observation that counts for nothing, e.g. in maintenance; an
// open incident ends.
func (s *Store) Pause(id string, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if x := s.sites[id]; x != nil && !x.Last.IsZero() {
		if n := len(x.Incidents); n > 0 && x.Incidents[n-1].End.IsZero() {
			x.Incidents[n-1].End = now.UTC().Truncate(time.Second)
		}
		x.Last, x.Down = time.Time{}, false
	}
}

func (s *Store) save(now time.Time) {
	s.saved = now
	oldest := now.Add(-keep).Unix() / 3600
	for id, x := range s.sites {
		for h := range x.Hours {
			if h < oldest {
				delete(x.Hours, h)
			}
		}
		x.Incidents = slices.DeleteFunc(x.Incidents, func(i Incident) bool { return !i.End.IsZero() && now.Sub(i.End) > keep })
		if len(x.Hours) == 0 && len(x.Incidents) == 0 && now.Sub(x.Last) > keep {
			delete(s.sites, id)
		}
	}
	data, err := json.Marshal(s.sites)
	if err != nil || os.MkdirAll(filepath.Dir(s.path), 0o755) != nil {
		return
	}
	if os.WriteFile(s.path+".tmp", data, 0o644) == nil {
		_ = os.Rename(s.path+".tmp", s.path)
	}
}

// Save writes the history, e.g. at shutdown.
func (s *Store) Save() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.save(time.Now())
}

// Report is what a page shows of one site. Percentages are nil without data.
type Report struct {
	Known     bool       `json:"known"`
	Down      bool       `json:"down"`
	Day       *float64   `json:"day"`
	Week      *float64   `json:"week"`
	Quarter   *float64   `json:"quarter"`
	Days      []*float64 `json:"days"` // the last 90 days, oldest first
	Incidents []Incident `json:"incidents"`
}

func percent(up, down int) *float64 {
	if up+down == 0 {
		return nil
	}
	p := 100 * float64(up) / float64(up+down)
	return &p
}

// Get reports a site as of now.
func (s *Store) Get(id string, now time.Time) Report {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := Report{Days: make([]*float64, 90), Incidents: []Incident{}}
	x := s.sites[id]
	if x == nil {
		return r
	}
	r.Known, r.Down = now.Sub(x.Last) < 10*time.Minute, x.Down
	hour := now.Unix() / 3600
	sum := func(hours int64) *float64 {
		up, down := 0, 0
		for h, v := range x.Hours {
			if h > hour-hours && h <= hour {
				up, down = up+v[0], down+v[1]
			}
		}
		return percent(up, down)
	}
	r.Day, r.Week, r.Quarter = sum(24), sum(7*24), sum(90*24)
	var days [90][2]int
	for h, v := range x.Hours {
		if i := 89 - (hour-h)/24; i >= 0 && i < 90 {
			days[i][0] += v[0]
			days[i][1] += v[1]
		}
	}
	for i, d := range days {
		r.Days[i] = percent(d[0], d[1])
	}
	r.Incidents = slices.Clone(x.Incidents)
	slices.Reverse(r.Incidents)
	if r.Incidents == nil {
		r.Incidents = []Incident{}
	}
	return r
}
