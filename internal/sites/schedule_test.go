package sites

import (
	"strings"
	"testing"
	"time"
)

// Acceptance I4: 18–23 h is closed at 12 and open at 19.
func TestSchedule(t *testing.T) {
	berlin, _ := time.LoadLocation("Europe/Berlin")
	at := func(day, h, m int) time.Time { return time.Date(2026, 12, day, h, m, 0, 0, berlin) } // the 21st is a Monday
	c := &Schedule{Zone: "Europe/Berlin", Windows: []Window{{Days: []int{1, 2, 3, 4, 5}, From: "18:00", To: "23:00"}, {Days: []int{6}, From: "22:00", To: "02:00"}, {Days: []int{7}, From: "20:00", To: "24:00"}}}
	for _, x := range []struct {
		t    time.Time
		open bool
	}{{at(21, 12, 0), false}, {at(21, 18, 0), true}, {at(21, 19, 0), true}, {at(21, 23, 0), false}, {at(26, 21, 59), false}, {at(26, 23, 0), true},
		{at(27, 1, 59), true}, {at(27, 2, 0), false}, {at(27, 23, 59), true}, {at(28, 0, 0), false}, {at(21, 19, 0).UTC(), true}} {
		if got := c.Open(x.t); got != x.open {
			t.Errorf("%s: %v", x.t.Format("Mon 15:04"), got)
		}
	}
	if n := c.NextOpen(at(25, 23, 30)); !n.Equal(at(26, 22, 0)) {
		t.Errorf("nächste Öffnung: %s", n)
	}
	s := Site{ID: "a", Domains: []string{"a.example.com"}, Mode: ModeProxy, Upstreams: []string{"x:1"}, Schedule: c}
	s.Normalize()
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	if out := RenderWith(s, nil, Options{Now: at(21, 12, 0), NeverBan: []string{"198.51.100.0/24"}}); !strings.Contains(out, "@cev_closed") || !strings.Contains(out, "21.12.2026 18:00") || !strings.Contains(out, "198.51.100.0/24") {
		t.Error(out)
	}
	if out := RenderWith(s, nil, Options{Now: at(21, 19, 0)}); strings.Contains(out, "@cev_closed") {
		t.Error(out)
	}
	for _, w := range []Window{{From: "18:00", To: "23:00"}, {Days: []int{8}, From: "18:00", To: "23:00"}, {Days: []int{1}, From: "8:00", To: "23:00"}, {Days: []int{1}, From: "10:00", To: "10:00"}, {Days: []int{1}, From: "24:00", To: "10:00"}} {
		s.Schedule = &Schedule{Windows: []Window{w}}
		if s.Validate() == nil {
			t.Errorf("angenommen: %+v", w)
		}
	}
	s.Schedule = &Schedule{Zone: "Mond", Windows: c.Windows}
	if s.Validate() == nil {
		t.Error("Zeitzone Mond angenommen")
	}
}
