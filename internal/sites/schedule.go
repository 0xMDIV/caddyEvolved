package sites

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	_ "time/tzdata" // time zones also where the system has none

	"caddyevolved/internal/ipspec"
)

// Schedule opens the site only at certain times (I4). caddyEvolved rewrites
// the site at each change; outside the windows visitors get a page.
type Schedule struct {
	Windows []Window `json:"windows"`
	// Zone is an IANA name; empty is the server's own time.
	Zone string `json:"zone,omitempty"`
	// Block answers 403 instead of the page with the next opening time.
	Block bool `json:"block,omitempty"`
	// NoBypass closes the site for the LAN and never-banned networks too.
	NoBypass bool `json:"noBypass,omitempty"`
}

// Window is open from From to To on Days (1 Monday … 7 Sunday); To at or
// before From ends on the next day.
type Window struct {
	Days []int  `json:"days"`
	From string `json:"from"` // "18:00"
	To   string `json:"to"`   // "23:00", "24:00" is midnight
}

var reClock = regexp.MustCompile(`^(([01][0-9]|2[0-3]):[0-5][0-9]|24:00)$`)

func (c *Schedule) normalize() {
	if c == nil {
		return
	}
	c.Zone = strings.TrimSpace(c.Zone)
	for i := range c.Windows {
		w := &c.Windows[i]
		w.Days = slices.Clone(w.Days)
		slices.Sort(w.Days)
		w.Days = slices.Compact(w.Days)
		w.From, w.To = strings.TrimSpace(w.From), strings.TrimSpace(w.To)
	}
}

func (s Site) validateSchedule() []string {
	c := s.Schedule
	if c == nil {
		return nil
	}
	var problems []string
	if s.Mode == ModeRaw || s.Mode == ModeRedirect {
		problems = append(problems, "Zeitfenster: nicht bei Weiterleitungen und eigener Konfiguration")
	}
	if len(c.Windows) == 0 || len(c.Windows) > 50 {
		problems = append(problems, "Zeitfenster: 1 bis 50 Zeiten angeben")
	}
	if _, err := time.LoadLocation(c.Zone); err != nil || c.Zone == "Local" {
		problems = append(problems, fmt.Sprintf("Zeitfenster: Zeitzone %q unbekannt, z. B. Europe/Berlin", c.Zone))
	}
	for _, w := range c.Windows {
		if len(w.Days) == 0 || w.Days[0] < 1 || w.Days[len(w.Days)-1] > 7 {
			problems = append(problems, "Zeitfenster: mindestens einen Wochentag wählen (1 Montag bis 7 Sonntag)")
		}
		if !reClock.MatchString(w.From) || !reClock.MatchString(w.To) || w.From == "24:00" || w.From == w.To {
			problems = append(problems, fmt.Sprintf("Zeitfenster: Uhrzeit wie 18:00 bis 23:00, nicht %q bis %q", w.From, w.To))
		}
	}
	return problems
}

func (c *Schedule) location() *time.Location {
	if c.Zone == "" {
		return time.Local
	}
	if l, err := time.LoadLocation(c.Zone); err == nil {
		return l
	}
	return time.Local
}

// Open reports whether t lies in a window, by the clock on the wall.
func (c *Schedule) Open(t time.Time) bool {
	if c == nil {
		return true
	}
	return c.openLocal(t.In(c.location()))
}

func (c *Schedule) openLocal(t time.Time) bool {
	clock := t.Format("15:04")
	day := (int(t.Weekday())+6)%7 + 1
	before := (day+5)%7 + 1
	for _, w := range c.Windows {
		if w.To > w.From {
			if slices.Contains(w.Days, day) && clock >= w.From && clock < w.To {
				return true
			}
			continue
		}
		if slices.Contains(w.Days, day) && clock >= w.From || slices.Contains(w.Days, before) && clock < w.To {
			return true
		}
	}
	return false
}

// NextOpen is the next opening after t, zero when there is none.
func (c *Schedule) NextOpen(t time.Time) time.Time {
	if c == nil {
		return t.Truncate(time.Minute).Add(time.Minute)
	}
	loc := c.location()
	t = t.In(loc).Truncate(time.Minute)
	for i := 1; i <= 8*24*60; i++ {
		if n := t.Add(time.Duration(i) * time.Minute); c.openLocal(n) {
			return n
		}
	}
	return time.Time{}
}

// Closed: the schedule keeps the site shut at the options' time.
func (s Site) Closed(opt Options) bool {
	return s.Schedule != nil && !opt.Now.IsZero() && !s.Schedule.Open(opt.Now)
}

func renderSchedule(s Site, opt Options) string {
	if !s.Closed(opt) || s.Mode == ModeRaw || s.Mode == ModeRedirect {
		return ""
	}
	cond := fmt.Sprintf("\tpath %s /*\n", guardPad)
	if !s.Schedule.NoBypass {
		ranges := append(opt.caddyRanges([]string{ipspec.Private, "home"}), opt.NeverBan...)
		cond += "\tnot client_ip " + strings.Join(ranges, " ") + "\n"
	}
	var out string
	if s.Schedule.Block {
		out = "@cev_closed {\n" + cond + "}\nhandle @cev_closed {\n\tlog_append cev_block schedule\n\trespond 403\n}\n"
	} else {
		out = visitorPages("closed", "", s.Schedule.NextOpen(opt.Now), "@cev_closed", cond)
	}
	return "\t# Außerhalb der Zeitfenster geschlossen\n" + indent(strings.TrimRight(out, "\n"))
}
