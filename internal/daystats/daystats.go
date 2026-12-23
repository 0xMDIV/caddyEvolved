// Package daystats keeps per-day traffic statistics that outlive the access
// log rotation. Each day is one JSON file (stats/2026-12-20.json) with one
// record per host; state.json remembers the newest entry already counted, so
// a restart or a rotation never counts a request twice.
//
// JSON files instead of a database: no new dependency, no CGO, identical in
// the native and the Docker install, readable with any tool.
package daystats

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"io"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"caddyevolved/internal/accesslog"
)

// DefaultRetentionDays keeps one year.
const DefaultRetentionDays = 365

// topKeep is how many entries per top list a finished day keeps on disk;
// topMem bounds a list in memory before it is trimmed.
const (
	topKeep = 200
	topMem  = 5000
)

// Top list names.
var topNames = []string{"ips", "paths", "agents", "countries", "referers", "blockedIps", "blockedCountries", "blockedNets"}

// LatBounds are the latency histogram bounds in ms (same as analytics).
var LatBounds = [...]float64{5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000}

// Counters is one host on one day, or a sum of several.
type Counters struct {
	Requests int64                       `json:"requests"`
	Bytes    int64                       `json:"bytes"`
	BytesIn  int64                       `json:"bytesIn"`
	S2xx     int64                       `json:"s2xx"`
	S3xx     int64                       `json:"s3xx"`
	S4xx     int64                       `json:"s4xx"`
	S5xx     int64                       `json:"s5xx"`
	Blocked  int64                       `json:"blocked"`
	Streams  int64                       `json:"streams,omitempty"`
	DurSum   float64                     `json:"durSum"` // seconds, without streams
	DurMax   float64                     `json:"durMax"`
	Lat      [len(LatBounds) + 1]int64   `json:"lat"`
	Status   map[string]int64            `json:"status"`
	Blocks   map[string]int64            `json:"blocks"`
	Tags     map[string]int64            `json:"tags"`
	Top      map[string]map[string]int64 `json:"top"`
}

func newCounters() *Counters {
	c := &Counters{Status: map[string]int64{}, Blocks: map[string]int64{}, Tags: map[string]int64{}, Top: map[string]map[string]int64{}}
	for _, n := range topNames {
		c.Top[n] = map[string]int64{}
	}
	return c
}

// fill adds maps missing in older files.
func (c *Counters) fill() {
	if c.Status == nil {
		c.Status = map[string]int64{}
	}
	if c.Blocks == nil {
		c.Blocks = map[string]int64{}
	}
	if c.Tags == nil {
		c.Tags = map[string]int64{}
	}
	if c.Top == nil {
		c.Top = map[string]map[string]int64{}
	}
	for _, n := range topNames {
		if c.Top[n] == nil {
			c.Top[n] = map[string]int64{}
		}
	}
}

func (c *Counters) add(o *Counters) {
	c.Requests += o.Requests
	c.Bytes += o.Bytes
	c.BytesIn += o.BytesIn
	c.S2xx += o.S2xx
	c.S3xx += o.S3xx
	c.S4xx += o.S4xx
	c.S5xx += o.S5xx
	c.Blocked += o.Blocked
	c.Streams += o.Streams
	c.DurSum += o.DurSum
	c.DurMax = math.Max(c.DurMax, o.DurMax)
	for i := range c.Lat {
		c.Lat[i] += o.Lat[i]
	}
	addMap(c.Status, o.Status)
	addMap(c.Blocks, o.Blocks)
	addMap(c.Tags, o.Tags)
	for n, m := range o.Top {
		if c.Top[n] == nil {
			c.Top[n] = map[string]int64{}
		}
		addMap(c.Top[n], m)
	}
}

func addMap(dst, src map[string]int64) {
	for k, v := range src {
		dst[k] += v
	}
}

// AvgMs is the mean response time without streams.
func (c *Counters) AvgMs() float64 {
	if n := c.Requests - c.Streams; n > 0 {
		return math.Round(c.DurSum/float64(n)*100000) / 100
	}
	return 0
}

// P95Ms estimates the 95th percentile from the histogram.
func (c *Counters) P95Ms() float64 {
	timed := c.Requests - c.Streams
	if timed <= 0 {
		return 0
	}
	want := int64(math.Ceil(float64(timed) * 0.95))
	var n int64
	for i, v := range c.Lat {
		n += v
		if n >= want {
			if i < len(LatBounds) {
				return LatBounds[i]
			}
			return c.DurMax * 1000
		}
	}
	return c.DurMax * 1000
}

// day is one file.
type day struct {
	Date  string               `json:"date"`
	Hosts map[string]*Counters `json:"hosts"`
	dirty bool
}

type state struct {
	LastTS   time.Time `json:"lastTs"`
	FirstDay string    `json:"firstDay,omitempty"`
	// AnonUntil: this day and all before hold networks instead of addresses.
	AnonUntil string `json:"anonUntil,omitempty"`
}

type settings struct {
	RetentionDays int `json:"retentionDays"`
	// AnonDays shortens addresses of days older than this to /24 or /48;
	// 0 keeps them.
	AnonDays int `json:"anonDays,omitempty"`
}

// Config sets up a Store.
type Config struct {
	Dir      string
	Location *time.Location // day boundaries; nil = time.Local
	// Country resolves an IP to an ISO code; nil leaves countries out.
	Country func(ip string) string
}

// Store holds the days in memory that changed since the last flush.
type Store struct {
	dir     string
	loc     *time.Location
	country func(string) string

	mu        sync.Mutex
	st        state
	set       settings
	days      map[string]*day
	lastPrune time.Time
}

// Open loads state and settings; the directory is created on demand.
func Open(c Config) (*Store, error) {
	if c.Location == nil {
		c.Location = time.Local
	}
	if err := os.MkdirAll(c.Dir, 0o750); err != nil {
		return nil, err
	}
	s := &Store{dir: c.Dir, loc: c.Location, country: c.Country, days: map[string]*day{}, set: settings{RetentionDays: DefaultRetentionDays}}
	readJSON(filepath.Join(c.Dir, "state.json"), &s.st)
	readJSON(filepath.Join(c.Dir, "settings.json"), &s.set)
	if s.set.RetentionDays <= 0 {
		s.set.RetentionDays = DefaultRetentionDays
	}
	return s, nil
}

// Location is the zone that cuts days.
func (s *Store) Location() *time.Location { return s.loc }

// Retention returns the kept days.
func (s *Store) Retention() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.set.RetentionDays
}

// SetRetention changes and stores the kept days (1–3650).
func (s *Store) SetRetention(days int) error {
	days = min(max(days, 1), 3650)
	s.mu.Lock()
	s.set.RetentionDays = days
	s.lastPrune = time.Time{}
	set := s.set
	s.mu.Unlock()
	return writeJSON(filepath.Join(s.dir, "settings.json"), set)
}

// AnonDays returns after how many days addresses are shortened (0 = never).
func (s *Store) AnonDays() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.set.AnonDays
}

// SetAnonDays changes it (0–3650). Shortened days cannot be restored.
func (s *Store) SetAnonDays(days int) error {
	days = min(max(days, 0), 3650)
	s.mu.Lock()
	s.set.AnonDays = days
	s.lastPrune = time.Time{}
	set := s.set
	s.mu.Unlock()
	return writeJSON(filepath.Join(s.dir, "settings.json"), set)
}

// anonymize replaces the addresses in the lists of a day by their network.
func (d *day) anonymize() (changed bool) {
	for _, c := range d.Hosts {
		for _, name := range []string{"ips", "blockedIps"} {
			short := map[string]int64{}
			for ip, n := range c.Top[name] {
				k := shortIP(ip)
				changed = changed || k != ip
				short[k] += n
			}
			c.Top[name] = short
		}
	}
	return changed
}

// shortIP is the /24 or /48 of an address; anything else stays.
func shortIP(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	a = a.Unmap().WithZone("")
	bits := 48
	if a.Is4() {
		bits = 24
	}
	p, err := a.Prefix(bits)
	if err != nil {
		return ip
	}
	return p.String()
}

// anonymizeLocked shortens every day past AnonDays that is not done yet.
func (s *Store) anonymizeLocked() error {
	if s.set.AnonDays <= 0 {
		return nil
	}
	cut := time.Now().In(s.loc).AddDate(0, 0, -s.set.AnonDays).Format("2006-01-02")
	if cut <= s.st.AnonUntil {
		return nil
	}
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		date, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || len(date) != 10 || date[4] != '-' || date > cut || date <= s.st.AnonUntil {
			continue
		}
		d := s.loadDay(date)
		if d.anonymize() {
			if err := writeJSON(s.path(date), d); err != nil {
				return err // tried again next time
			}
		}
		delete(s.days, date)
	}
	s.st.AnonUntil = cut
	return nil
}

// FirstDay is the oldest date with data ("" while empty).
func (s *Store) FirstDay() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.st.FirstDay
}

// AddLine parses and counts one log line.
func (s *Store) AddLine(raw []byte) {
	if e, ok := accesslog.Parse(raw); ok {
		s.Add(e)
	}
}

// Add counts an entry unless it is not newer than the last one counted.
func (s *Store) Add(e accesslog.Entry) {
	country := e.Country // from a trusted CDN header (D17)
	if country == "" && s.country != nil && e.IP != "" {
		country = s.country(e.IP)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !e.TS.After(s.st.LastTS) {
		return
	}
	s.st.LastTS = e.TS
	date := e.TS.In(s.loc).Format("2006-01-02")
	if s.st.FirstDay == "" || date < s.st.FirstDay {
		s.st.FirstDay = date
	}
	d := s.loadDay(date)
	d.dirty = true
	c := d.Hosts[e.Host]
	if c == nil {
		c = newCounters()
		d.Hosts[e.Host] = c
	}
	if date <= s.st.AnonUntil {
		e.IP = shortIP(e.IP) // a late line for a day already shortened
	}
	record(c, e, country)
}

func record(c *Counters, e accesslog.Entry, country string) {
	c.Requests++
	c.Bytes += e.Size
	c.BytesIn += e.BytesRead
	switch {
	case e.Status >= 500:
		c.S5xx++
	case e.Status >= 400:
		c.S4xx++
	case e.Status >= 300:
		c.S3xx++
	default:
		c.S2xx++
	}
	c.Status[itoa(e.Status)]++
	for _, t := range e.Tags {
		c.Tags[t]++
	}
	inc := func(list, key string) {
		if key == "" {
			return
		}
		m := c.Top[list]
		m[key]++
		if len(m) > topMem {
			trim(m, topMem/2)
		}
	}
	inc("ips", e.IP)
	inc("paths", e.Path)
	inc("agents", e.Agent)
	inc("countries", country)
	inc("referers", refererHost(e.Referer))
	if reason := blockReason(e); reason != "" {
		c.Blocked++
		c.Blocks[reason]++
		inc("blockedIps", e.IP)
		inc("blockedCountries", country)
		inc("blockedNets", Net(e.IP))
	}
	if e.LongLived {
		c.Streams++
		return
	}
	dur := e.Duration / 1000
	c.DurSum += dur
	c.DurMax = math.Max(c.DurMax, dur)
	c.Lat[sort.SearchFloat64s(LatBounds[:], e.Duration)]++
}

// blockReason mirrors analytics.BlockReason.
func blockReason(e accesslog.Entry) string {
	switch {
	case e.Block != "":
		return e.Block
	case e.Status == 429:
		return accesslog.BlockRateLimit
	case e.Status == 403:
		return accesslog.BlockWAF
	}
	return ""
}

// Net is the /24 (IPv4) or /48 (IPv6) network of an address.
func Net(ip string) string {
	if strings.Contains(ip, ":") {
		parts := strings.SplitN(ip, ":", 4)
		if len(parts) < 3 {
			return ip
		}
		return strings.Join(parts[:3], ":") + "::/48"
	}
	if i := strings.LastIndexByte(ip, '.'); i > 0 {
		return ip[:i] + ".0/24"
	}
	return ip
}

func refererHost(r string) string {
	if r == "" {
		return ""
	}
	r = strings.TrimPrefix(strings.TrimPrefix(r, "https://"), "http://")
	if i := strings.IndexAny(r, "/?#"); i >= 0 {
		r = r[:i]
	}
	return r
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for n > 0 && i > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// trim keeps the n largest entries.
func trim(m map[string]int64, n int) {
	if len(m) <= n {
		return
	}
	type kv struct {
		k string
		v int64
	}
	all := make([]kv, 0, len(m))
	for k, v := range m {
		all = append(all, kv{k, v})
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].v != all[j].v {
			return all[i].v > all[j].v
		}
		return all[i].k < all[j].k
	})
	for _, e := range all[n:] {
		delete(m, e.k)
	}
}

func (s *Store) path(date string) string { return filepath.Join(s.dir, date+".json") }

// loadDay returns the cached day or reads it from disk. Caller holds mu.
func (s *Store) loadDay(date string) *day {
	if d, ok := s.days[date]; ok {
		return d
	}
	d := &day{Date: date, Hosts: map[string]*Counters{}}
	if readJSON(s.path(date), d) == nil {
		if d.Hosts == nil {
			d.Hosts = map[string]*Counters{}
		}
		for _, c := range d.Hosts {
			c.fill()
		}
	}
	d.Date = date
	s.days[date] = d
	return d
}

// Flush writes changed days and the state, drops finished days from memory
// and deletes days past the retention.
func (s *Store) Flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	today := time.Now().In(s.loc).Format("2006-01-02")
	var firstErr error
	for date, d := range s.days {
		if d.dirty {
			for _, c := range d.Hosts {
				for _, m := range c.Top {
					trim(m, topKeep)
				}
			}
			if err := writeJSON(s.path(date), d); err != nil && firstErr == nil {
				firstErr = err
			}
			d.dirty = false
		}
		if date != today {
			delete(s.days, date)
		}
	}
	if time.Since(s.lastPrune) > time.Hour {
		s.pruneLocked()
		if err := s.anonymizeLocked(); err != nil && firstErr == nil {
			firstErr = err
		}
		s.lastPrune = time.Now()
	}
	if err := writeJSON(filepath.Join(s.dir, "state.json"), s.st); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}

func (s *Store) pruneLocked() {
	cut := time.Now().In(s.loc).AddDate(0, 0, -s.set.RetentionDays).Format("2006-01-02")
	entries, _ := os.ReadDir(s.dir)
	oldest := ""
	for _, e := range entries {
		date, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || len(date) != 10 || date[4] != '-' {
			continue
		}
		if date < cut {
			os.Remove(filepath.Join(s.dir, e.Name()))
			delete(s.days, date)
			continue
		}
		if oldest == "" || date < oldest {
			oldest = date
		}
	}
	if s.st.FirstDay != "" && s.st.FirstDay < cut {
		s.st.FirstDay = oldest
	}
}

// CatchUp counts every entry of the log and its rotated copies that is newer
// than the last one counted, oldest file first. The first run is the
// backfill from everything still on disk.
func (s *Store) CatchUp(logPath string) error {
	files := accesslog.Files(logPath)
	s.mu.Lock()
	last := s.st.LastTS
	s.mu.Unlock()
	for i := len(files) - 1; i >= 0; i-- {
		f := files[i]
		// A file last written before the newest counted entry holds nothing new.
		if !last.IsZero() && f.ModTime.Before(last.Add(-time.Minute)) {
			continue
		}
		if err := s.readFile(f); err != nil {
			return err
		}
	}
	return s.Flush()
}

func (s *Store) readFile(f accesslog.File) error {
	fh, err := os.Open(f.Path)
	if err != nil {
		return err
	}
	defer fh.Close()
	var r io.Reader = fh
	if f.Compressed {
		gz, err := gzip.NewReader(fh)
		if err != nil {
			return nil // a half-written gzip is picked up next time
		}
		defer gz.Close()
		r = gz
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		s.AddLine(sc.Bytes())
	}
	return nil
}

// DayResult is one day of a query, all selected hosts summed.
type DayResult struct {
	Date   string  `json:"date"`
	NoData bool    `json:"noData,omitempty"`
	AvgMs  float64 `json:"avgMs"`
	P95Ms  float64 `json:"p95Ms"`
	Counters
}

// Result answers a query over whole days.
type Result struct {
	From     string      `json:"from"`
	To       string      `json:"to"`
	Location string      `json:"timezone"`
	Days     []DayResult `json:"days"`
	Totals   DayResult   `json:"totals"`
	// Hosts are the per-host sums over the whole range.
	Hosts map[string]*HostTotals `json:"hosts"`
}

// HostTotals is one host's share of a query.
type HostTotals struct {
	Requests int64 `json:"requests"`
	Bytes    int64 `json:"bytes"`
	BytesIn  int64 `json:"bytesIn"`
}

// Query sums the days from..to (inclusive, in the store's zone) for the
// hosts (nil = all). Days before the first stored day are NoData.
func (s *Store) Query(from, to time.Time, hosts []string) Result {
	filter := map[string]bool{}
	for _, h := range hosts {
		filter[strings.ToLower(h)] = true
	}
	start := dayStart(from.In(s.loc))
	end := dayStart(to.In(s.loc))
	s.mu.Lock()
	defer s.mu.Unlock()
	res := Result{From: start.Format("2006-01-02"), To: end.Format("2006-01-02"), Location: s.loc.String(), Hosts: map[string]*HostTotals{}}
	total := newCounters()
	for d := start; !d.After(end); d = d.AddDate(0, 0, 1) {
		date := d.Format("2006-01-02")
		dr := DayResult{Date: date, Counters: *newCounters()}
		if s.st.FirstDay == "" || date < s.st.FirstDay {
			dr.NoData = true
		} else {
			dd := s.loadDay(date)
			for h, c := range dd.Hosts {
				if len(filter) == 0 || filter[h] {
					dr.add(c)
					ht := res.Hosts[h]
					if ht == nil {
						ht = &HostTotals{}
						res.Hosts[h] = ht
					}
					ht.Requests += c.Requests
					ht.Bytes += c.Bytes
					ht.BytesIn += c.BytesIn
				}
			}
			if !dd.dirty && time.Now().In(s.loc).Format("2006-01-02") != date {
				delete(s.days, date) // do not keep a year of days in memory
			}
		}
		total.add(&dr.Counters)
		dr.AvgMs, dr.P95Ms = dr.Counters.AvgMs(), dr.Counters.P95Ms()
		// The per-day series carries the counters only; top lists are in totals.
		dr.Top = nil
		res.Days = append(res.Days, dr)
	}
	res.Totals = DayResult{Date: res.From, Counters: *total, AvgMs: total.AvgMs(), P95Ms: total.P95Ms()}
	return res
}

func dayStart(t time.Time) time.Time {
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, t.Location())
}

func readJSON(path string, v any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

func writeJSON(path string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
