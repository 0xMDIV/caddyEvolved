package sites

import (
	"context"
	"encoding/json"
	"path/filepath"
	"time"
)

// RenderFiles renders every file the manager writes for opt and list, by
// path – for previews that compare two states without touching the disk.
func (m *Manager) RenderFiles(opt Options, list []Site) map[string]string {
	m.mu.Lock()
	doc, _ := m.loadDoc()
	m.mu.Unlock()
	opt.FirewallPath = m.FirewallFile()
	opt.ErrorPagesPath = m.ErrorPagesFile()
	out := map[string]string{
		m.GlobalFile():   RenderGlobal(opt),
		m.FirewallFile(): RenderFirewall(opt),
	}
	for _, s := range list {
		if s.Enabled {
			out[filepath.Join(m.dir, s.ID+".caddy")] = RenderWith(s, doc.acl(s.AccessList), opt)
		}
	}
	out[m.ErrorPagesFile()] = RenderErrorPages(opt)
	out[filepath.Join(m.dir, WildcardFileName)] = RenderWildcards(opt, list)
	out[filepath.Join(m.dir, MetricsFileName)] = RenderMetricsSite(opt)
	return out
}

// Transform replaces the site list with fn's result in one transaction:
// every site is checked, the files are written, commit validates and
// reloads, and any failure restores the previous state. Sites fn changed
// get a new UpdatedAt unless fn set one.
func (m *Manager) Transform(ctx context.Context, fn func([]Site) ([]Site, error), commit Commit) ([]Site, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	list, err := m.load()
	if err != nil {
		return nil, err
	}
	next, err := fn(append([]Site(nil), list...))
	if err != nil {
		return nil, err
	}
	old := map[string]Site{}
	for _, s := range list {
		old[s.ID] = s
	}
	var problems []string
	for i := range next {
		next[i].Normalize()
		if err := next[i].Validate(); err != nil {
			problems = append(problems, next[i].ID+": "+err.Error())
		}
		if prev, ok := old[next[i].ID]; ok && next[i].UpdatedAt.Equal(prev.UpdatedAt) && !sameSite(prev, next[i]) {
			next[i].UpdatedAt = time.Now().UTC()
		}
	}
	if len(problems) > 0 {
		return nil, &ValidationError{Problems: problems}
	}
	if err := checkDuplicates(next); err != nil {
		return nil, err
	}
	if err := m.apply(ctx, list, next, commit); err != nil {
		return nil, err
	}
	return next, nil
}

func sameSite(a, b Site) bool {
	a.UpdatedAt, b.UpdatedAt = time.Time{}, time.Time{}
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}
