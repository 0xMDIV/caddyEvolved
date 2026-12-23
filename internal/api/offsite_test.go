package api

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"caddyevolved/internal/backup"
	"caddyevolved/internal/sites"
)

// Acceptance I7: a copy in S3 or on the NAS brings a fresh instance to the
// same sites, after a preview of what changes.
func TestOffsiteBackup(t *testing.T) {
	var mu sync.Mutex
	objects := map[string]string{}
	s3 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=KEY/") {
			w.WriteHeader(403)
			return
		}
		key := strings.TrimPrefix(r.URL.Path, "/bucket/")
		switch {
		case r.Method == "PUT":
			b, _ := io.ReadAll(r.Body)
			objects[key] = string(b)
		case r.Method == "DELETE":
			delete(objects, key)
			w.WriteHeader(204)
		case r.URL.Query().Get("list-type") == "2":
			io.WriteString(w, "<ListBucketResult>")
			for k := range objects {
				io.WriteString(w, "<Contents><Key>"+k+"</Key><Size>5</Size></Contents>")
			}
			io.WriteString(w, "</ListBucketResult>")
		default:
			b, ok := objects[key]
			if !ok {
				w.WriteHeader(404)
			}
			io.WriteString(w, b)
		}
	}))
	defer s3.Close()
	nas := t.TempDir()
	config := map[string]any{"name": "pve", "hours": 24, "passphrase": "korrekt pferd batterie", "targets": []map[string]any{
		{"id": "s3", "kind": "s3", "url": s3.URL, "bucket": "bucket", "path": "x", "user": "KEY", "secret": "s3geheim"}, {"id": "nas", "kind": "folder", "path": nas, "keep": 1}}}

	a, tok := presetServer(t)
	call := func(s *Server, h func(http.ResponseWriter, *http.Request), id string, body any) (int, string) {
		b, _ := json.Marshal(body)
		req := httptest.NewRequest("POST", "/", strings.NewReader(string(b)))
		req.SetPathValue("id", id)
		rec := httptest.NewRecorder()
		h(rec, req)
		return rec.Code, rec.Body.String()
	}
	// API tokens stay out.
	req := httptest.NewRequest("GET", "/api/backups/offsite", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	a.Handler().ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Errorf("Token: %d", rec.Code)
	}

	var reloaded bool
	site := sites.Site{ID: "a", Domains: []string{"a.example.com"}, Mode: sites.ModeProxy, Upstreams: []string{"x:1"}, TLS: sites.TLSAuto, Enabled: true}
	if _, err := a.Sites.Upsert(t.Context(), site, true, a.siteCommit(&reloaded)); err != nil {
		t.Fatal(err)
	}
	c, b := call(a, a.handleOffsiteSave, "", config)
	if c != 200 || strings.Contains(b, "geheim") || strings.Contains(b, "pferd") {
		t.Fatal(c, b)
	}
	for range 2 {
		if c, b := call(a, a.handleOffsiteRun, "", nil); c != 200 {
			t.Fatal(c, b)
		}
	}
	if err := a.runOffsite(t.Context(), false); err != nil {
		t.Error(err)
	}
	for k, v := range objects {
		if !backup.IsEncrypted([]byte(v)) {
			t.Errorf("%s nicht verschlüsselt", k)
		}
	}
	// The secret is not handed to another server.
	moved := map[string]any{"target": map[string]any{"id": "s3", "kind": "s3", "url": "http://127.0.0.1:1", "bucket": "bucket", "user": "KEY"}}
	if c, b := call(a, a.handleOffsiteTest, "", moved); c != 502 || !strings.Contains(b, "Secret Key") {
		t.Error(c, b)
	}

	// The fresh instance has one site of its own, which goes away.
	fresh, _ := presetServer(t)
	other := site
	other.ID, other.Domains = "alt", []string{"alt.example.com"}
	fresh.Sites.Upsert(t.Context(), other, true, fresh.siteCommit(&reloaded))
	if c, b := call(fresh, fresh.handleOffsiteSave, "", config); c != 200 {
		t.Fatal(c, b)
	}
	for _, id := range []string{"s3", "nas"} {
		c, b := call(fresh, fresh.handleOffsiteFiles, id, nil)
		var list struct{ Files []struct{ Name string } }
		json.Unmarshal([]byte(b), &list)
		if c != 200 || len(list.Files) == 0 {
			t.Fatal(id, c, b)
		}
		if c, b := call(fresh, fresh.handleOffsiteFetch, id, map[string]string{"name": list.Files[0].Name}); c != 200 {
			t.Fatal(id, c, b)
		}
		data, _ := fresh.backupStore().Read(list.Files[0].Name)
		_, _, changes, err := backup.Preview(fresh.Paths, data, "korrekt pferd batterie")
		if err != nil {
			t.Fatal(err)
		}
		kind := func(name string) string {
			i := slices.IndexFunc(changes, func(c backup.Change) bool { return c.Name == name })
			if i < 0 {
				return ""
			}
			return changes[i].Kind
		}
		if id == "s3" {
			if kind(filepath.Join(fresh.Paths.SitesDir, "a.caddy")) != "added" || kind(filepath.Join(fresh.Paths.SitesDir, "alt.caddy")) != "removed" || kind(fresh.Paths.SitesFile) != "changed" {
				t.Errorf("%+v", changes)
			}
			if _, err := backup.Restore(fresh.Paths, data, "korrekt pferd batterie", backup.RestoreOptions{}); err != nil {
				t.Fatal(err)
			}
		} else if kind(filepath.Join(fresh.Paths.SitesDir, "a.caddy")) != "" {
			t.Errorf("nach der Wiederherstellung noch anders: %+v", changes)
		}
	}
	for _, f := range []string{a.Paths.SitesFile, filepath.Join(a.Paths.SitesDir, "a.caddy")} {
		want, _ := os.ReadFile(f)
		got, _ := os.ReadFile(strings.Replace(f, a.Paths.Etc, fresh.Paths.Etc, 1))
		if strings.HasPrefix(f, a.Paths.SitesDir) {
			got, _ = os.ReadFile(filepath.Join(fresh.Paths.SitesDir, "a.caddy"))
		}
		if len(want) == 0 || string(want) != string(got) {
			t.Errorf("%s: %s statt %s", f, got, want)
		}
	}
	if c, _ := call(fresh, fresh.handleOffsiteFetch, "nas", map[string]string{"name": "../../etc/passwd"}); c != 400 {
		t.Error("Pfad angenommen", c)
	}
}
