//go:build integration

package sites

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// startCaddy runs bin with the Caddyfile text and returns its base URL.
func startCaddy(t *testing.T, bin, dir, caddyfile string, port int) string {
	t.Helper()
	cfg := filepath.Join(dir, "Caddyfile")
	if full, ok := strings.CutPrefix(caddyfile, "\x00"); ok {
		os.WriteFile(cfg, []byte(full), 0o644)
	} else {
		os.WriteFile(cfg, []byte("{\n\tadmin off\n\tskip_install_trust\n}\n\n"+caddyfile), 0o644)
	}
	cmd := exec.Command(bin, "run", "--config", cfg, "--adapter", "caddyfile")
	cmd.Env = append(os.Environ(), "HOME="+dir, "XDG_DATA_HOME="+dir+"/data", "XDG_CONFIG_HOME="+dir+"/config")
	out, _ := os.Create(filepath.Join(dir, "out"))
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd.Process.Kill()
		cmd.Wait()
		if t.Failed() {
			b, _ := os.ReadFile(filepath.Join(dir, "out"))
			t.Logf("%s", tailStr(string(b), 4000))
		}
	})
	base := fmt.Sprintf("127.0.0.1:%d", port)
	for i := 0; ; i++ {
		if c, err := net.Dial("tcp", base); err == nil {
			c.Close()
			return "http://" + base
		}
		if i > 200 {
			t.Fatal("caddy startet nicht")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

type appReq struct {
	name, method, path, ctype string
	body                      []byte
	header                    map[string]string
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func multipartFile(field, name, ctype string, data []byte, extra map[string]string) (string, []byte) {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	for k, v := range extra {
		w.WriteField(k, v)
	}
	h := make(map[string][]string)
	h["Content-Disposition"] = []string{fmt.Sprintf(`form-data; name=%q; filename=%q`, field, name)}
	h["Content-Type"] = []string{ctype}
	p, _ := w.CreatePart(h)
	p.Write(data)
	w.Close()
	return w.FormDataContentType(), buf.Bytes()
}

// Acceptance D4: per profile, typical app requests (login, upload, sync)
// pass the WAF and an SQL injection is still refused.
func TestIntegrationWAFProfiles(t *testing.T) {
	vwType, vwBody := multipartFile("data", "2.aGVsbG8=|d29ybGQ=|bWFj", "application/octet-stream", randBytes(14<<20), nil)
	imType, imBody := multipartFile("assetData", "IMG_2041.HEIC", "image/heic", randBytes(20<<20), map[string]string{"deviceAssetId": "IMG_2041.HEIC-1234", "deviceId": "8b1f6c2e", "fileCreatedAt": "2026-12-01T10:00:00.000Z", "fileModifiedAt": "2026-12-01T10:00:00.000Z"})
	profileExtra := "add-transcode-target(type=videoProfile&context=streaming&protocol=hls&container=mpegts&videoCodec=h264,hevc&audioCodec=aac,mp3,ac3)+add-limitation(scope=videoCodec&scopeName=*&type=upperBound&name=video.bitDepth&value=8)"
	dohQuery := "AAABAAABAAAAAAAAA3d3dwdleGFtcGxlA2NvbQAAAQAB"
	dohBin := []byte{0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3, 'w', 'w', 'w', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}
	cases := map[string][]appReq{
		"vaultwarden": {
			{"Login", "POST", "/identity/connect/token", "application/x-www-form-urlencoded", []byte("grant_type=password&username=anna%40example.com&password=bG9yZW0gaXBzdW0gZG9sb3Igc2l0IGFtZXQ%3D&scope=api%20offline_access&client_id=mobile&deviceType=0&deviceIdentifier=4c7d3a1e-9f0b-4e2a-8d6c-2b1f0e9a7c55&deviceName=pixel"), nil},
			{"Sync", "GET", "/api/sync?excludeDomains=true", "", nil, map[string]string{"Authorization": "Bearer eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln"}},
			{"Eintrag ändern", "PUT", "/api/ciphers/4c7d3a1e-9f0b-4e2a-8d6c-2b1f0e9a7c55", "application/json", []byte(`{"type":1,"name":"2.mZ3Vh0sB3aF+Q==|q0wzNtF4v8u2tqF0kk6l1A==|Yk2Jd8pQ=","login":{"username":"2.c2Vj|cmV0|bWFj","password":"2.cGFzcw==|d29yZA==|bWFj"}}`), nil},
			{"Anhang 14 MB", "POST", "/api/ciphers/4c7d3a1e-9f0b-4e2a-8d6c-2b1f0e9a7c55/attachment/a1b2c3", vwType, vwBody, nil},
		},
		"immich": {
			{"Login", "POST", "/api/auth/login", "application/json", []byte(`{"email":"anna@example.com","password":"Sommer2026!"}`), nil},
			{"Upload 20 MB", "POST", "/api/assets", imType, imBody, nil},
			{"Original ersetzen", "PUT", "/api/assets/0c9a5f6e-1d2b-4c3a-9e8f-7a6b5c4d3e2f/original", "application/octet-stream", randBytes(3 << 20), nil},
			{"Sync", "POST", "/api/sync/stream", "application/json", []byte(`{"types":["AssetsV1","AlbumsV1"]}`), nil},
		},
		"plex": {
			{"Bibliothek", "GET", "/library/sections?X-Plex-Token=xQz8rT2vL9pK4mN7", "", nil, map[string]string{"X-Plex-Client-Profile-Extra": profileExtra, "X-Plex-Product": "Plex for Android (TV)"}},
			{"Transcode", "GET", "/video/:/transcode/universal/decision?path=%2Flibrary%2Fmetadata%2F1234&X-Plex-Client-Profile-Extra=" + strings.ReplaceAll(strings.ReplaceAll(profileExtra, "&", "%26"), "+", "%2B"), "", nil, nil},
			{"Timeline", "PUT", "/:/timeline?ratingKey=1234&state=playing&time=60000", "", nil, nil},
		},
		"home-assistant": {
			{"Login", "POST", "/auth/login_flow/8f2e1d", "application/json", []byte(`{"username":"anna","password":"Sommer2026!","client_id":"https://home-assistant.io/android"}`), nil},
			{"Dienst", "POST", "/api/services/light/turn_on", "application/json", []byte(`{"entity_id":"light.kitchen","brightness_pct":60}`), map[string]string{"Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.e30.c2ln"}},
			{"Zustand", "GET", "/api/states/sensor.temperature", "", nil, nil},
			{"Löschen", "DELETE", "/api/config/automation/config/1701", "", nil, nil},
		},
		"nextcloud": {
			{"Ordner lesen", "PROPFIND", "/remote.php/dav/files/anna/", "application/xml", []byte(`<?xml version="1.0"?><d:propfind xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns"><d:prop><d:getlastmodified/><d:getcontentlength/><oc:fileid/></d:prop></d:propfind>`), map[string]string{"Depth": "1"}},
			{"Upload SQL-Text", "PUT", "/remote.php/dav/files/anna/Notizen/abfragen.txt", "application/octet-stream", append([]byte("SELECT * FROM users WHERE id='1' OR '1'='1'; DROP TABLE x;\n"), randBytes(4<<20)...), nil},
			{"Upload Bild", "PUT", "/remote.php/dav/files/anna/Fotos/IMG_1.jpg", "image/jpeg", randBytes(2 << 20), nil},
			// Only with the site option GuardOpenPaths (set below).
			{"Upload Dump", "PUT", "/remote.php/dav/files/anna/Backup/db.sql", "application/octet-stream", []byte("INSERT INTO t VALUES (1);\n"), nil},
			{"Dotfile lesen", "GET", "/remote.php/dav/files/anna/Code/.gitignore", "", nil, nil},
			{"Ordner anlegen", "MKCOL", "/remote.php/dav/files/anna/Neu", "", nil, nil},
			{"Verschieben", "MOVE", "/remote.php/dav/files/anna/Neu", "", nil, map[string]string{"Destination": "http://cloud.example.com/remote.php/dav/files/anna/Alt"}},
			{"Capabilities", "GET", "/ocs/v2.php/cloud/capabilities?format=json", "", nil, map[string]string{"OCS-APIRequest": "true"}},
		},
		"dns-over-https": {
			{"GET", "GET", "/dns-query?dns=" + dohQuery, "", nil, map[string]string{"Accept": "application/dns-message"}},
			{"POST", "POST", "/dns-query", "application/dns-message", dohBin, map[string]string{"Accept": "application/dns-message"}},
		},
	}
	for _, bin := range integrationBins(t) {
		t.Run(filepath.Base(bin), func(t *testing.T) {
			for profile, reqs := range cases {
				t.Run(profile, func(t *testing.T) {
					raw, err := os.ReadFile("../presets/builtin/waf-profile-" + profile + ".json")
					if err != nil {
						t.Fatal(err)
					}
					var p struct {
						Site struct {
							WAF json.RawMessage `json:"waf"`
						} `json:"site"`
					}
					json.Unmarshal(raw, &p)
					w := &WAF{Enabled: true, Mode: "block"}
					if err := json.Unmarshal(p.Site.WAF, w); err != nil {
						t.Fatal(err)
					}
					backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						io.Copy(io.Discard, r.Body)
						w.Write([]byte("ok"))
					}))
					defer backend.Close()
					port := freePort(t)
					s := Site{ID: "p", Domains: []string{fmt.Sprintf(":%d", port)}, Mode: ModeProxy, Upstreams: []string{strings.TrimPrefix(backend.URL, "http://")}, TLS: TLSOff, Enabled: true, WAF: w}
					if profile == "nextcloud" {
						s.GuardOpenPaths = NextcloudGuardOpen
					}
					s.Normalize()
					if err := s.Validate(); err != nil {
						t.Fatal(err)
					}
					base := startCaddy(t, bin, t.TempDir(), RenderWith(s, nil, Options{Caps: Caps{WAF: true}}), port)
					do := func(r appReq) int {
						req, _ := http.NewRequest(r.method, base+r.path, bytes.NewReader(r.body))
						if r.ctype != "" {
							req.Header.Set("Content-Type", r.ctype)
						}
						req.Header.Set("User-Agent", "Mozilla/5.0 (Linux; Android 15) AppleWebKit/537.36 Chrome/131 Mobile Safari/537.36")
						req.Header.Set("Accept", "*/*")
						for k, v := range r.header {
							req.Header.Set(k, v)
						}
						resp, err := http.DefaultClient.Do(req)
						if err != nil {
							t.Fatal(err)
						}
						io.Copy(io.Discard, resp.Body)
						resp.Body.Close()
						return resp.StatusCode
					}
					for _, r := range reqs {
						if got := do(r); got != 200 {
							t.Errorf("%s (%s %s): %d", r.name, r.method, r.path, got)
						}
					}
					if got := do(appReq{method: "GET", path: "/api/assets?id=1'%20OR%20'1'='1"}); got != 403 {
						t.Errorf("SQLi: %d, erwartet 403", got)
					}
					// Outside the open paths the guard still answers 404.
					for _, p := range []string{"/backup.sql", "/.env", "/remote.php/dav/../../.env"} {
						if got := do(appReq{method: "GET", path: p}); got != 404 {
							t.Errorf("Dateischutz %s: %d, erwartet 404", p, got)
						}
					}
				})
			}
		})
	}
}

// Acceptance D5: blocking at level 1, detecting at level 2 – a level-2
// match (more than 12 special characters in one parameter, rule 942430)
// is logged, the request passes.
func TestIntegrationWAFDetectionLevel(t *testing.T) {
	for _, bin := range integrationBins(t) {
		t.Run(filepath.Base(bin), func(t *testing.T) {
			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
			defer backend.Close()
			port := freePort(t)
			dir := t.TempDir()
			s := Site{ID: "d", Domains: []string{fmt.Sprintf(":%d", port)}, Mode: ModeProxy, Upstreams: []string{strings.TrimPrefix(backend.URL, "http://")}, TLS: TLSOff, Enabled: true,
				WAF: &WAF{Enabled: true, Mode: "block", Paranoia: 1, DetectParanoia: 2}}
			s.Normalize()
			base := startCaddy(t, bin, dir, RenderWith(s, nil, Options{Caps: Caps{WAF: true}}), port)
			req, _ := http.NewRequest("GET", base+"/hello?tags=@a@b@c@d@e@f@g@h@i@j@k@l@m@n", nil)
			req.Header.Set("User-Agent", "Mozilla/5.0 Firefox/133.0")
			req.Header.Set("Accept", "*/*")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != 200 {
				t.Errorf("Status %d, erwartet 200", resp.StatusCode)
			}
			time.Sleep(300 * time.Millisecond)
			out, _ := os.ReadFile(filepath.Join(dir, "out"))
			if !bytes.Contains(out, []byte(`942430`)) {
				t.Error("PL2-Treffer 942430 nicht im Log")
			}
			if bytes.Contains(out, []byte(`WAF rule violation detected`)) {
				t.Error("Anfrage als Block geloggt")
			}
		})
	}
}
