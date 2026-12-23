//go:build integration

package sites

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestIntegrationHardeningSlowHeader(t *testing.T) {
	bin := integrationBins(t)[0]
	dir := t.TempDir()
	port := freePort(t)
	g := Global{Hardening: Hardening{Enabled: true, ReadHeader: "2s", NoHTTP3: true}}
	g.Normalize()
	if err := g.Validate(); err != nil {
		t.Fatal(err)
	}
	global := RenderGlobal(Options{Global: g})
	cfg := filepath.Join(dir, "Caddyfile")
	os.WriteFile(filepath.Join(dir, "global.caddy"), []byte(global), 0o644)
	os.WriteFile(cfg, []byte(fmt.Sprintf("{\n\tadmin off\n\thttp_port %d\n\timport %s\n}\n\nhttp://:%d {\n\trespond \"ok\"\n}\n", port, filepath.Join(dir, "global.caddy"), port)), 0o644)
	cmd := exec.Command(bin, "run", "--config", cfg, "--adapter", "caddyfile")
	cmd.Env = append(os.Environ(), "HOME="+dir, "XDG_DATA_HOME="+dir+"/data", "XDG_CONFIG_HOME="+dir+"/config")
	logf, _ := os.Create(filepath.Join(dir, "out"))
	cmd.Stdout, cmd.Stderr = logf, logf
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cmd.Process.Kill()
		cmd.Wait()
		if t.Failed() {
			b, _ := os.ReadFile(filepath.Join(dir, "out"))
			t.Logf("%s", tailStr(string(b), 3000))
		}
	}()
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	var resp *http.Response
	var err error
	for i := 0; i < 100; i++ {
		if resp, err = http.Get("http://" + addr + "/"); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("normale Anfrage: %v", err)
	}
	resp.Body.Close()

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	start := time.Now()
	fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: x\r\nX-Slow: ") // never finished
	conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	io.ReadAll(conn)
	if took := time.Since(start); took < time.Second || took > 8*time.Second {
		t.Errorf("Slow-Header-Verbindung nach %s geschlossen, erwartet ~2s", took)
	}
}
