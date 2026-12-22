package blocklists

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
)

func TestCheckPrefix(t *testing.T) {
	for in, bad := range map[string]bool{
		"0.0.0.0/0": true, "::/0": true, "10.0.0.0/8": true, "192.168.1.0/24": true, "1.0.0.0/7": true, "2a00::/12": true,
		"1.0.0.0/8": false, "45.155.205.0/24": false, "2a06:98c0::/29": false, "203.0.113.7/32": true,
	} {
		if got := CheckPrefix(netip.MustParsePrefix(in)) != ""; got != bad {
			t.Errorf("%s: abgelehnt=%v", in, got)
		}
	}
}

// Acceptance D9: a broken list (empty, 0.0.0.0/0, 10.0.0.0/8) is refused,
// the old list stays active, and the status shows the warning.
func TestBrokenListKeepsOld(t *testing.T) {
	body := "45.155.205.0/24\n185.220.101.1\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, body) }))
	defer srv.Close()
	dir := t.TempDir()
	l := List{ID: "test", Name: "Test", URLs: []string{srv.URL}}
	if info, err := Update(context.Background(), dir, l); err != nil || info.Entries != 2 {
		t.Fatalf("erste Liste: %+v %v", info, err)
	}
	for _, broken := range []string{"", "0.0.0.0/0\n", "10.0.0.0/8\n::/0\n", "<html>Wartung</html>"} {
		body = broken
		if _, err := Update(context.Background(), dir, l); err == nil {
			t.Errorf("%q angenommen", broken)
		}
		if got := Load(dir, []string{"test"})["test"]; len(got) != 2 {
			t.Fatalf("%q: alter Stand verloren: %v", broken, got)
		}
		if st := Stat(dir, []string{"test"})["test"]; st.Error == "" || st.Entries != 2 {
			t.Errorf("%q: Warnung fehlt: %+v", broken, st)
		}
	}
	// Mixed: bad entries are dropped and counted, the rest is used.
	body = "45.155.205.0/24\n185.220.101.1\n10.0.0.0/8\n0.0.0.0/0\n193.32.162.0/24\n"
	if info, err := Update(context.Background(), dir, l); err != nil || info.Entries != 3 || info.Dropped != 2 {
		t.Fatalf("gemischt: %+v %v", info, err)
	}
	if st := Stat(dir, []string{"test"})["test"]; st.Error != "" || st.Dropped != 2 {
		t.Errorf("Status nach Erfolg: %+v", st)
	}
}

func TestShrunkListIsHeldBack(t *testing.T) {
	var lines []string
	for i := 0; i < 200; i++ {
		lines = append(lines, fmt.Sprintf("45.155.%d.%d", i/250, i%250+1))
	}
	body := strings.Join(lines, "\n")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, body) }))
	defer srv.Close()
	dir := t.TempDir()
	l := List{ID: "big", Name: "Big", URLs: []string{srv.URL}}
	if _, err := Update(context.Background(), dir, l); err != nil {
		t.Fatal(err)
	}
	body = "45.155.0.1\n45.155.0.2\n"
	if _, err := Update(context.Background(), dir, l); err == nil || !strings.Contains(err.Error(), "unplausibel") {
		t.Fatalf("Einbruch auf 2 von 200 angenommen: %v", err)
	}
	if got := Load(dir, []string{"big"})["big"]; len(got) != 200 {
		t.Fatalf("alter Stand verloren: %d", len(got))
	}
}

func TestDownloadSizeLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		line := []byte("45.155.205.1\n")
		for i := 0; i < (MaxDownload/len(line))+10; i++ {
			w.Write(line)
		}
	}))
	defer srv.Close()
	if _, err := Fetch(context.Background(), []string{srv.URL}); err == nil || !strings.Contains(err.Error(), "zu groß") {
		t.Fatalf("übergroßer Download: %v", err)
	}
}

func TestProxyRefusesPrivateRange(t *testing.T) {
	body := "173.245.48.0/20\n104.16.0.0/13\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, body) }))
	defer srv.Close()
	dir := t.TempDir()
	p := ProxyProvider{ID: "t", Label: "T", URLs: []string{srv.URL}}
	if _, err := updateProxy(context.Background(), dir, p); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"173.245.48.0/20\n10.0.0.0/8\n", "0.0.0.0/0\n", "173.245.48.0/20\n::/0\n"} {
		body = bad
		if _, err := updateProxy(context.Background(), dir, p); err == nil {
			t.Errorf("%q als Proxy-Bereich angenommen", bad)
		}
		if got := proxyCache(dir, "t"); len(got) != 2 {
			t.Fatalf("alter Stand verloren: %v", got)
		}
		if ProxyStatus(dir, "t").Error == "" {
			t.Error("Warnung fehlt")
		}
	}
	os.Remove(proxyFile(dir, "t"))
}
