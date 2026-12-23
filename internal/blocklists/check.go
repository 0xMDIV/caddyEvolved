package blocklists

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Every list caddyEvolved downloads – blocklists, feeds and the address
// ranges of trusted proxies – passes the same checks before it replaces
// what is on disk. A broken upstream must never block the LAN, trust the
// whole internet as proxy or silently switch a list off.

const (
	// MaxDownload caps one download; the body is parsed while it streams.
	MaxDownload = 64 << 20
	// minBitsV4 / minBitsV6: anything broader is refused (a /0, /1 … is a
	// broken list, not a block decision).
	minBitsV4 = 8
	minBitsV6 = 16
	// shrinkFactor: a list that falls below 1/shrinkFactor of its stored
	// size is held back as implausible (from at least shrinkMinOld entries).
	shrinkFactor = 10
	shrinkMinOld = 50
	// RoundQuorum is the share of due lists that must download in one round
	// before any of them is replaced.
	RoundQuorum = 0.8
)

// CheckPrefix says why p may not be used; "" means it is fine.
func CheckPrefix(p netip.Prefix) string {
	switch {
	case !p.IsValid():
		return "ungültig"
	case p.Bits() == 0:
		return "ganzes Internet (/0)"
	case p.Addr().Is4() && p.Bits() < minBitsV4, p.Addr().Is6() && !p.Addr().Is4In6() && p.Bits() < minBitsV6:
		return fmt.Sprintf("zu groß (/%d)", p.Bits())
	case isSpecial(p):
		return "privat oder reserviert"
	}
	return ""
}

// Status is what the last download attempts of a list left behind.
type Status struct {
	LastAttempt time.Time `json:"lastAttempt,omitzero"`
	LastSuccess time.Time `json:"lastSuccess,omitzero"`
	Error       string    `json:"error,omitempty"`
	// Dropped entries were refused by CheckPrefix (the rest was used).
	Dropped int `json:"dropped,omitempty"`
}

func statusFile(path string) string { return strings.TrimSuffix(path, ".txt") + ".status.json" }

// ReadStatus reads the status next to a stored list file.
func ReadStatus(listPath string) Status {
	var st Status
	if data, err := os.ReadFile(statusFile(listPath)); err == nil {
		json.Unmarshal(data, &st)
	}
	return st
}

func writeStatus(listPath string, st Status) {
	data, _ := json.Marshal(st)
	os.MkdirAll(filepath.Dir(listPath), 0o755)
	writeAtomic(statusFile(listPath), data)
}

func recordFailure(listPath string, err error) {
	st := ReadStatus(listPath)
	st.LastAttempt, st.Error = time.Now().UTC(), err.Error()
	writeStatus(listPath, st)
}

func recordSuccess(listPath string, dropped int) {
	now := time.Now().UTC()
	writeStatus(listPath, Status{LastAttempt: now, LastSuccess: now, Dropped: dropped})
}

func storedCount(path string) int {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()
	n := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if strings.TrimSpace(sc.Text()) != "" {
			n++
		}
	}
	return n
}

// plausible refuses a new list that collapsed against the stored one.
func plausible(path string, n int) error {
	old := storedCount(path)
	if old >= shrinkMinOld && n*shrinkFactor < old {
		return fmt.Errorf("nur %d statt bisher %d Einträge – unplausibel, der alte Stand bleibt aktiv", n, old)
	}
	return nil
}

// limitedReader fails once more than n bytes were read.
type limitedReader struct {
	r   io.Reader
	n   int64
	url string
}

var errTooLarge = errors.New("Download zu groß")

func (l *limitedReader) Read(p []byte) (int, error) {
	if l.n <= 0 {
		return 0, fmt.Errorf("%s: %w (mehr als %d MB)", l.url, errTooLarge, MaxDownload>>20)
	}
	if int64(len(p)) > l.n {
		p = p[:l.n]
	}
	k, err := l.r.Read(p)
	l.n -= int64(k)
	return k, err
}

// stream opens url and hands the body, capped at limit, to fn.
func stream(ctx context.Context, url string, limit int64, fn func(io.Reader) error) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "caddyEvolved-firewall")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: HTTP %d", url, resp.StatusCode)
	}
	return fn(&limitedReader{r: resp.Body, n: limit + 1, url: url})
}
