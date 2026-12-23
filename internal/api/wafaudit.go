package api

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

// Coraza writes its audit log into one file and never rotates it; it keeps
// the file open, so caddyEvolved copies and truncates it in place.

const (
	wafAuditMaxBytes = 20 << 20
	wafAuditKeep     = 3
)

// rotateCopyTruncate moves the content of path to path.1 (path.1 to
// path.2 …) and empties path without replacing it.
func rotateCopyTruncate(path string, maxBytes int64, keep int) (bool, error) {
	st, err := os.Stat(path)
	if err != nil || st.Size() < maxBytes {
		return false, nil
	}
	for i := keep - 1; i >= 1; i-- {
		os.Rename(fmt.Sprintf("%s.%d", path, i), fmt.Sprintf("%s.%d", path, i+1))
	}
	src, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer src.Close()
	dst, err := os.OpenFile(path+".1", os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o640)
	if err != nil {
		return false, err
	}
	if _, err := io.Copy(dst, src); err != nil {
		dst.Close()
		return false, err
	}
	if err := dst.Close(); err != nil {
		return false, err
	}
	return true, os.Truncate(path, 0)
}

func (s *Server) wafAuditLoop(ctx context.Context) {
	tick := time.NewTicker(5 * time.Minute)
	defer tick.Stop()
	for {
		rotateCopyTruncate(s.wafAuditLog(), wafAuditMaxBytes, wafAuditKeep)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// handleWAFAudit returns the newest audit records (raw JSON, newest first).
func (s *Server) handleWAFAudit(w http.ResponseWriter, r *http.Request) {
	limit := parseIntDefault(r.URL.Query().Get("limit"), 20, 1, 200)
	out := []json.RawMessage{}
	f, err := os.Open(s.wafAuditLog())
	if err == nil {
		defer f.Close()
		if st, err := f.Stat(); err == nil && st.Size() > 8<<20 {
			f.Seek(st.Size()-8<<20, io.SeekStart)
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 4<<20)
		var lines []json.RawMessage
		for sc.Scan() {
			l := sc.Bytes()
			if json.Valid(l) {
				lines = append(lines, json.RawMessage(append([]byte(nil), l...)))
				if len(lines) > limit {
					lines = lines[1:]
				}
			}
		}
		for i := len(lines) - 1; i >= 0; i-- {
			out = append(out, lines[i])
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"enabled": s.loadGlobal().WAFAudit, "file": s.wafAuditLog(), "records": out})
}
