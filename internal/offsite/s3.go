package offsite

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// s3Store speaks the S3 API with signature version 4 and the bucket in the
// path, which AWS, MinIO, Garage, R2, B2 and Hetzner all accept.
type s3Store struct{ t Target }

var s3Client = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func mac(key []byte, s string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(s))
	return h.Sum(nil)
}

func hash(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// escape encodes everything but the unreserved characters, as S3 wants it.
func escape(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") }

func signS3(req *http.Request, body []byte, region, key, secret string, now time.Time) {
	stamp, day := now.UTC().Format("20060102T150405Z"), now.UTC().Format("20060102")
	sum := hash(body)
	req.Header.Set("X-Amz-Date", stamp)
	req.Header.Set("X-Amz-Content-Sha256", sum)
	const signed = "host;x-amz-content-sha256;x-amz-date"
	canonical := strings.Join([]string{req.Method, req.URL.EscapedPath(), req.URL.RawQuery,
		"host:" + req.URL.Host + "\nx-amz-content-sha256:" + sum + "\nx-amz-date:" + stamp + "\n", signed, sum}, "\n")
	scope := day + "/" + region + "/s3/aws4_request"
	k := mac(mac(mac(mac([]byte("AWS4"+secret), day), region), "s3"), "aws4_request")
	sig := hex.EncodeToString(mac(k, "AWS4-HMAC-SHA256\n"+stamp+"\n"+scope+"\n"+hash([]byte(canonical))))
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+key+"/"+scope+", SignedHeaders="+signed+", Signature="+sig)
}

func (s s3Store) key(name string) string {
	if s.t.Path == "" {
		return name
	}
	return s.t.Path + "/" + name
}

func (s s3Store) do(ctx context.Context, method, key string, query map[string]string, body []byte) ([]byte, error) {
	segs := strings.Split(key, "/")
	for i := range segs {
		segs[i] = escape(segs[i])
	}
	var q []string
	for k, v := range query {
		q = append(q, escape(k)+"="+escape(v))
	}
	slices.Sort(q)
	addr := s.t.URL + "/" + s.t.Bucket
	if key != "" {
		addr += "/" + strings.Join(segs, "/")
	}
	if len(q) > 0 {
		addr += "?" + strings.Join(q, "&")
	}
	req, err := http.NewRequestWithContext(ctx, method, addr, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	signS3(req, body, s.t.Region, s.t.User, s.t.Secret, time.Now())
	resp, err := s3Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		var e struct{ Code, Message string }
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		_ = xml.Unmarshal(b, &e)
		return nil, fmt.Errorf("S3 antwortet mit %d %s", resp.StatusCode, strings.TrimSpace(e.Code+" "+e.Message))
	}
	return readLimited(resp.Body)
}

func (s s3Store) Put(ctx context.Context, c Copy) error {
	_, err := s.do(ctx, http.MethodPut, s.key(c.Name), nil, c.Data)
	return err
}

func (s s3Store) Get(ctx context.Context, name string) ([]byte, error) {
	return s.do(ctx, http.MethodGet, s.key(name), nil, nil)
}

func (s s3Store) Delete(ctx context.Context, name string) error {
	_, err := s.do(ctx, http.MethodDelete, s.key(name), nil, nil)
	return err
}

func (s s3Store) List(ctx context.Context) ([]Entry, error) {
	var out []Entry
	q := map[string]string{"list-type": "2", "prefix": s.key("offsite-")}
	for range 100 {
		b, err := s.do(ctx, http.MethodGet, "", q, nil)
		if err != nil {
			return nil, err
		}
		var page struct {
			Contents []struct {
				Key  string
				Size int64
			}
			IsTruncated           bool
			NextContinuationToken string
		}
		if err := xml.Unmarshal(b, &page); err != nil {
			return nil, fmt.Errorf("S3-Antwort unverständlich: %w", err)
		}
		for _, c := range page.Contents {
			if name := strings.TrimPrefix(c.Key, s.key("")); ValidName(name) {
				out = append(out, Entry{name, c.Size, timeOf(name)})
			}
		}
		if !page.IsTruncated || page.NextContinuationToken == "" {
			break
		}
		q["continuation-token"] = page.NextContinuationToken
	}
	return newestFirst(out), nil
}
