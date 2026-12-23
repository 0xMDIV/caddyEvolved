//go:build live

package offsite

import (
	"os"
	"strings"
	"testing"
)

// TestLiveS3 runs against a real server, e.g. minio: CEV_S3=url,bucket,key,secret.
func TestLiveS3(t *testing.T) {
	v := splitEnv(os.Getenv("CEV_S3"))
	if len(v) != 4 {
		t.Skip("CEV_S3 fehlt")
	}
	x := Target{ID: "x", Kind: S3, URL: v[0], Bucket: v[1], User: v[2], Secret: v[3], Path: "ordner mit leer/ü"}
	x.Normalize()
	if err := x.Validate(); err != nil {
		t.Fatal(err)
	}
	roundTrip(t, s3Store{x})
}

func splitEnv(s string) []string {
	var out []string
	for f := range strings.SplitSeq(s, ",") {
		out = append(out, f)
	}
	return out
}
