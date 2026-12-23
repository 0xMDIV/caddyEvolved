package backup

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestPreviewMatchesRestore(t *testing.T) {
	for _, opts := range []RestoreOptions{{}, {Certs: true}, {Exact: true}, {Exact: true, Certs: true}} {
		p := fixture(t)
		var buf bytes.Buffer
		if _, err := Create(p, &buf, Options{Certs: true, Passphrase: "preview-test"}); err != nil {
			t.Fatal(err)
		}
		extra := filepath.Join(p.Etc, "extra.json")
		snippet := filepath.Join(p.SitesDir, "future.caddy")
		cert := filepath.Join(p.CaddyStorage, "extra.key")
		missing := filepath.Join(p.SitesDir, "a.caddy")
		if err := os.Remove(missing); err != nil {
			t.Fatal(err)
		}
		write(t, extra, "extra")
		write(t, snippet, "future")
		write(t, cert, "private")
		write(t, p.EnvFile, "changed secret")
		_, _, changes, err := Preview(p, buf.Bytes(), "preview-test")
		if err != nil {
			t.Fatal(err)
		}
		want := map[string]string{p.EnvFile: "changed", missing: "added", snippet: "removed"}
		if opts.Exact {
			want[extra] = "removed"
			if opts.Certs {
				want[cert] = "removed"
			}
		}
		if len(changes) != 5 {
			t.Fatalf("unexpected changes: %+v", changes)
		}
		for _, c := range changes {
			if c.Certs && !opts.Certs || c.ExactOnly && !opts.Exact {
				continue
			}
			if want[c.Name] != c.Kind {
				t.Fatalf("%+v: unexpected change %+v", opts, c)
			}
			delete(want, c.Name)
		}
		if len(want) != 0 {
			t.Fatal(want)
		}
		if read(t, p.EnvFile) != "changed secret" || read(t, snippet) != "future" {
			t.Fatal("preview modified files")
		}
		if _, err := Restore(p, buf.Bytes(), "preview-test", opts); err != nil {
			t.Fatal(err)
		}
		for name, removed := range map[string]bool{extra: opts.Exact, snippet: true, cert: opts.Exact && opts.Certs, missing: false} {
			if _, err := os.Stat(name); os.IsNotExist(err) != removed {
				t.Fatalf("%+v: %s: %v", opts, name, err)
			}
		}
		if read(t, p.EnvFile) != "CF_API_TOKEN=geheim\n" {
			t.Fatal("restore did not apply change")
		}
	}
}
