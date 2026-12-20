package textdiff

import "testing"

func TestUnified(t *testing.T) {
	a := "a\nb\nc\nd\ne\nf\ng\nh\ni\nj\n"
	b := "a\nb\nc\nd\nX\nf\ng\nh\ni\nj\nk\n"
	want := "--- f\n+++ f\n@@ -2,9 +2,10 @@\n b\n c\n d\n-e\n+X\n f\n g\n h\n i\n j\n+k\n"
	if got := Unified("f", a, b); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	if Unified("f", a, a) != "" {
		t.Error("gleiche Texte")
	}
	if got := Unified("n", "", "x\n"); got != "--- n\n+++ n\n@@ -1,0 +1,1 @@\n+x\n" {
		t.Errorf("neu: %q", got)
	}
}
