package history

import (
	"encoding/json"
	"errors"
	"testing"
)

func TestRecordKeepsBaselineAndLimit(t *testing.T) {
	s := Open(t.TempDir())
	if err := s.Record("site-a", "token x", Changed, map[string]int{"n": 0}, map[string]int{"n": 1}); err != nil {
		t.Fatal(err)
	}
	l, _ := s.List("site-a")
	if len(l) != 2 || l[0].Actor != "token x" || l[1].Action != Before {
		t.Fatalf("%+v", l)
	}
	for i := 2; i < 150; i++ {
		s.Record("site-a", "", Changed, nil, map[string]int{"n": i})
	}
	l, _ = s.List("site-a")
	if len(l) != Keep || string(l[0].Data) != `{"n":149}` || l[0].Actor != "system" {
		t.Fatalf("%d %s", len(l), l[0].Data)
	}
	v, prev, err := s.Get("site-a", l[0].ID)
	if err != nil || prev == nil || string(prev.Data) != `{"n":148}` {
		t.Fatalf("%+v %+v %v", v, prev, err)
	}
}

func TestDeletedAndBadKeys(t *testing.T) {
	s := Open(t.TempDir())
	s.Record("site-a", "x", Created, nil, 1)
	s.Record("site-b", "x", Created, nil, 1)
	s.Record("site-b", "x", Deleted, nil, json.RawMessage(`2`))
	if d := s.Deleted("site-"); len(d) != 1 || string(d[0].Data) != "2" {
		t.Errorf("%+v", d)
	}
	for _, k := range []string{"", "../x", "a/b", "A"} {
		if _, err := s.List(k); !errors.Is(err, ErrNotFound) {
			t.Errorf("%q angenommen", k)
		}
	}
}
