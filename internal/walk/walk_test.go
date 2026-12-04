package walk

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, p, s string) {
	os.MkdirAll(filepath.Dir(p), 0o755)
	os.WriteFile(p, []byte(s), 0o644)
}

func TestCompare(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	write(t, filepath.Join(src, "a/x.txt"), "1")
	write(t, filepath.Join(src, "a/y.txt"), "22")
	write(t, filepath.Join(src, "b.txt"), "3")
	write(t, filepath.Join(dst, "a/x.txt"), "1")
	write(t, filepath.Join(dst, "a/y.txt"), "222")
	write(t, filepath.Join(dst, "c.txt"), "4")
	ts := time.Now().Add(-time.Hour)
	for _, p := range []string{"a/x.txt"} {
		os.Chtimes(filepath.Join(src, p), ts, ts)
		os.Chtimes(filepath.Join(dst, p), ts, ts)
	}
	sddl := func(string) (string, error) { return "O:BAD:(A;;FA;;;BA)", nil }
	s := Walk(context.Background(), src, Options{SDDL: sddl})
	d := Walk(context.Background(), dst, Options{SDDL: sddl})
	if s.Files != 3 || s.Bytes != 4 || s.Dirs != 1 {
		t.Fatalf("%+v", s)
	}
	diffs := Compare(s, d)
	kinds := []string{}
	for _, x := range diffs {
		kinds = append(kinds, x.Kind+":"+x.Rel)
	}
	got := strings.Join(kinds, " ")
	if got != "extra:c.txt missing:b.txt size:a/y.txt" {
		t.Fatal(got)
	}
}

func TestNames(t *testing.T) {
	for n, want := range map[string]bool{"CON.txt": true, "com1": true, "fichier.": true, "ok.txt": false, "a?b": true, "COMPTA": false} {
		if (NameProblem(n) != "") != want {
			t.Errorf("%s", n)
		}
	}
	tr := &Tree{Entries: map[string]Entry{strings.Repeat("x", 250): {}, "court": {}}}
	if l := LongPaths(tr, `D:\Partages\Compta`, 260); len(l) != 1 {
		t.Fatal(l)
	}
}
