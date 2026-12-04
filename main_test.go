package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/maxb1906/brouette/internal/share"
	"github.com/maxb1906/socle/v2/suite"
)

type fakeShares struct {
	m map[string]share.Share // clé serveur|nom
}

func (f *fakeShares) List(srv string) ([]share.Share, error) {
	var out []share.Share
	for k, s := range f.m {
		if strings.HasPrefix(k, srv+"|") {
			out = append(out, s)
		}
	}
	return out, nil
}
func (f *fakeShares) Get(srv, n string) (share.Share, error) {
	s, ok := f.m[srv+"|"+n]
	if !ok {
		return s, errors.New("absent")
	}
	return s, nil
}
func (f *fakeShares) Create(srv string, s share.Share) error { f.m[srv+"|"+s.Name] = s; return nil }
func (f *fakeShares) Delete(srv, n string) error             { delete(f.m, srv+"|"+n); return nil }
func (f *fakeShares) SetSDDL(srv, n, sd string) error {
	s := f.m[srv+"|"+n]
	s.SDDL = sd
	f.m[srv+"|"+n] = s
	return nil
}
func (f *fakeShares) FileSDDL(string) (string, error) { return "O:BAD:(A;;FA;;;BA)", nil }
func (f *fakeShares) Resolve(string) bool             { return true }

func run(args ...string) (int, string) {
	var o, e bytes.Buffer
	code := newTool().MainIO(args, &o, &e)
	return code, o.String() + e.String()
}

func TestMigration(t *testing.T) {
	base := t.TempDir()
	src := filepath.Join(base, "src")
	os.MkdirAll(filepath.Join(src, "dossier"), 0o755)
	os.WriteFile(filepath.Join(src, "dossier", "a.txt"), []byte("abc"), 0o644)
	os.WriteFile(filepath.Join(src, "CON.txt"), []byte("x"), 0o644)
	dst := filepath.Join(base, "dst", "Compta")
	f := &fakeShares{m: map[string]share.Share{`\\SRV|Compta`: {Name: "Compta", Path: `E:\Compta`, SDDL: "D:(A;;FA;;;WD)"}}}
	shares = func() share.API { return f }
	readACL = true
	robocopy = func(_ context.Context, args []string) (int, error) {
		// copie simulée : réplique l'arborescence source
		filepath.Walk(src, func(p string, i os.FileInfo, err error) error {
			rel, _ := filepath.Rel(src, p)
			if i.IsDir() {
				return os.MkdirAll(filepath.Join(dst, rel), 0o755)
			}
			b, _ := os.ReadFile(p)
			os.WriteFile(filepath.Join(dst, rel), b, 0o644)
			return os.Chtimes(filepath.Join(dst, rel), i.ModTime(), i.ModTime())
		})
		return 1, nil
	}
	out := filepath.Join(base, "out")
	// Inventaire d'un dossier
	code, msg := run("inventaire", src, "--out", filepath.Join(out, "inv"))
	if code == suite.ExitError {
		t.Fatalf("inventaire %d %s", code, msg)
	}
	// Plan écrit à la main (source locale)
	planF := filepath.Join(base, "plan.yaml")
	os.WriteFile(planF, []byte("version: 1\npartages:\n  - nom: Compta\n    source: "+src+"\n    destination: "+dst+"\n    partage_destination: Compta2\n"), 0o644)
	if code, msg := run("copie", "--plan", planF, "--out", filepath.Join(out, "sim")); code != 0 {
		t.Fatalf("simulation %d %s", code, msg)
	}
	if _, err := os.Stat(dst); err == nil {
		t.Fatal("la simulation a copié")
	}
	if code, msg := run("copie", "--plan", planF, "--apply", "--out", filepath.Join(out, "copie")); code != 0 {
		t.Fatalf("copie %d %s", code, msg)
	}
	if code, msg := run("compare", "--plan", planF, "--out", filepath.Join(out, "cmp")); code != 0 {
		t.Fatalf("compare %d %s", code, msg)
	}
	os.Remove(filepath.Join(dst, "dossier", "a.txt"))
	if code, _ := run("compare", "--plan", planF, "--out", filepath.Join(out, "cmp2")); code != suite.ExitFail {
		t.Fatalf("écart non détecté : %d", code)
	}
	// Bascule puis annulation
	bo := filepath.Join(out, "bascule")
	if code, msg := run("bascule", "--plan", planF, "--apply", "--out", bo); code != 0 {
		t.Fatalf("bascule %d %s", code, msg)
	}
	if _, ok := f.m[`|Compta2`]; !ok {
		t.Fatal("partage non créé")
	}
	if code, msg := run("bascule", "--plan", planF, "--apply", "--out", filepath.Join(out, "b2")); code != suite.ExitFail {
		t.Fatalf("doublon non refusé %d %s", code, msg)
	}
	if code, msg := run("undo", bo, "--apply", "--out", filepath.Join(out, "undo")); code != 0 {
		t.Fatalf("undo %d %s", code, msg)
	}
	if _, ok := f.m[`|Compta2`]; ok {
		t.Fatal("partage non retiré")
	}
}

func TestSourceReadOnly(t *testing.T) {
	f := &fakeShares{m: map[string]share.Share{`\\SRV|Compta`: {Name: "Compta", SDDL: "D:(A;;FA;;;WD)"}}}
	shares = func() share.API { return f }
	base := t.TempDir()
	planF := filepath.Join(base, "plan.yaml")
	os.WriteFile(planF, []byte("version: 1\npartages:\n  - nom: Compta\n    source: \\\\SRV\\Compta\n    destination: "+filepath.Join(base, "d")+"\n    partage_destination: Compta\n"), 0o644)
	bo := filepath.Join(base, "b")
	if code, msg := run("bascule", "--plan", planF, "--source-readonly", "--apply", "--out", bo); code != 0 {
		t.Fatalf("%d %s", code, msg)
	}
	if f.m[`\\SRV|Compta`].SDDL != "D:(A;;0x1200a9;;;WD)" {
		t.Fatal(f.m[`\\SRV|Compta`].SDDL)
	}
	var st []change
	b, _ := os.ReadFile(filepath.Join(bo, "artefacts", stateFile))
	json.Unmarshal(b, &st)
	if len(st) != 2 {
		t.Fatal(st)
	}
	run("undo", bo, "--apply", "--out", filepath.Join(base, "u"))
	if f.m[`\\SRV|Compta`].SDDL != "D:(A;;FA;;;WD)" {
		t.Fatal("droits non rétablis")
	}
}
