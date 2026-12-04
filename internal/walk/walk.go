// Package walk parcourt une arborescence (inventaire, comparaison source /
// destination) : tailles, dates, descripteurs de sécurité, noms à risque.
package walk

import (
	"context"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Entry est un fichier ou dossier relevé.
type Entry struct {
	Rel     string    `json:"rel"`
	Dir     bool      `json:"dir"`
	Size    int64     `json:"size"`
	ModTime time.Time `json:"mtime"`
	SDDL    string    `json:"sddl,omitempty"`
}

// Tree est le résultat d'un parcours.
type Tree struct {
	Root    string           `json:"root"`
	Entries map[string]Entry `json:"-"`
	Files   int              `json:"files"`
	Dirs    int              `json:"dirs"`
	Bytes   int64            `json:"bytes"`
	Errors  []string         `json:"errors,omitempty"`
	Partial bool             `json:"partial,omitempty"`
}

// Options du parcours.
type Options struct {
	// SDDL lit le descripteur de sécurité (nil : non lu).
	SDDL func(path string) (string, error)
	// MaxErrors limite les erreurs conservées.
	MaxErrors int
}

// Walk parcourt root.
func Walk(ctx context.Context, root string, o Options) *Tree {
	t := &Tree{Root: root, Entries: map[string]Entry{}}
	if o.MaxErrors == 0 {
		o.MaxErrors = 200
	}
	addErr := func(s string) {
		if len(t.Errors) < o.MaxErrors {
			t.Errors = append(t.Errors, s)
		}
	}
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			t.Partial = true
			return filepath.SkipAll
		}
		if err != nil {
			addErr(p + " : " + err.Error())
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if d.Type()&fs.ModeSymlink != 0 {
			return nil // jonctions et liens : non suivis (comme robocopy /XJ)
		}
		info, err := d.Info()
		if err != nil {
			addErr(p + " : " + err.Error())
			return nil
		}
		e := Entry{Rel: rel, Dir: d.IsDir(), ModTime: info.ModTime().UTC().Truncate(2 * time.Second)}
		if !d.IsDir() {
			e.Size = info.Size()
			t.Files++
			t.Bytes += e.Size
		} else if rel != "." {
			t.Dirs++
		}
		if o.SDDL != nil {
			if s, err := o.SDDL(p); err == nil {
				e.SDDL = s
			} else {
				addErr(p + " : ACL : " + err.Error())
			}
		}
		t.Entries[rel] = e
		return nil
	})
	return t
}

// Diff est un écart entre source et destination.
type Diff struct {
	Rel  string `json:"rel"`
	Kind string `json:"kind"` // missing | extra | size | time | acl | type
	Src  string `json:"src,omitempty"`
	Dst  string `json:"dst,omitempty"`
}

// Compare compare deux parcours (destination attendue = copie de la source).
// Les dates des dossiers sont ignorées ; les ACL ne sont comparées que si les
// deux côtés ont été lus.
func Compare(src, dst *Tree) []Diff {
	var out []Diff
	for rel, s := range src.Entries {
		d, ok := dst.Entries[rel]
		switch {
		case !ok:
			out = append(out, Diff{Rel: rel, Kind: "missing"})
		case s.Dir != d.Dir:
			out = append(out, Diff{Rel: rel, Kind: "type"})
		case !s.Dir && s.Size != d.Size:
			out = append(out, Diff{Rel: rel, Kind: "size", Src: itoa(s.Size), Dst: itoa(d.Size)})
		case !s.Dir && !s.ModTime.Equal(d.ModTime):
			out = append(out, Diff{Rel: rel, Kind: "time", Src: s.ModTime.Format(time.RFC3339), Dst: d.ModTime.Format(time.RFC3339)})
		case rel != "." && s.SDDL != "" && d.SDDL != "" && dacl(s.SDDL) != dacl(d.SDDL):
			out = append(out, Diff{Rel: rel, Kind: "acl", Src: dacl(s.SDDL), Dst: dacl(d.SDDL)})
		}
	}
	for rel := range dst.Entries {
		if _, ok := src.Entries[rel]; !ok {
			out = append(out, Diff{Rel: rel, Kind: "extra"})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Rel < out[j].Rel
	})
	return out
}

// dacl isole la DACL (le propriétaire peut légitimement différer).
func dacl(s string) string {
	if i := strings.Index(s, "D:"); i >= 0 {
		s = s[i:]
		if j := strings.Index(s, "S:"); j >= 0 {
			s = s[:j]
		}
	}
	return s
}

func itoa(n int64) string {
	b := make([]byte, 0, 20)
	if n == 0 {
		return "0"
	}
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

var reserved = map[string]bool{"CON": true, "PRN": true, "AUX": true, "NUL": true}

// NameProblem signale un nom de fichier qui posera problème (nom réservé,
// point ou espace final, caractère interdit).
func NameProblem(name string) string {
	base := strings.ToUpper(strings.SplitN(name, ".", 2)[0])
	switch {
	case reserved[base] || (len(base) == 4 && (strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT")) && base[3] >= '1' && base[3] <= '9'):
		return "nom réservé"
	case strings.HasSuffix(name, ".") || strings.HasSuffix(name, " "):
		return "point ou espace final"
	case strings.ContainsAny(name, `<>:"|?*`):
		return "caractère interdit"
	}
	return ""
}

// LongPaths renvoie les chemins qui dépasseront limit caractères une fois
// sous base.
func LongPaths(t *Tree, base string, limit int) []string {
	var out []string
	for rel := range t.Entries {
		if len([]rune(base))+1+len([]rune(rel)) > limit {
			out = append(out, rel)
		}
	}
	sort.Strings(out)
	return out
}
