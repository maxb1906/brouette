// Package plan est le fichier de migration de Brouette (YAML éditable) :
// correspondance des partages source vers la destination.
package plan

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// Share est un partage à migrer.
type Share struct {
	Name       string `yaml:"nom"`
	Source     string `yaml:"source"`              // \\SRV-OLD\Compta (ou chemin local)
	Dest       string `yaml:"destination"`         // D:\Partages\Compta (sur le serveur cible)
	DestShare  string `yaml:"partage_destination"` // nom du partage à créer à la bascule
	ShareSDDL  string `yaml:"sddl_partage,omitempty"`
	Remark     string `yaml:"remarque,omitempty"`
	SourcePath string `yaml:"chemin_source,omitempty"` // chemin local sur le serveur source (information)
	Skip       bool   `yaml:"ignorer,omitempty"`
}

// Plan est le fichier de migration.
type Plan struct {
	Version     int     `yaml:"version"`
	Server      string  `yaml:"serveur_source"`
	Destination string  `yaml:"racine_destination"`
	Shares      []Share `yaml:"partages"`
}

// Active renvoie les partages non ignorés.
func (p *Plan) Active() []Share {
	var out []Share
	for _, s := range p.Shares {
		if !s.Skip {
			out = append(out, s)
		}
	}
	return out
}

// Load lit et valide un plan.
func Load(path string) (*Plan, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var p Plan
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("%s : %w", path, err)
	}
	return &p, p.Validate()
}

// Validate contrôle le plan.
func (p *Plan) Validate() error {
	var errs []string
	names := map[string]bool{}
	for i, s := range p.Shares {
		w := fmt.Sprintf("partages[%d] %s", i, s.Name)
		if s.Skip {
			continue
		}
		if s.Source == "" || s.Dest == "" {
			errs = append(errs, w+" : source et destination requises")
		}
		if s.Dest != "" && !filepath.IsAbs(s.Dest) && !strings.HasPrefix(s.Dest, `\\`) && !(len(s.Dest) > 2 && s.Dest[1] == ':') {
			errs = append(errs, w+" : destination absolue attendue")
		}
		if strings.EqualFold(filepath.Clean(s.Source), filepath.Clean(s.Dest)) {
			errs = append(errs, w+" : source et destination identiques")
		}
		k := strings.ToLower(s.DestShare)
		if k != "" && names[k] {
			errs = append(errs, w+" : partage de destination en double")
		}
		names[k] = true
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, " ; "))
	}
	return nil
}

// Marshal rend le plan en YAML commenté.
func (p *Plan) Marshal() ([]byte, error) {
	b, err := yaml.Marshal(p)
	if err != nil {
		return nil, err
	}
	head := "# Plan de migration Brouette : relire et adapter (destination, nom du partage cible,\n" +
		"# « ignorer: true » pour ne pas migrer un partage) avant « brouette copie --plan … ».\n"
	return append([]byte(head), b...), nil
}
