// Package robo construit les arguments de robocopy pour une copie qui
// conserve les ACL sans jamais supprimer sur la destination, et interprète
// son code de sortie (masque de bits).
package robo

import "fmt"

// Args renvoie les arguments de robocopy. Jamais /MIR ni /PURGE.
func Args(src, dst, log string, threads int) []string {
	if threads <= 0 {
		threads = 16
	}
	return []string{src, dst, "/E", "/COPY:DATSOU", "/DCOPY:DAT", "/B", "/R:1", "/W:1", "/XJ",
		fmt.Sprintf("/MT:%d", threads), "/NP", "/NDL", "/UNILOG:" + log, "/TEE"}
}

// Result est l'interprétation d'un code de sortie robocopy.
type Result struct {
	OK       bool   `json:"ok"`
	Copied   bool   `json:"copied"`
	Extra    bool   `json:"extra"`
	Mismatch bool   `json:"mismatch"`
	Failed   bool   `json:"failed"`
	Label    string `json:"label"`
}

// Interpret : bits 1 copiés, 2 en trop, 4 différences, 8 échecs, 16 erreur grave.
func Interpret(code int) Result {
	r := Result{Copied: code&1 != 0, Extra: code&2 != 0, Mismatch: code&4 != 0, Failed: code&8 != 0}
	r.OK = code < 8
	switch {
	case code&16 != 0:
		r.Label = "erreur grave (aucune copie : droits, chemin)"
	case r.Failed:
		r.Label = "des fichiers n'ont pas pu être copiés (voir le journal)"
	case r.Mismatch:
		r.Label = "copie terminée, différences détectées"
	case r.Copied:
		r.Label = "fichiers copiés"
	default:
		r.Label = "rien à copier (déjà à jour)"
	}
	return r
}
