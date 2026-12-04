// Package sddl analyse la partie DACL d'un descripteur de sécurité SDDL pour
// repérer les anomalies utiles à une migration : héritage rompu, refus
// explicites, écriture pour Tout le monde / Utilisateurs authentifiés, SID
// non résolus.
package sddl

import (
	"strconv"
	"strings"
)

// ACE est une entrée de contrôle d'accès.
type ACE struct {
	Type   string // A (autorisé), D (refusé), …
	Flags  string // OI, CI, ID (hérité)…
	Rights string // FA, FW, 0x1301bf…
	SID    string // WD, AU, S-1-5-21-…
}

// DACL est une DACL analysée.
type DACL struct {
	Protected bool // D:P : héritage rompu
	ACEs      []ACE
}

// Parse lit la DACL d'une chaîne SDDL (sans DACL : DACL vide).
func Parse(s string) DACL {
	var d DACL
	i := strings.Index(s, "D:")
	if i < 0 {
		return d
	}
	rest := s[i+2:]
	// Drapeaux de la DACL avant la première parenthèse.
	p := strings.IndexByte(rest, '(')
	flags := rest
	if p >= 0 {
		flags = rest[:p]
	}
	d.Protected = strings.Contains(flags, "P")
	for p >= 0 && p < len(rest) && rest[p] == '(' {
		e := strings.IndexByte(rest[p:], ')')
		if e < 0 {
			break
		}
		f := strings.Split(rest[p+1:p+e], ";")
		if len(f) >= 6 {
			d.ACEs = append(d.ACEs, ACE{Type: f[0], Flags: f[1], Rights: f[2], SID: f[5]})
		}
		p += e + 1
	}
	return d
}

// Inherited indique une ACE héritée.
func (a ACE) Inherited() bool { return strings.Contains(a.Flags, "ID") }

// Writes indique des droits d'écriture ou de modification.
func (a ACE) Writes() bool {
	r := a.Rights
	if strings.HasPrefix(strings.ToLower(r), "0x") {
		v, err := strconv.ParseUint(r[2:], 16, 32)
		if err != nil {
			return false
		}
		// FILE_WRITE_DATA, FILE_APPEND_DATA, DELETE, WRITE_DAC, WRITE_OWNER, GENERIC_ALL, GENERIC_WRITE
		return v&(0x2|0x4|0x10000|0x40000|0x80000|0x10000000|0x40000000) != 0
	}
	for i := 0; i+1 < len(r); i += 2 {
		switch r[i : i+2] {
		case "FA", "FW", "GA", "GW", "WD", "WO", "SD", "DC", "CC", "WP":
			return true
		}
	}
	return false
}

// Broad indique un groupe très large (Tout le monde, Utilisateurs
// authentifiés, Utilisateurs, Utilisateurs du domaine, Anonyme).
func Broad(sid string) bool {
	switch sid {
	case "WD", "AU", "BU", "DU", "AN", "S-1-1-0", "S-1-5-11", "S-1-5-32-545", "S-1-5-7":
		return true
	}
	return strings.HasPrefix(sid, "S-1-5-21-") && strings.HasSuffix(sid, "-513")
}

// Anomalies relevées sur une DACL.
type Anomalies struct {
	Protected   bool     `json:"protected"`
	Deny        bool     `json:"deny"`
	BroadWrite  []string `json:"broad_write,omitempty"`
	Unresolved  []string `json:"unresolved,omitempty"`
	ExplicitAce int      `json:"explicit_aces"`
}

// Any indique au moins une anomalie.
func (a Anomalies) Any() bool {
	return a.Protected || a.Deny || len(a.BroadWrite) > 0 || len(a.Unresolved) > 0
}

// Analyze relève les anomalies ; resolve (facultatif) indique si un SID
// numérique se résout en compte.
func Analyze(d DACL, resolve func(sid string) bool) Anomalies {
	var a Anomalies
	a.Protected = d.Protected
	seen := map[string]bool{}
	for _, e := range d.ACEs {
		if !e.Inherited() {
			a.ExplicitAce++
		}
		if e.Type == "D" {
			a.Deny = true
		}
		if e.Type == "A" && Broad(e.SID) && e.Writes() && !seen["w"+e.SID] {
			seen["w"+e.SID] = true
			a.BroadWrite = append(a.BroadWrite, e.SID)
		}
		if strings.HasPrefix(e.SID, "S-1-5-21-") && resolve != nil && !seen["u"+e.SID] && !resolve(e.SID) {
			seen["u"+e.SID] = true
			a.Unresolved = append(a.Unresolved, e.SID)
		}
	}
	return a
}

// ReadOnly renvoie la DACL d'un partage où chaque droit d'écriture est
// réduit à la lecture (bascule : source en lecture seule).
func ReadOnly(s string) string {
	d := Parse(s)
	i := strings.Index(s, "D:")
	if i < 0 {
		return s
	}
	var b strings.Builder
	b.WriteString(s[:i+2])
	if d.Protected {
		b.WriteString("P")
	}
	for _, e := range d.ACEs {
		r := e.Rights
		if e.Type == "A" && e.Writes() {
			r = "0x1200a9" // lecture et exécution
		}
		b.WriteString("(" + e.Type + ";" + e.Flags + ";" + r + ";;;" + e.SID + ")")
	}
	return b.String()
}
