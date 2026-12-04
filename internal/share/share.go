// Package share lit et crée les partages SMB (NetShare*) et résout les SID.
package share

// Share est un partage.
type Share struct {
	Name   string `json:"name"`
	Path   string `json:"path"`
	Remark string `json:"remark,omitempty"`
	SDDL   string `json:"sddl,omitempty"`
	Type   uint32 `json:"type"`
}

// Special indique un partage d'administration ou spécial (C$, IPC$, ADMIN$,
// imprimantes).
func (s Share) Special() bool {
	return s.Type&0x80000000 != 0 || s.Type&0xff != 0 || (len(s.Name) > 0 && s.Name[len(s.Name)-1] == '$')
}

// API est l'accès aux partages (réel sous Windows, faux en test).
type API interface {
	List(server string) ([]Share, error)
	Get(server, name string) (Share, error)
	Create(server string, s Share) error
	Delete(server, name string) error
	SetSDDL(server, name, sddl string) error
	// FileSDDL lit le descripteur (propriétaire et DACL) d'un fichier.
	FileSDDL(path string) (string, error)
	// Resolve indique si un SID se résout en compte.
	Resolve(sid string) bool
}
