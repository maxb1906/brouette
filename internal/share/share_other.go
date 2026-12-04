//go:build !windows

package share

import "errors"

var errWin = errors.New("partages SMB : Windows uniquement")

type other struct{}

// System renvoie l'accès réel aux partages (Windows uniquement).
func System() API { return other{} }

func (other) List(string) ([]Share, error)         { return nil, errWin }
func (other) Get(string, string) (Share, error)    { return Share{}, errWin }
func (other) Create(string, Share) error           { return errWin }
func (other) Delete(string, string) error          { return errWin }
func (other) SetSDDL(string, string, string) error { return errWin }
func (other) FileSDDL(string) (string, error)      { return "", errWin }
func (other) Resolve(string) bool                  { return true }
