//go:build windows

package share

import (
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	netapi          = windows.NewLazySystemDLL("netapi32.dll")
	procEnum        = netapi.NewProc("NetShareEnum")
	procGetInfo     = netapi.NewProc("NetShareGetInfo")
	procAdd         = netapi.NewProc("NetShareAdd")
	procDel         = netapi.NewProc("NetShareDel")
	procSetInfo     = netapi.NewProc("NetShareSetInfo")
	procBufferFree  = netapi.NewProc("NetApiBufferFree")
	errMoreData     = uintptr(234)
	maxPreferredLen = uintptr(0xFFFFFFFF)
)

// shareInfo502 : SHARE_INFO_502 (lmshare.h).
type shareInfo502 struct {
	netname     *uint16
	typ         uint32
	remark      *uint16
	permissions uint32
	maxUses     uint32
	currentUses uint32
	path        *uint16
	passwd      *uint16
	reserved    uint32
	sd          *windows.SECURITY_DESCRIPTOR
}

type shareInfo1501 struct {
	reserved uint32
	sd       *windows.SECURITY_DESCRIPTOR
}

type sys struct{}

// System renvoie l'accès Windows aux partages.
func System() API { return sys{} }

func srv(server string) *uint16 {
	if server == "" {
		return nil
	}
	p, _ := windows.UTF16PtrFromString(server)
	return p
}

func from502(i *shareInfo502) Share {
	s := Share{Name: windows.UTF16PtrToString(i.netname), Path: windows.UTF16PtrToString(i.path), Remark: windows.UTF16PtrToString(i.remark), Type: i.typ}
	if i.sd != nil {
		s.SDDL = i.sd.String()
	}
	return s
}

func (sys) List(server string) ([]Share, error) {
	var buf *byte
	var read, total, resume uint32
	r, _, _ := procEnum.Call(uintptr(unsafe.Pointer(srv(server))), 502, uintptr(unsafe.Pointer(&buf)), maxPreferredLen,
		uintptr(unsafe.Pointer(&read)), uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&resume)))
	if r != 0 && r != errMoreData {
		return nil, fmt.Errorf("NetShareEnum %s : %w", server, windows.Errno(r))
	}
	defer procBufferFree.Call(uintptr(unsafe.Pointer(buf)))
	items := unsafe.Slice((*shareInfo502)(unsafe.Pointer(buf)), read)
	out := make([]Share, 0, read)
	for i := range items {
		out = append(out, from502(&items[i]))
	}
	return out, nil
}

func (sys) Get(server, name string) (Share, error) {
	n, _ := windows.UTF16PtrFromString(name)
	var buf *byte
	if r, _, _ := procGetInfo.Call(uintptr(unsafe.Pointer(srv(server))), uintptr(unsafe.Pointer(n)), 502, uintptr(unsafe.Pointer(&buf))); r != 0 {
		return Share{}, fmt.Errorf("NetShareGetInfo %s : %w", name, windows.Errno(r))
	}
	defer procBufferFree.Call(uintptr(unsafe.Pointer(buf)))
	return from502((*shareInfo502)(unsafe.Pointer(buf))), nil
}

func (sys) Create(server string, s Share) error {
	n, _ := windows.UTF16PtrFromString(s.Name)
	p, _ := windows.UTF16PtrFromString(s.Path)
	rm, _ := windows.UTF16PtrFromString(s.Remark)
	info := shareInfo502{netname: n, typ: 0, remark: rm, maxUses: 0xFFFFFFFF, path: p}
	if s.SDDL != "" {
		sd, err := windows.SecurityDescriptorFromString(s.SDDL)
		if err != nil {
			return fmt.Errorf("SDDL du partage %s : %w", s.Name, err)
		}
		info.sd = sd
	}
	var parmErr uint32
	if r, _, _ := procAdd.Call(uintptr(unsafe.Pointer(srv(server))), 502, uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(&parmErr))); r != 0 {
		return fmt.Errorf("NetShareAdd %s : %w (paramètre %d)", s.Name, windows.Errno(r), parmErr)
	}
	return nil
}

func (sys) Delete(server, name string) error {
	n, _ := windows.UTF16PtrFromString(name)
	if r, _, _ := procDel.Call(uintptr(unsafe.Pointer(srv(server))), uintptr(unsafe.Pointer(n)), 0); r != 0 {
		return fmt.Errorf("NetShareDel %s : %w", name, windows.Errno(r))
	}
	return nil
}

func (sys) SetSDDL(server, name, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	n, _ := windows.UTF16PtrFromString(name)
	info := shareInfo1501{sd: sd}
	var parmErr uint32
	if r, _, _ := procSetInfo.Call(uintptr(unsafe.Pointer(srv(server))), uintptr(unsafe.Pointer(n)), 1501, uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(&parmErr))); r != 0 {
		return fmt.Errorf("NetShareSetInfo %s : %w", name, windows.Errno(r))
	}
	return nil
}

func (sys) FileSDDL(path string) (string, error) {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return "", err
	}
	if sd == nil {
		return "", errors.New("descripteur vide")
	}
	return sd.String(), nil
}

func (sys) Resolve(sid string) bool {
	s, err := windows.StringToSid(sid)
	if err != nil {
		return false
	}
	_, _, _, err = s.LookupAccount("")
	return err == nil
}
