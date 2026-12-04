package sddl

import "testing"

func TestAnalyze(t *testing.T) {
	s := "O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;0x1301bf;;;WD)(D;OICI;FW;;;S-1-5-21-1-2-3-1105)(A;OICIID;FR;;;BU)(A;;FA;;;S-1-5-21-1-2-3-9999)"
	d := Parse(s)
	if !d.Protected || len(d.ACEs) != 5 {
		t.Fatalf("%+v", d)
	}
	a := Analyze(d, func(sid string) bool { return sid != "S-1-5-21-1-2-3-9999" })
	if !a.Deny || len(a.BroadWrite) != 1 || a.BroadWrite[0] != "WD" || len(a.Unresolved) != 1 || a.ExplicitAce != 4 || !a.Any() {
		t.Fatalf("%+v", a)
	}
	if Analyze(Parse("D:AI(A;OICIID;FA;;;BA)"), nil).Any() {
		t.Fatal("DACL saine")
	}
}

func TestReadOnly(t *testing.T) {
	got := ReadOnly("D:(A;;FA;;;WD)(A;;0x1200a9;;;BU)")
	if got != "D:(A;;0x1200a9;;;WD)(A;;0x1200a9;;;BU)" {
		t.Fatal(got)
	}
	if !(ACE{Rights: "0x1301bf"}).Writes() || (ACE{Rights: "0x1200a9"}).Writes() || !(ACE{Rights: "GRGW"}).Writes() {
		t.Fatal("droits")
	}
}
