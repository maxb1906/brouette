package plan

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	p := &Plan{Version: 1, Server: `\\SRV`, Destination: `D:\Partages`, Shares: []Share{
		{Name: "Compta", Source: `\\SRV\Compta`, Dest: `D:\Partages\Compta`, DestShare: "Compta"},
		{Name: "Vieux", Source: `\\SRV\Vieux`, Skip: true}}}
	b, err := p.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(t.TempDir(), "plan.yaml")
	os.WriteFile(f, b, 0o644)
	q, err := Load(f)
	if err != nil || len(q.Active()) != 1 {
		t.Fatal(err, q)
	}
	q.Shares = append(q.Shares, Share{Name: "X", Source: `\\SRV\X`, Dest: `relatif`, DestShare: "Compta"})
	if q.Validate() == nil {
		t.Fatal("plan invalide accepté")
	}
}
