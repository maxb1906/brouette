package robo

import (
	"strings"
	"testing"
)

func TestArgs(t *testing.T) {
	a := strings.Join(Args(`\\SRV\Compta`, `D:\Partages\Compta`, `C:\log.txt`, 0), " ")
	if strings.Contains(a, "/MIR") || strings.Contains(a, "/PURGE") || !strings.Contains(a, "/COPY:DATSOU") || !strings.Contains(a, "/MT:16") {
		t.Fatal(a)
	}
	if !Interpret(1).OK || !Interpret(3).Extra || Interpret(8).OK || Interpret(16).OK || Interpret(0).Copied {
		t.Fatal("codes")
	}
}
