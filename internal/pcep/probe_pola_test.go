package pcep

// M0 import probe: verifies that the reused Pola v1.4.0 packages
// (pkg/packet/pcep and pkg/table) can be imported and compiled
// from this module. This is a compile-time probe only; it is not
// part of the M1 session implementation.

import (
	"testing"

	"github.com/nttcom/pola/pkg/packet/pcep"
	"github.com/nttcom/pola/pkg/table"
)

func TestPolaImportProbe(t *testing.T) {
	// Reference one exported symbol from each reused package so the
	// imports are real (not blank) and the packages are linked.
	var _ pcep.Message = (*pcep.OpenMessage)(nil)
	var _ = table.SRPolicy{}
}
