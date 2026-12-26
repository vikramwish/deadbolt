package demo_test

import (
	"testing"

	"github.com/vikramwish/deadbolt/internal/demo"
	"github.com/vikramwish/deadbolt/internal/ledger"
)

func TestBuildStateProducesValidHashChain(t *testing.T) {
	st := demo.BuildState()
	if !st.DemoMode || len(st.Entries) < 8 {
		t.Fatalf("expected populated demo state, got %d entries", len(st.Entries))
	}
	rep := ledger.VerifyEntries(st.Entries, nil)
	if !rep.Valid || rep.Count != len(st.Entries) {
		t.Fatalf("expected demo ledger hash chain to verify cleanly, got %+v", rep)
	}
	if len(st.Rules) < 20 {
		t.Fatalf("expected full rule catalog in demo state, got %d", len(st.Rules))
	}
}
