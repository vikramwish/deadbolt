package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vikramwish/deadbolt/internal/config"
)

func TestValidateFileCatchesUnknownFieldsAndBadRules(t *testing.T) {
	dir := t.TempDir()
	polPath := filepath.Join(dir, "deadbolt.json")

	// Valid policy passes cleanly.
	if err := config.Save(polPath, config.Default(dir)); err != nil {
		t.Fatal(err)
	}
	known := map[string]bool{"git.force-push": true}
	issues, err := config.ValidateFile(polPath, known)
	if err != nil || len(issues) != 0 {
		t.Fatalf("expected valid default policy, got issues=%v err=%v", issues, err)
	}

	// Unknown JSON field rejected.
	if err := os.WriteFile(polPath, []byte(`{"version":1,"mode":"enforce","typo_field":true}`), 0o644); err != nil {
		t.Fatal(err)
	}
	issues, err = config.ValidateFile(polPath, known)
	if err != nil || len(issues) == 0 || !strings.Contains(issues[0], "typo_field") {
		t.Fatalf("expected unknown field issue, got issues=%v err=%v", issues, err)
	}

	// Unknown disabled_rules ID and invalid glob rejected.
	if err := os.WriteFile(polPath, []byte(`{"version":1,"mode":"enforce","seal_globs":["[bad"],"disabled_rules":["nope.rule"]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	issues, err = config.ValidateFile(polPath, known)
	if err != nil || len(issues) != 2 {
		t.Fatalf("expected 2 validation issues (glob + rule id), got %v err=%v", issues, err)
	}
}
