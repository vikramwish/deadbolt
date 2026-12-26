package config_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/vikramwish/deadbolt/internal/config"
)

func TestDefaultPolicySaveAndLoad(t *testing.T) {
	repo := t.TempDir()
	pol := config.Default(repo)
	if pol.Mode != config.ModeEnforce {
		t.Fatalf("expected default mode %q, got %q", config.ModeEnforce, pol.Mode)
	}
	if pol.Version != 1 {
		t.Fatalf("expected version 1, got %d", pol.Version)
	}
	if len(pol.ProtectedGlobs) == 0 || len(pol.SealGlobs) == 0 {
		t.Fatal("expected default protected and seal globs")
	}

	path := filepath.Join(repo, "deadbolt.json")
	if err := config.Save(path, pol); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	loaded, err := config.Load(path, repo)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if loaded.RepoID != pol.RepoID {
		t.Fatalf("expected RepoID %q, got %q", pol.RepoID, loaded.RepoID)
	}
}

func TestLoadMissingPolicyFallsBackToDefault(t *testing.T) {
	repo := t.TempDir()
	pol, err := config.Load(filepath.Join(repo, "deadbolt.json"), repo)
	if err != nil {
		t.Fatalf("expected fallback default without error, got %v", err)
	}
	if pol.Mode != config.ModeEnforce {
		t.Fatalf("expected enforce mode, got %q", pol.Mode)
	}
}

func TestLoadInvalidModeReturnsError(t *testing.T) {
	repo := t.TempDir()
	path := filepath.Join(repo, "deadbolt.json")
	if err := os.WriteFile(path, []byte(`{"version":1,"mode":"yolo"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Load(path, repo); err == nil {
		t.Fatal("expected error for invalid mode")
	}
}

func TestResolveHomeRespectsEnv(t *testing.T) {
	custom := t.TempDir()
	t.Setenv("DEADBOLT_HOME", custom)
	got, err := config.ResolveHome()
	if err != nil {
		t.Fatalf("ResolveHome failed: %v", err)
	}
	if got != custom {
		t.Fatalf("expected %q, got %q", custom, got)
	}
}
