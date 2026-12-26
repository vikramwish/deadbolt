package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"strings"
)

// ValidateFile performs strict schema and semantic validation on a deadbolt.json file,
// rejecting unknown JSON fields, invalid modes, malformed globs, negative size limits,
// and unknown rule IDs when knownRuleIDs is non-empty.
func ValidateFile(filePath string, knownRuleIDs map[string]bool) ([]string, error) {
	raw, err := os.ReadFile(filePath)
	if err != nil {
		return nil, err
	}
	var p Policy
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return []string{fmt.Sprintf("invalid policy JSON: %v", err)}, nil
	}
	var issues []string
	if p.Version != 1 {
		issues = append(issues, fmt.Sprintf("unsupported version %d (expected 1)", p.Version))
	}
	if p.Mode != ModeEnforce && p.Mode != ModeAudit {
		issues = append(issues, fmt.Sprintf("invalid mode %q (expected %q or %q)", p.Mode, ModeEnforce, ModeAudit))
	}
	if p.MaxBlobBytes < 0 {
		issues = append(issues, fmt.Sprintf("max_blob_bytes must be >= 0 (got %d)", p.MaxBlobBytes))
	}
	for _, g := range append(append([]string{}, p.ProtectedGlobs...), p.SealGlobs...) {
		if strings.TrimSpace(g) == "" {
			issues = append(issues, "empty glob entry in policy")
			continue
		}
		// Validate pattern syntax by matching against an empty sample (strip ** first).
		testPat := strings.ReplaceAll(g, "**", "*")
		if _, err := path.Match(testPat, "sample"); err != nil {
			issues = append(issues, fmt.Sprintf("invalid glob pattern %q: %v", g, err))
		}
	}
	if len(knownRuleIDs) > 0 {
		for _, id := range p.DisabledRules {
			if !knownRuleIDs[id] {
				issues = append(issues, fmt.Sprintf("unknown disabled_rules ID %q", id))
			}
		}
	}
	return issues, nil
}
