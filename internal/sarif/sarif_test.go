package sarif_test

import (
	"encoding/json"
	"testing"

	"github.com/vikramwish/deadbolt/internal/sarif"
)

func TestSarifReportSerializesSchema210(t *testing.T) {
	rep := sarif.NewReport("0.2.0",
		[]sarif.Rule{{ID: "git.force-push", ShortDescription: sarif.Message{Text: "Force push"}}},
		[]sarif.Result{{
			RuleID:  "git.force-push",
			Level:   "error",
			Message: sarif.Message{Text: "forced push blocked"},
			Locations: []sarif.Location{{
				PhysicalLocation: sarif.PhysicalLocation{
					ArtifactLocation: sarif.ArtifactLocation{URI: ".github/workflows/ci.yml"},
				},
			}},
		}},
	)
	raw, err := rep.MarshalPretty()
	if err != nil {
		t.Fatal(err)
	}
	var decoded sarif.Report
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Version != "2.1.0" || len(decoded.Runs) != 1 || len(decoded.Runs[0].Results) != 1 {
		t.Fatalf("unexpected SARIF payload: %s", raw)
	}
	if decoded.Runs[0].Tool.Driver.Name != "Deadbolt" {
		t.Fatalf("unexpected driver name: %+v", decoded.Runs[0].Tool.Driver)
	}
}
