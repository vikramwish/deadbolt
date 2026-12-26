package sarif

import "encoding/json"

// Report is a minimal SARIF 2.1.0 document compatible with GitHub Code Scanning
// and IDE SARIF viewers, built with zero third-party dependencies.
type Report struct {
	Schema  string `json:"$schema"`
	Version string `json:"version"`
	Runs    []Run  `json:"runs"`
}

// Run represents a single tool execution inside a SARIF report.
type Run struct {
	Tool    Tool     `json:"tool"`
	Results []Result `json:"results"`
}

// Tool wraps the driver descriptor.
type Tool struct {
	Driver Driver `json:"driver"`
}

// Driver describes Deadbolt and its rule definitions.
type Driver struct {
	Name           string `json:"name"`
	Version        string `json:"version"`
	InformationURI string `json:"informationUri"`
	Rules          []Rule `json:"rules,omitempty"`
}

// Rule describes a triggered or defined rule.
type Rule struct {
	ID               string  `json:"id"`
	ShortDescription Message `json:"shortDescription"`
}

// Result records a single finding.
type Result struct {
	RuleID    string     `json:"ruleId"`
	Level     string     `json:"level"`
	Message   Message    `json:"message"`
	Locations []Location `json:"locations,omitempty"`
}

// Message wraps text content.
type Message struct {
	Text string `json:"text"`
}

// Location locates a finding in the repository.
type Location struct {
	PhysicalLocation PhysicalLocation `json:"physicalLocation"`
}

// PhysicalLocation identifies a relative artifact URI.
type PhysicalLocation struct {
	ArtifactLocation ArtifactLocation `json:"artifactLocation"`
}

// ArtifactLocation stores the file URI.
type ArtifactLocation struct {
	URI string `json:"uri"`
}

// NewReport constructs a SARIF 2.1.0 report with Deadbolt metadata.
func NewReport(version string, rules []Rule, results []Result) Report {
	if results == nil {
		results = []Result{}
	}
	return Report{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []Run{
			{
				Tool: Tool{
					Driver: Driver{
						Name:           "Deadbolt",
						Version:        version,
						InformationURI: "https://github.com/vikramwish/deadbolt",
						Rules:          rules,
					},
				},
				Results: results,
			},
		},
	}
}

// MarshalPretty returns indented SARIF JSON suitable for CI uploads.
func (r Report) MarshalPretty() ([]byte, error) {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}
