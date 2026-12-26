package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/vikramwish/deadbolt/internal/crypto"
)

func cmdExportAudit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("export-audit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repoFlag := fs.String("repo", "", "repository directory")
	outPath := fs.String("out", "", "output file path")
	format := fs.String("format", "jsonl", "export format: jsonl or csv")
	since := fs.Int("since", 0, "only include entries with seq >= N")
	allowTampered := fs.Bool("allow-tampered", false, "export forensic snapshot even if ledger verification fails")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if *outPath == "" {
		fmt.Fprintln(stderr, "specify --out PATH")
		return 1
	}
	fmtName := strings.ToLower(*format)
	if fmtName != "jsonl" && fmtName != "csv" {
		fmt.Fprintf(stderr, "unsupported format %q (expected jsonl or csv)\n", *format)
		return 1
	}
	ctx, err := openContext(*repoFlag)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	rep, err := ctx.ledger.Verify()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if !rep.Valid && !*allowTampered {
		fmt.Fprintf(stderr, "refusing to export tampered ledger (broken at seq %d: %s); pass --allow-tampered for forensic dump\n", rep.BrokenSeq, rep.Reason)
		return 2
	}
	entries, err := ctx.ledger.Read()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}

	var buf bytes.Buffer
	exported := 0
	if fmtName == "jsonl" {
		enc := json.NewEncoder(&buf)
		for _, e := range entries {
			if e.Seq < *since {
				continue
			}
			if err := enc.Encode(e); err != nil {
				fmt.Fprintln(stderr, err)
				return 1
			}
			exported++
		}
	} else {
		cw := csv.NewWriter(&buf)
		_ = cw.Write([]string{"seq", "timestamp", "event_type", "decision", "rule_id", "severity", "tool", "summary", "target", "entry_hash", "key_id"})
		for _, e := range entries {
			if e.Seq < *since {
				continue
			}
			_ = cw.Write([]string{
				strconv.Itoa(e.Seq), e.Timestamp, e.EventType, e.Decision, e.RuleID, e.Severity,
				e.Tool, e.Summary, e.Target, e.EntryHash, e.KeyID,
			})
			exported++
		}
		cw.Flush()
		if err := cw.Error(); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
	}

	if err := crypto.WriteFileAtomic(*outPath, buf.Bytes(), 0o600); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintf(stdout, "Exported %d audit entries (%s, ledger_valid=%v) to %s\n", exported, fmtName, rep.Valid, *outPath)
	return 0
}
