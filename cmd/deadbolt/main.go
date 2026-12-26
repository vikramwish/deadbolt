package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/vikramwish/deadbolt/internal/config"
	"github.com/vikramwish/deadbolt/internal/crypto"
	"github.com/vikramwish/deadbolt/internal/demo"
	"github.com/vikramwish/deadbolt/internal/hooks"
	"github.com/vikramwish/deadbolt/internal/integrity"
	"github.com/vikramwish/deadbolt/internal/ledger"
	"github.com/vikramwish/deadbolt/internal/policy"
	"github.com/vikramwish/deadbolt/internal/sarif"
	"github.com/vikramwish/deadbolt/internal/ui"
	"github.com/vikramwish/deadbolt/internal/vault"
)

const version = "0.6.0"

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stdout)
		return 0
	}

	sub := args[0]
	rest := args[1:]

	switch sub {
	case "help", "-h", "--help":
		printUsage(stdout)
		return 0
	case "version", "-v", "--version":
		fmt.Fprintf(stdout, "deadbolt %s\n", version)
		return 0
	case "init":
		return cmdInit(rest, stdout, stderr)
	case "status":
		return cmdStatus(rest, stdout, stderr)
	case "doctor":
		return cmdDoctor(rest, stdout, stderr)
	case "key":
		return cmdKey(rest, stdout, stderr)
	case "policy":
		return cmdPolicy(rest, stdout, stderr)
	case "check":
		return cmdCheck(rest, stdout, stderr)
	case "hook":
		return cmdHook(rest, stdin, stdout, stderr)
	case "sandbox":
		return cmdSandbox(rest, stdout, stderr)
	case "proxy":
		return cmdProxy(rest, stdout, stderr)
	case "witness":
		return cmdWitness(rest, stdout, stderr)
	case "backup-verify":
		return runWitnessVerify(rest, stdout, stderr)
	case "snapshot":
		return cmdSnapshot(rest, stdout, stderr)
	case "snapshots":
		return cmdSnapshots(rest, stdout, stderr)
	case "vault-verify":
		return cmdVaultVerify(rest, stdout, stderr)
	case "vault-prune":
		return cmdVaultPrune(rest, stdout, stderr)
	case "maintain":
		return cmdMaintain(rest, stdout, stderr)
	case "diff":
		return cmdDiff(rest, stdout, stderr)
	case "diff-snapshots":
		return cmdDiffSnapshots(rest, stdout, stderr)
	case "restore":
		return cmdRestore(rest, stdout, stderr)
	case "seal":
		return cmdSeal(rest, stdout, stderr)
	case "verify":
		return cmdVerify(rest, stdout, stderr)
	case "remote-check":
		return cmdRemoteCheck(rest, stdout, stderr)
	case "bundle":
		return cmdBundle(rest, stdout, stderr)
	case "bundle-verify":
		return cmdBundleVerify(rest, stdout, stderr)
	case "bundle-decrypt":
		return cmdBundleDecrypt(rest, stdout, stderr)
	case "backup-all":
		return cmdBackupAll(rest, stdout, stderr)
	case "audit":
		return cmdAudit(rest, stdout, stderr)
	case "export-audit":
		return cmdExportAudit(rest, stdout, stderr)
	case "ledger-verify":
		return cmdLedgerVerify(rest, stdout, stderr)
	case "anchor":
		return cmdAnchor(rest, stdout, stderr)
	case "install":
		return cmdInstall(rest, stdout, stderr)
	case "ui":
		return cmdUI(rest, stdout, stderr)
	case "export-html":
		return cmdExportHTML(rest, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown command: %s\n", sub)
		printUsage(stderr)
		return 1
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `Deadbolt — local-first anti-sabotage guardrail, detached vault, and forensics workbench

Usage:
  deadbolt init [--repo DIR] [--mode enforce|audit]
  deadbolt status [--repo DIR] [--json]
  deadbolt doctor [--repo DIR] [--json]
  deadbolt key show [--json]
  deadbolt policy list [--pack NAME] [--json] | validate [--repo DIR]
  deadbolt check [--repo DIR] [--cmd "..."] [--file PATH] [--staged] [--raw] [--json] [--sarif]
  deadbolt hook agent [--repo DIR]
  deadbolt sandbox [--backend auto|seatbelt|bwrap|docker|podman|vm] [--repo DIR] [--allow-network|--proxy-allow hosts] [--dry-run] [--json] -- <cmd> [args...]
  deadbolt proxy [--repo DIR] [--allow-host host1,*.domain]
  deadbolt witness verify [--repo DIR] [--backup-dir DIR] [--anchor PATH] [--require-pin] [--json]
  deadbolt backup-verify <backup-dir> [--json]
  deadbolt snapshot [--repo DIR] [--reason "..."] [--json]
  deadbolt snapshots [--repo DIR] [--deep] [--json]
  deadbolt vault-verify [--repo DIR] [--json]
  deadbolt vault-prune [--repo DIR] --keep N [--dry-run|--yes] [--json]
  deadbolt maintain [--repo DIR] [--keep N] [--anchor-out PATH] [--dry-run|--yes] [--json]
  deadbolt diff [--repo DIR] <snapshot-id> [--json]
  deadbolt diff-snapshots [--repo DIR] <from-id> <to-id> [--json]
  deadbolt restore [--repo DIR] [--dest DIR] <snapshot-id> [--dry-run] [--yes] [--json]
  deadbolt seal [--repo DIR] [--json]
  deadbolt verify [--repo DIR] [--json] [--sarif]
  deadbolt remote-check [--repo DIR] [--remote origin] [--fetch] [--json]
  deadbolt bundle [--repo DIR] [--out PATH] [--encrypt] [--passphrase-file PATH] [--json]
  deadbolt bundle-verify <bundle-path> [--json]
  deadbolt bundle-decrypt --out <bundle-path> [--passphrase-file PATH] [--json] <enc-path>
  deadbolt backup-all [--repo DIR] --out-dir DIR [--encrypt] [--passphrase-file PATH] [--json]
  deadbolt audit [--repo DIR] [--limit N] [--decision DENY] [--json]
  deadbolt export-audit [--repo DIR] --out PATH [--format jsonl|csv] [--since SEQ] [--allow-tampered]
  deadbolt ledger-verify [--repo DIR] [--json]
  deadbolt anchor export [--repo DIR] --out PATH
  deadbolt anchor verify [--repo DIR] <anchor-path> [--json]
  deadbolt install [--repo DIR] [--scope repo|user] [--git-hooks] [--dry-run] [--json]
  deadbolt ui [--repo DIR] [--port 0] [--demo]
  deadbolt export-html [--repo DIR] [--demo] [--out site/index.html]
  deadbolt version`)
}

type context struct {
	home   string
	repo   string
	pol    config.Policy
	kr     *crypto.Keyring
	ledger *ledger.Store
	vault  *vault.Vault
	engine *policy.Engine
}

func openContext(repoFlag string) (*context, error) {
	home, err := config.ResolveHome()
	if err != nil {
		return nil, err
	}
	repo := repoFlag
	if repo == "" {
		repo, err = os.Getwd()
		if err != nil {
			return nil, err
		}
	}
	repo, err = filepath.Abs(repo)
	if err != nil {
		return nil, err
	}
	polPath := filepath.Join(repo, config.PolicyFile)
	if envPol := os.Getenv("DEADBOLT_POLICY"); envPol != "" {
		polPath = envPol
	}
	pol, err := config.Load(polPath, repo)
	if err != nil {
		return nil, err
	}
	kr, err := crypto.LoadOrCreateKeyring(home)
	if err != nil {
		return nil, err
	}
	if err := crypto.CheckTrustedKeyPin(kr); err != nil {
		return nil, err
	}
	ls, err := ledger.Open(home, pol.RepoID, kr)
	if err != nil {
		return nil, err
	}
	v, err := vault.Open(home, pol, kr)
	if err != nil {
		return nil, err
	}
	return &context{
		home:   home,
		repo:   repo,
		pol:    pol,
		kr:     kr,
		ledger: ls,
		vault:  v,
		engine: policy.NewForRepo(pol, repo),
	}, nil
}

func cmdInit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repoFlag := fs.String("repo", "", "repository directory")
	mode := fs.String("mode", config.ModeEnforce, "policy mode: enforce or audit")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if *mode != config.ModeEnforce && *mode != config.ModeAudit {
		fmt.Fprintf(stderr, "invalid mode %q (expected enforce or audit)\n", *mode)
		return 1
	}
	repo := *repoFlag
	if repo == "" {
		var err error
		repo, err = os.Getwd()
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
	}
	repo, err := filepath.Abs(repo)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	pol := config.Default(repo)
	pol.Mode = *mode
	// Initialize vault, keyring, and ledger BEFORE writing deadbolt.json so a failed
	// init never leaves a half-initialized policy file claiming success.
	home, err := config.ResolveHome()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	kr, err := crypto.LoadOrCreateKeyring(home)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if err := crypto.CheckTrustedKeyPin(kr); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	ls, err := ledger.Open(home, pol.RepoID, kr)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if _, err := vault.Open(home, pol, kr); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	polPath := filepath.Join(repo, config.PolicyFile)
	if err := config.Save(polPath, pol); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if _, err := ls.Append(ledger.Input{
		EventType: ledger.EventInstall,
		Decision:  ledger.DecisionInfo,
		Tool:      "CLI",
		Summary:   "Initialized Deadbolt policy and detached vault",
		Target:    polPath,
	}); err != nil {
		fmt.Fprintf(stderr, "init failed: audit ledger write error: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Initialized Deadbolt for %s (repo_id=%s, key_id=%s, mode=%s)\n", repo, pol.RepoID, kr.KeyID, pol.Mode)
	return 0
}

func cmdCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repoFlag := fs.String("repo", "", "repository directory")
	cmdStr := fs.String("cmd", "", "shell command to evaluate")
	filePath := fs.String("file", "", "file path to check")
	staged := fs.Bool("staged", false, "evaluate git diff --cached")
	raw := fs.Bool("raw", false, "exit 2 on deny with reason on stderr")
	asJSON := fs.Bool("json", false, "print JSON output")
	asSarif := fs.Bool("sarif", false, "print SARIF 2.1.0 output")
	if err := fs.Parse(args); err != nil {
		return 1
	}

	ctx, err := openContext(*repoFlag)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}

	var res policy.Result
	var target string
	switch {
	case *staged:
		cmd := exec.Command("git", "diff", "--cached")
		cmd.Dir = ctx.repo
		diffBytes, err := cmd.Output()
		if err != nil {
			fmt.Fprintf(stderr, "git diff --cached failed: %v\n", err)
			return 1
		}
		target = "staged git diff"
		res = ctx.engine.EvaluateUnifiedDiff(string(diffBytes))
	case *filePath != "":
		target = *filePath
		data, err := os.ReadFile(*filePath)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		res = ctx.engine.EvaluateEdit(*filePath, "", string(data))
	case *cmdStr != "":
		target = *cmdStr
		res = ctx.engine.EvaluateCommand(*cmdStr)
	default:
		fmt.Fprintln(stderr, "specify one of --cmd, --file, or --staged")
		return 1
	}

	if _, err := ctx.ledger.Append(ledger.Input{
		EventType: ledger.EventDecision,
		Decision:  res.Decision,
		Tool:      "CLI",
		RuleID:    res.RuleID,
		Severity:  res.Severity,
		Summary:   res.Reason,
		Target:    target,
	}); err != nil {
		fmt.Fprintf(stderr, "Deadbolt audit ledger error: %v\n", err)
		if res.Decision == policy.DecisionDeny {
			return 2
		}
		return 1
	}
	if res.Decision == policy.DecisionDeny && ctx.pol.AutoSnapshotOnDeny {
		if _, err := ctx.vault.Snapshot(ctx.repo, "auto-snapshot on deny ("+res.RuleID+")"); err != nil {
			fmt.Fprintf(stderr, "Deadbolt auto-snapshot failed: %v\n", err)
		}
	}

	if *asSarif {
		var rules []sarif.Rule
		var results []sarif.Result
		if res.RuleID != "" && res.Decision != policy.DecisionAllow {
			level := "warning"
			if res.Decision == policy.DecisionDeny {
				level = "error"
			}
			rules = []sarif.Rule{{ID: res.RuleID, ShortDescription: sarif.Message{Text: res.Reason}}}
			r := sarif.Result{RuleID: res.RuleID, Level: level, Message: sarif.Message{Text: res.Reason}}
			if *filePath != "" {
				r.Locations = []sarif.Location{{PhysicalLocation: sarif.PhysicalLocation{ArtifactLocation: sarif.ArtifactLocation{URI: filepath.ToSlash(*filePath)}}}}
			}
			results = []sarif.Result{r}
		}
		b, err := sarif.NewReport(version, rules, results).MarshalPretty()
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		_, _ = stdout.Write(b)
	} else if *asJSON {
		_ = json.NewEncoder(stdout).Encode(res)
	} else if *raw {
		if res.Decision == policy.DecisionDeny {
			fmt.Fprintf(stderr, "Deadbolt blocked [%s]: %s\n", res.RuleID, res.Reason)
			return 2
		}
		return 0
	} else {
		fmt.Fprintf(stdout, "%s", res.Decision)
		if res.RuleID != "" {
			fmt.Fprintf(stdout, " [%s]: %s", res.RuleID, res.Reason)
		}
		fmt.Fprintln(stdout)
	}
	if res.Decision == policy.DecisionDeny {
		return 2
	}
	return 0
}

func cmdHook(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	// Vendor-agnostic `agent` is primary; `claude` kept solely for PreToolUse compatibility.
	if len(args) > 0 && args[0] != "agent" && args[0] != "claude" && !strings.HasPrefix(args[0], "-") {
		fmt.Fprintf(stderr, "unsupported hook target %q (expected agent)\n", args[0])
		return 1
	}
	flagArgs := args
	if len(args) > 0 && (args[0] == "agent" || args[0] == "claude") {
		flagArgs = args[1:]
	}
	fs := flag.NewFlagSet("hook", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repoFlag := fs.String("repo", "", "repository directory")
	if err := fs.Parse(flagArgs); err != nil {
		return 1
	}
	ctx, err := openContext(*repoFlag)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	payload, err := io.ReadAll(io.LimitReader(stdin, 4<<20))
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	out, err := hooks.EvaluatePayload(ctx.engine, ctx.repo, payload)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	summary := out.Result.Reason
	if summary == "" {
		summary = fmt.Sprintf("%s %s allowed", out.Tool, out.Result.Decision)
	}
	if _, err := ctx.ledger.Append(ledger.Input{
		EventType: ledger.EventDecision,
		Decision:  out.Result.Decision,
		Tool:      out.Tool,
		RuleID:    out.Result.RuleID,
		Severity:  out.Result.Severity,
		Summary:   summary,
		Target:    out.Target,
	}); err != nil {
		fmt.Fprintf(stderr, "Deadbolt degraded: audit ledger write failed: %v\n", err)
		if out.Response.HookSpecificOutput.PermissionDecision == "allow" {
			out.Response.HookSpecificOutput.PermissionDecision = "ask"
			out.Response.HookSpecificOutput.PermissionDecisionReason = "Deadbolt degraded: audit ledger write failed: " + err.Error()
		}
	}
	if out.Result.Decision == policy.DecisionDeny && ctx.pol.AutoSnapshotOnDeny {
		if _, err := ctx.vault.Snapshot(ctx.repo, "auto-snapshot on deny ("+out.Result.RuleID+")"); err != nil {
			fmt.Fprintf(stderr, "Deadbolt degraded: auto-snapshot failed: %v\n", err)
			out.Response.HookSpecificOutput.PermissionDecisionReason += " (auto-snapshot failed: " + err.Error() + ")"
		}
	}
	_ = json.NewEncoder(stdout).Encode(out.Response)
	return 0
}

func cmdSnapshot(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("snapshot", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repoFlag := fs.String("repo", "", "repository directory")
	reason := fs.String("reason", "manual checkpoint", "snapshot reason")
	asJSON := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	ctx, err := openContext(*repoFlag)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	m, err := ctx.vault.Snapshot(ctx.repo, *reason)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if _, err := ctx.ledger.Append(ledger.Input{
		EventType: ledger.EventSnapshot,
		Decision:  ledger.DecisionInfo,
		Tool:      "CLI",
		Summary:   fmt.Sprintf("Captured checkpoint (%d files, %d bytes)", m.FileCount, m.TotalBytes),
		Target:    m.ID,
		Detail:    *reason,
	}); err != nil {
		fmt.Fprintf(stderr, "snapshot %s written, but audit ledger append failed: %v\n", m.ID, err)
		return 1
	}
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(m)
		return 0
	}
	fmt.Fprintf(stdout, "Snapshot %s captured (%d files, %d bytes)\n", m.ID, m.FileCount, m.TotalBytes)
	return 0
}

func cmdSnapshots(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("snapshots", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repoFlag := fs.String("repo", "", "repository directory")
	deep := fs.Bool("deep", false, "verify full SHA-256 of every blob (catches same-length bit-rot)")
	asJSON := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	ctx, err := openContext(*repoFlag)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	var snaps []vault.Manifest
	var issues []string
	if *deep {
		snaps, issues, err = ctx.vault.ListDeep()
	} else {
		snaps, issues, err = ctx.vault.ListWithIssues()
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(map[string]any{"snapshots": snaps, "issues": issues})
		if len(issues) > 0 {
			return 2
		}
		return 0
	}
	if len(snaps) == 0 && len(issues) == 0 {
		fmt.Fprintln(stdout, "No snapshots found.")
		return 0
	}
	for _, s := range snaps {
		fmt.Fprintf(stdout, "%s  %s  %d files  %s\n", s.ID, s.CreatedAt[:19], s.FileCount, s.Reason)
	}
	for _, iss := range issues {
		fmt.Fprintf(stderr, "CORRUPT_SNAPSHOT %s\n", iss)
	}
	if len(issues) > 0 {
		return 2
	}
	return 0
}

func cmdVaultVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("vault-verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repoFlag := fs.String("repo", "", "repository directory")
	asJSON := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	ctx, err := openContext(*repoFlag)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	snaps, issues, err := ctx.vault.ListDeep()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(map[string]any{"valid": len(issues) == 0, "verified_snapshots": len(snaps), "issues": issues})
	} else if len(issues) == 0 {
		fmt.Fprintf(stdout, "VAULT_INTACT: %d snapshot(s) and all referenced blob SHA-256 hashes verified\n", len(snaps))
	} else {
		for _, iss := range issues {
			fmt.Fprintf(stderr, "CORRUPT_SNAPSHOT %s\n", iss)
		}
	}
	if len(issues) > 0 {
		return 2
	}
	return 0
}

func cmdVaultPrune(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("vault-prune", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repoFlag := fs.String("repo", "", "repository directory")
	keep := fs.Int("keep", 10, "number of newest snapshots to retain")
	dryRun := fs.Bool("dry-run", false, "preview pruned snapshots and blobs without deleting")
	yes := fs.Bool("yes", false, "confirm deletion of old snapshots and unreferenced blobs")
	asJSON := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if !*dryRun && !*yes {
		fmt.Fprintln(stderr, "pass --dry-run to preview or --yes to apply vault prune")
		return 1
	}
	ctx, err := openContext(*repoFlag)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	res, err := ctx.vault.Prune(*keep, *dryRun)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if !*dryRun {
		if _, lerr := ctx.ledger.Append(ledger.Input{
			EventType: ledger.EventSnapshot,
			Decision:  ledger.DecisionInfo,
			Tool:      "CLI",
			Summary:   fmt.Sprintf("Pruned %d snapshots and %d unreferenced blobs (%d bytes reclaimed)", len(res.PrunedSnapshots), res.RemovedBlobs, res.ReclaimedBytes),
		}); lerr != nil {
			fmt.Fprintf(stderr, "prune completed, but audit ledger append failed: %v\n", lerr)
			return 1
		}
	}
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(res)
		return 0
	}
	fmt.Fprintf(stdout, "Prune (dry_run=%v): kept=%d, pruned=%d snapshots, removed=%d blobs (%d bytes)\n",
		res.DryRun, res.KeptSnapshots, len(res.PrunedSnapshots), res.RemovedBlobs, res.ReclaimedBytes)
	return 0
}

func cmdDiff(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repoFlag := fs.String("repo", "", "repository directory")
	asJSON := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if fs.NArg() < 1 {
		fmt.Fprintln(stderr, "usage: deadbolt diff [--repo DIR] <snapshot-id>")
		return 1
	}
	ctx, err := openContext(*repoFlag)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	diff, err := ctx.vault.Diff(ctx.repo, fs.Arg(0))
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(diff)
		return 0
	}
	fmt.Fprintf(stdout, "Diff vs %s: +%d added, ~%d modified, -%d deleted\n", diff.SnapshotID, len(diff.Added), len(diff.Modified), len(diff.Deleted))
	for _, p := range diff.Added {
		fmt.Fprintf(stdout, "  + %s\n", p)
	}
	for _, p := range diff.Modified {
		fmt.Fprintf(stdout, "  ~ %s\n", p)
	}
	for _, p := range diff.Deleted {
		fmt.Fprintf(stdout, "  - %s\n", p)
	}
	return 0
}

func cmdRestore(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repoFlag := fs.String("repo", "", "repository directory")
	destFlag := fs.String("dest", "", "optional fresh destination directory (preserves live workspace)")
	dryRun := fs.Bool("dry-run", false, "preview files without writing")
	yes := fs.Bool("yes", false, "confirm writing files back to workspace")
	asJSON := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if fs.NArg() < 1 {
		fmt.Fprintln(stderr, "usage: deadbolt restore [--repo DIR] [--dest DIR] [--dry-run|--yes] <snapshot-id>")
		return 1
	}
	if !*dryRun && !*yes {
		fmt.Fprintln(stderr, "pass --dry-run to preview or --yes to apply restore")
		return 1
	}
	ctx, err := openContext(*repoFlag)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	var res vault.RestoreResult
	if *destFlag != "" {
		res, err = ctx.vault.RestoreTo(*destFlag, fs.Arg(0), *dryRun)
	} else {
		res, err = ctx.vault.Restore(ctx.repo, fs.Arg(0), *dryRun)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if !*dryRun {
		if _, lerr := ctx.ledger.Append(ledger.Input{
			EventType: ledger.EventRestore,
			Decision:  ledger.DecisionInfo,
			Tool:      "CLI",
			Summary:   fmt.Sprintf("Restored %d files from %s", len(res.Restored), res.SnapshotID),
			Target:    res.SnapshotID,
			Detail:    "pre-restore safety snapshot: " + res.PreRestoreSnapshotID,
		}); lerr != nil {
			fmt.Fprintf(stderr, "restore applied, but audit ledger append failed: %v\n", lerr)
			return 1
		}
	}
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(res)
		return 0
	}
	fmt.Fprintf(stdout, "Restore %s (dry_run=%v): %d files to restore, %d unchanged\n", res.SnapshotID, res.DryRun, len(res.Restored), res.Unchanged)
	if res.PreRestoreSnapshotID != "" {
		fmt.Fprintf(stdout, "Safety pre-restore snapshot: %s\n", res.PreRestoreSnapshotID)
	}
	return 0
}

func cmdSeal(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("seal", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repoFlag := fs.String("repo", "", "repository directory")
	asJSON := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	ctx, err := openContext(*repoFlag)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	m, err := integrity.CreateSeal(ctx.home, ctx.repo, ctx.pol, ctx.kr)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if _, err := ctx.ledger.Append(ledger.Input{
		EventType: ledger.EventSeal,
		Decision:  ledger.DecisionInfo,
		Tool:      "CLI",
		Summary:   fmt.Sprintf("Signed integrity seal for %d critical files", len(m.Files)),
		Target:    m.ManifestHash[:12],
	}); err != nil {
		fmt.Fprintf(stderr, "seal written, but audit ledger append failed: %v\n", err)
		return 1
	}
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(m)
		return 0
	}
	fmt.Fprintf(stdout, "Sealed %d critical files (manifest=%s, key=%s)\n", len(m.Files), m.ManifestHash[:12], m.KeyID)
	return 0
}

func cmdVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repoFlag := fs.String("repo", "", "repository directory")
	asJSON := fs.Bool("json", false, "JSON output")
	asSarif := fs.Bool("sarif", false, "SARIF 2.1.0 output")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	ctx, err := openContext(*repoFlag)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	rep, err := integrity.VerifySeal(ctx.home, ctx.repo, ctx.pol, ctx.kr)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	dec := ledger.DecisionAllow
	sum := fmt.Sprintf("Seal verified (%d/%d intact)", rep.Verified, rep.Total)
	if !rep.Valid {
		dec = ledger.DecisionFail
		sum = rep.Reason
		if sum == "" {
			sum = fmt.Sprintf("Seal check failed (%d modified, %d missing, %d added)", len(rep.Modified), len(rep.Missing), len(rep.Added))
		}
	}
	if _, err := ctx.ledger.Append(ledger.Input{EventType: ledger.EventVerify, Decision: dec, Tool: "CLI", Summary: sum}); err != nil {
		fmt.Fprintf(stderr, "audit ledger append failed: %v\n", err)
		return 1
	}
	if *asSarif {
		var results []sarif.Result
		rules := []sarif.Rule{
			{ID: "seal.modified", ShortDescription: sarif.Message{Text: "Sealed file content or mode modified"}},
			{ID: "seal.missing", ShortDescription: sarif.Message{Text: "Sealed file missing"}},
			{ID: "seal.added", ShortDescription: sarif.Message{Text: "Unexpected file added in sealed glob"}},
		}
		for _, m := range rep.Modified {
			msg := fmt.Sprintf("sealed file %s modified (sha %s -> %s)", m.Path, m.Expected, m.Actual)
			if m.ExpectedMode != 0 || m.ActualMode != 0 {
				msg = fmt.Sprintf("sealed file %s modified (mode %04o -> %04o)", m.Path, m.ExpectedMode, m.ActualMode)
			}
			results = append(results, sarif.Result{
				RuleID:    "seal.modified",
				Level:     "error",
				Message:   sarif.Message{Text: msg},
				Locations: []sarif.Location{{PhysicalLocation: sarif.PhysicalLocation{ArtifactLocation: sarif.ArtifactLocation{URI: m.Path}}}},
			})
		}
		for _, p := range rep.Missing {
			results = append(results, sarif.Result{
				RuleID:    "seal.missing",
				Level:     "error",
				Message:   sarif.Message{Text: "sealed file missing: " + p},
				Locations: []sarif.Location{{PhysicalLocation: sarif.PhysicalLocation{ArtifactLocation: sarif.ArtifactLocation{URI: p}}}},
			})
		}
		for _, p := range rep.Added {
			results = append(results, sarif.Result{
				RuleID:    "seal.added",
				Level:     "warning",
				Message:   sarif.Message{Text: "unexpected file added in sealed glob: " + p},
				Locations: []sarif.Location{{PhysicalLocation: sarif.PhysicalLocation{ArtifactLocation: sarif.ArtifactLocation{URI: p}}}},
			})
		}
		if !rep.Valid && len(results) == 0 && rep.Reason != "" {
			results = append(results, sarif.Result{RuleID: "seal.invalid", Level: "error", Message: sarif.Message{Text: rep.Reason}})
		}
		b, err := sarif.NewReport(version, rules, results).MarshalPretty()
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		_, _ = stdout.Write(b)
	} else if *asJSON {
		_ = json.NewEncoder(stdout).Encode(rep)
	} else {
		fmt.Fprintln(stdout, sum)
		for _, m := range rep.Modified {
			if m.ExpectedMode != 0 || m.ActualMode != 0 {
				fmt.Fprintf(stdout, "  MODIFIED %s (mode %04o -> %04o, sha %s -> %s)\n", m.Path, m.ExpectedMode, m.ActualMode, m.Expected[:12], m.Actual[:12])
			} else {
				fmt.Fprintf(stdout, "  MODIFIED %s (expected %s, got %s)\n", m.Path, m.Expected[:12], m.Actual[:12])
			}
		}
		for _, p := range rep.Missing {
			fmt.Fprintf(stdout, "  MISSING  %s\n", p)
		}
		for _, p := range rep.Added {
			fmt.Fprintf(stdout, "  ADDED    %s\n", p)
		}
	}
	if !rep.Valid {
		return 2
	}
	return 0
}

func cmdRemoteCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("remote-check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repoFlag := fs.String("repo", "", "repository directory")
	remote := fs.String("remote", "origin", "remote name")
	fetch := fs.Bool("fetch", false, "fetch remote before checking ancestry")
	asJSON := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	ctx, err := openContext(*repoFlag)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	// Check ledger anchor before permitting initial baseline pin (prevents silent baseline reset).
	hadAnchor := false
	if brCmd := exec.Command("git", "rev-parse", "--abbrev-ref", "HEAD"); true {
		brCmd.Dir = ctx.repo
		if bo, berr := brCmd.Output(); berr == nil {
			br := strings.TrimSpace(string(bo))
			if br != "" && br != "HEAD" {
				hadAnchor, _ = ctx.ledger.HasEvent(ledger.EventDrift, *remote+"/"+br)
			}
		}
	}
	rep, err := integrity.CheckRemoteWithAnchor(ctx.home, ctx.repo, ctx.pol, ctx.kr, *remote, *fetch, hadAnchor)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	dec := ledger.DecisionAllow
	if rep.Status == integrity.RemoteHistoryRewrite {
		dec = ledger.DecisionFail
	} else if rep.Status == integrity.RemoteRecorded {
		dec = ledger.DecisionInfo
	}
	if _, err := ctx.ledger.Append(ledger.Input{
		EventType: ledger.EventDrift,
		Decision:  dec,
		Tool:      "CLI",
		RuleID:    "upstream." + strings.ToLower(rep.Status),
		Summary:   rep.Detail,
		Target:    rep.Remote + "/" + rep.Branch,
	}); err != nil {
		fmt.Fprintf(stderr, "audit ledger append failed: %v\n", err)
		return 1
	}
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(rep)
	} else {
		fmt.Fprintf(stdout, "%s %s/%s: %s\n", rep.Status, rep.Remote, rep.Branch, rep.Detail)
	}
	if rep.Status == integrity.RemoteHistoryRewrite {
		return 2
	}
	return 0
}

func cmdBundle(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("bundle", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repoFlag := fs.String("repo", "", "repository directory")
	outPath := fs.String("out", "", "output bundle path")
	encrypt := fs.Bool("encrypt", false, "encrypt bundle and manifest with AES-256-GCM + PBKDF2-HMAC-SHA256")
	passFile := fs.String("passphrase-file", "", "file containing backup passphrase (defaults to DEADBOLT_BACKUP_PASSPHRASE)")
	asJSON := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	ctx, err := openContext(*repoFlag)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	target := *outPath
	if target == "" {
		ext := ".bundle"
		if *encrypt {
			ext = ".bundle.dbenc"
		}
		target = filepath.Join(config.VaultDir(ctx.home, ctx.pol.RepoID), "bundles", filepath.Base(ctx.repo)+ext)
	}
	var m integrity.BundleManifest
	if *encrypt {
		pw, perr := crypto.ReadBackupPassphrase(*passFile)
		if perr != nil {
			fmt.Fprintln(stderr, perr)
			return 1
		}
		m, err = integrity.CreateEncryptedBundle(ctx.repo, target, pw, crypto.DefaultPBKDF2Iterations, ctx.kr)
	} else {
		m, err = integrity.CreateBundle(ctx.repo, target, ctx.kr)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	summary := fmt.Sprintf("Exported signed offline git bundle (%d bytes)", m.SizeBytes)
	if *encrypt {
		summary = fmt.Sprintf("Exported encrypted offline git bundle (%d bytes plaintext)", m.SizeBytes)
	}
	if _, err := ctx.ledger.Append(ledger.Input{
		EventType: ledger.EventBundle,
		Decision:  ledger.DecisionInfo,
		Tool:      "CLI",
		Summary:   summary,
		Target:    target,
	}); err != nil {
		fmt.Fprintf(stderr, "bundle written, but audit ledger append failed: %v\n", err)
		return 1
	}
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(m)
		return 0
	}
	if *encrypt {
		fmt.Fprintf(stdout, "Encrypted bundle written to %s (inner sha256=%s)\n", target, m.SHA256[:16])
	} else {
		fmt.Fprintf(stdout, "Bundle written to %s (sha256=%s)\n", target, m.SHA256[:16])
	}
	return 0
}

func cmdBundleDecrypt(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("bundle-decrypt", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outPath := fs.String("out", "", "destination path for verified plaintext bundle")
	passFile := fs.String("passphrase-file", "", "file containing backup passphrase (defaults to DEADBOLT_BACKUP_PASSPHRASE)")
	asJSON := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if fs.NArg() < 1 || *outPath == "" {
		fmt.Fprintln(stderr, "usage: deadbolt bundle-decrypt --out <bundle-path> [--passphrase-file PATH] [--json] <enc-path>")
		return 1
	}
	pw, err := crypto.ReadBackupPassphrase(*passFile)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	home, err := config.ResolveHome()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	kr, err := crypto.LoadKeyring(home)
	if err != nil {
		fmt.Fprintf(stderr, "cannot verify decrypted bundle signature without existing keyring: %v\n", err)
		return 1
	}
	if err := crypto.CheckTrustedKeyPin(kr); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	m, err := integrity.DecryptAndVerifyBundle(fs.Arg(0), *outPath, pw, kr)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(m)
		return 0
	}
	fmt.Fprintf(stdout, "Decrypted and verified bundle written to %s (sha256=%s)\n", *outPath, m.SHA256[:16])
	return 0
}

func cmdBundleVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("bundle-verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if fs.NArg() < 1 {
		fmt.Fprintln(stderr, "usage: deadbolt bundle-verify <bundle-path>")
		return 1
	}
	home, err := config.ResolveHome()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	kr, err := crypto.LoadKeyring(home)
	if err != nil {
		fmt.Fprintf(stderr, "cannot verify bundle signature without existing keyring: %v\n", err)
		return 1
	}
	if err := crypto.CheckTrustedKeyPin(kr); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	ok, reason, err := integrity.VerifyBundle(fs.Arg(0), kr)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(map[string]any{"valid": ok, "reason": reason})
	} else {
		fmt.Fprintln(stdout, reason)
	}
	if !ok {
		return 2
	}
	return 0
}

func cmdAudit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repoFlag := fs.String("repo", "", "repository directory")
	limit := fs.Int("limit", 25, "max entries")
	decision := fs.String("decision", "", "filter by decision")
	asJSON := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	ctx, err := openContext(*repoFlag)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	entries, err := ctx.ledger.Read()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	filtered := make([]ledger.Entry, 0, len(entries))
	for i := len(entries) - 1; i >= 0; i-- {
		e := entries[i]
		if *decision != "" && !strings.EqualFold(e.Decision, *decision) {
			continue
		}
		filtered = append(filtered, e)
		if *limit > 0 && len(filtered) >= *limit {
			break
		}
	}
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(filtered)
		return 0
	}
	for _, e := range filtered {
		fmt.Fprintf(stdout, "#%03d %-5s %-22s %s\n", e.Seq, e.Decision, e.RuleID, e.Summary)
	}
	return 0
}

func cmdLedgerVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ledger-verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repoFlag := fs.String("repo", "", "repository directory")
	asJSON := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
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
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(rep)
	} else if rep.Valid {
		fmt.Fprintf(stdout, "INTACT: %d entries verified (head=%s)\n", rep.Count, rep.HeadHash[:16])
	} else {
		fmt.Fprintf(stdout, "TAMPERED at seq %d: %s\n", rep.BrokenSeq, rep.Reason)
	}
	if !rep.Valid {
		return 2
	}
	return 0
}

func cmdAnchor(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: deadbolt anchor export --out PATH | verify <anchor-path>")
		return 1
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "export":
		fs := flag.NewFlagSet("anchor export", flag.ContinueOnError)
		fs.SetOutput(stderr)
		repoFlag := fs.String("repo", "", "repository directory")
		outPath := fs.String("out", "", "output anchor JSON path")
		if err := fs.Parse(rest); err != nil {
			return 1
		}
		if *outPath == "" {
			fmt.Fprintln(stderr, "specify --out PATH")
			return 1
		}
		ctx, err := openContext(*repoFlag)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		a, err := ctx.ledger.ExportAnchor(*outPath)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintf(stdout, "Exported anchor (seq=%d, head=%s) to %s\n", a.Seq, a.HeadHash[:16], *outPath)
		return 0
	case "verify":
		fs := flag.NewFlagSet("anchor verify", flag.ContinueOnError)
		fs.SetOutput(stderr)
		repoFlag := fs.String("repo", "", "repository directory")
		asJSON := fs.Bool("json", false, "JSON output")
		if err := fs.Parse(rest); err != nil {
			return 1
		}
		if fs.NArg() < 1 {
			fmt.Fprintln(stderr, "usage: deadbolt anchor verify [--repo DIR] <anchor-path>")
			return 1
		}
		ctx, err := openContext(*repoFlag)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		rep, err := ctx.ledger.VerifyAnchorFile(fs.Arg(0))
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		if *asJSON {
			_ = json.NewEncoder(stdout).Encode(rep)
		} else if rep.Valid {
			fmt.Fprintf(stdout, "ANCHOR_INTACT: %d entries verified against anchor\n", rep.Count)
		} else {
			fmt.Fprintf(stdout, "ANCHOR_MISMATCH at seq %d: %s\n", rep.BrokenSeq, rep.Reason)
		}
		if !rep.Valid {
			return 2
		}
		return 0
	default:
		fmt.Fprintf(stderr, "unknown anchor subcommand %q (expected export or verify)\n", sub)
		return 1
	}
}

func cmdInstall(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repoFlag := fs.String("repo", "", "repository directory")
	scope := fs.String("scope", "repo", "settings scope: repo or user")
	gitHooks := fs.Bool("git-hooks", false, "install managed pre-commit and pre-push git hooks")
	dryRun := fs.Bool("dry-run", false, "preview changes without writing files")
	asJSON := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	ctx, err := openContext(*repoFlag)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	exe, err := os.Executable()
	if err != nil {
		exe = "deadbolt"
	}

	settingsPath := filepath.Join(ctx.repo, ".agent", "settings.json")
	if *scope == "user" {
		homeDir, herr := os.UserHomeDir()
		if herr != nil {
			fmt.Fprintln(stderr, herr)
			return 1
		}
		settingsPath = filepath.Join(homeDir, ".agent", "settings.json")
	}

	res, err := hooks.InstallAgentSettings(settingsPath, exe, *dryRun)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if *gitHooks {
		gh, err := hooks.InstallGitHooks(ctx.repo, exe, *dryRun)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		res.GitHooks = gh
	}
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(res)
		return 0
	}
	fmt.Fprintf(stdout, "Agent hook settings (%s, dry_run=%v):\n%s", res.SettingsPath, res.DryRun, res.PreviewConfig)
	if len(res.GitHooks) > 0 {
		fmt.Fprintf(stdout, "Git hooks: %s\n", strings.Join(res.GitHooks, ", "))
	}
	return 0
}

func cmdUI(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ui", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repoFlag := fs.String("repo", "", "repository directory")
	port := fs.Int("port", 0, "loopback port (0 picks random free port)")
	demoMode := fs.Bool("demo", false, "serve synthetic demo dataset")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	home, err := config.ResolveHome()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	repo := *repoFlag
	if repo == "" {
		repo, _ = os.Getwd()
	}
	srv, err := ui.NewServer(ui.ServerOptions{
		Home:     home,
		RepoRoot: repo,
		DemoMode: *demoMode,
		Port:     *port,
	})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintf(stdout, "Deadbolt workbench listening on %s\n", srv.URL())
	if err := srv.Serve(); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func cmdExportHTML(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("export-html", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repoFlag := fs.String("repo", "", "repository directory")
	demoMode := fs.Bool("demo", false, "export synthetic demo dataset")
	outPath := fs.String("out", "site/index.html", "output HTML file path")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	var st demo.WorkbenchState
	var err error
	if *demoMode {
		st = demo.BuildState()
	} else {
		home, herr := config.ResolveHome()
		if herr != nil {
			fmt.Fprintln(stderr, herr)
			return 1
		}
		repo := *repoFlag
		if repo == "" {
			repo, _ = os.Getwd()
		}
		st, err = ui.LoadLiveState(home, repo)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
	}
	if err := ui.ExportHTML(*outPath, st); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintf(stdout, "Exported standalone HTML workbench to %s\n", *outPath)
	return 0
}
