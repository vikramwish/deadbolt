package main

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/vikramwish/deadbolt/internal/config"
	"github.com/vikramwish/deadbolt/internal/crypto"
	"github.com/vikramwish/deadbolt/internal/integrity"
	"github.com/vikramwish/deadbolt/internal/ledger"
	"github.com/vikramwish/deadbolt/internal/policy"
	"github.com/vikramwish/deadbolt/internal/vault"
)

func cmdStatus(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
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
	lrep, err := ctx.ledger.Verify()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	snaps, snapIssues, err := ctx.vault.ListWithIssues()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	srep, err := integrity.VerifySeal(ctx.home, ctx.repo, ctx.pol, ctx.kr)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	recs, err := integrity.LoadRemoteRecords(ctx.home, ctx.pol.RepoID)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	badRemotes := 0
	for _, r := range recs {
		if !integrity.VerifyRemoteRecord(r, ctx.kr) {
			badRemotes++
		}
	}
	summary := map[string]any{
		"repo":            ctx.repo,
		"repo_id":         ctx.pol.RepoID,
		"key_id":          ctx.kr.KeyID,
		"mode":            ctx.pol.Mode,
		"rules":           len(policy.Catalog()),
		"ledger_valid":    lrep.Valid,
		"ledger_entries":  lrep.Count,
		"snapshots":       len(snaps),
		"snapshot_issues": len(snapIssues),
		"seal_valid":      srep.Valid,
		"seal_verified":   srep.Verified,
		"seal_total":      srep.Total,
		"pinned_remotes":  len(recs),
		"tampered_remote": badRemotes,
	}
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(summary)
		return 0
	}
	fmt.Fprintf(stdout, "Deadbolt status: %s (mode=%s, key=%s, rules=%d)\n", ctx.repo, ctx.pol.Mode, ctx.kr.KeyID, len(policy.Catalog()))
	fmt.Fprintf(stdout, "  Ledger:    valid=%v (%d entries)\n", lrep.Valid, lrep.Count)
	fmt.Fprintf(stdout, "  Vault:     %d snapshots (%d issues)\n", len(snaps), len(snapIssues))
	fmt.Fprintf(stdout, "  Seal:      valid=%v (%d/%d verified)\n", srep.Valid, srep.Verified, srep.Total)
	fmt.Fprintf(stdout, "  Remotes:   %d pinned (%d invalid signatures)\n", len(recs), badRemotes)
	return 0
}

type doctorCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

func cmdDoctor(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repoFlag := fs.String("repo", "", "repository directory")
	asJSON := fs.Bool("json", false, "JSON output")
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
		repo, err = os.Getwd()
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
	}
	repo, err = filepath.Abs(repo)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	polPath := filepath.Join(repo, config.PolicyFile)
	if envPol := os.Getenv("DEADBOLT_POLICY"); envPol != "" {
		polPath = envPol
	}
	pol, err := config.Load(polPath, repo)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	// Load keyring directly so doctor --json reports key-pin mismatches as structured FAIL (exit 2),
	// while all other commands via openContext continue failing closed with exit 1.
	kr, err := crypto.LoadOrCreateKeyring(home)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}

	checks := make([]doctorCheck, 0, 6)
	okAll := true
	add := func(name, status, detail string) {
		if status == "FAIL" {
			okAll = false
		}
		checks = append(checks, doctorCheck{Name: name, Status: status, Detail: detail})
	}

	// 1. Keyring permissions (POSIX) & optional DEADBOLT_TRUSTED_KEY_ID pin.
	privPath := filepath.Join(home, "keys", "ed25519.key")
	if info, serr := os.Stat(privPath); serr != nil {
		add("keyring", "FAIL", serr.Error())
	} else if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		add("keyring", "FAIL", fmt.Sprintf("private key perm is %04o (expected 0600)", info.Mode().Perm()))
	} else if perr := crypto.CheckTrustedKeyPin(kr); perr != nil {
		add("keyring", "FAIL", perr.Error())
	} else if runtime.GOOS == "windows" {
		add("keyring", "PASS", "key_id="+kr.KeyID+" (windows ACL)")
	} else {
		add("keyring", "PASS", "key_id="+kr.KeyID+" (0600)")
	}

	// 2. Policy strict validation.
	if _, serr := os.Stat(polPath); serr == nil {
		known := make(map[string]bool)
		for _, r := range policy.Catalog() {
			known[r.ID] = true
		}
		issues, verr := config.ValidateFile(polPath, known)
		if verr != nil {
			add("policy", "FAIL", verr.Error())
		} else if len(issues) > 0 {
			add("policy", "FAIL", strings.Join(issues, "; "))
		} else {
			add("policy", "PASS", "valid deadbolt.json (mode="+pol.Mode+")")
		}
	} else {
		add("policy", "WARN", "no deadbolt.json; using hardened defaults")
	}

	// 3. Ledger chain + monotonic head anchor.
	ls, lerr := ledger.Open(home, pol.RepoID, kr)
	if lerr != nil {
		add("ledger", "FAIL", lerr.Error())
	} else if lrep, verr := ls.Verify(); verr != nil {
		add("ledger", "FAIL", verr.Error())
	} else if !lrep.Valid {
		add("ledger", "FAIL", fmt.Sprintf("broken at seq %d: %s", lrep.BrokenSeq, lrep.Reason))
	} else {
		add("ledger", "PASS", fmt.Sprintf("%d entries intact", lrep.Count))
	}

	// 4. Vault deep integrity.
	v, verr := vault.Open(home, pol, kr)
	if verr != nil {
		add("vault", "FAIL", verr.Error())
	} else if snaps, snapIssues, lerr := v.ListDeep(); lerr != nil {
		add("vault", "FAIL", lerr.Error())
	} else if len(snapIssues) > 0 {
		add("vault", "FAIL", snapIssues[0])
	} else if len(snaps) == 0 {
		add("vault", "WARN", "0 snapshots recorded")
	} else {
		add("vault", "PASS", fmt.Sprintf("%d snapshots deep-verified", len(snaps)))
	}

	// 5. Critical file seal.
	srep, serr := integrity.VerifySeal(home, repo, pol, kr)
	if serr != nil {
		add("seal", "FAIL", serr.Error())
	} else if !srep.Valid {
		msg := srep.Reason
		if msg == "" {
			msg = fmt.Sprintf("%d modified, %d missing, %d added", len(srep.Modified), len(srep.Missing), len(srep.Added))
		}
		add("seal", "FAIL", msg)
	} else {
		add("seal", "PASS", fmt.Sprintf("%d/%d sealed files intact", srep.Verified, srep.Total))
	}

	// 6. Remote baseline signatures.
	recs, rerr := integrity.LoadRemoteRecords(home, pol.RepoID)
	if rerr != nil {
		add("remotes", "FAIL", rerr.Error())
	} else {
		bad := 0
		for _, r := range recs {
			if !integrity.VerifyRemoteRecord(r, kr) {
				bad++
			}
		}
		if bad > 0 {
			add("remotes", "FAIL", fmt.Sprintf("%d remote baseline signature(s) invalid", bad))
		} else {
			add("remotes", "PASS", fmt.Sprintf("%d pinned remote baseline(s) verified", len(recs)))
		}
	}

	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(map[string]any{"healthy": okAll, "checks": checks})
	} else {
		for _, c := range checks {
			fmt.Fprintf(stdout, "%-5s %-8s %s\n", c.Status, c.Name, c.Detail)
		}
	}
	if !okAll {
		return 2
	}
	return 0
}

func cmdKey(args []string, stdout, stderr io.Writer) int {
	sub := "show"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		rest = args[1:]
	}
	if sub != "show" {
		fmt.Fprintf(stderr, "unknown key subcommand %q (expected show)\n", sub)
		return 1
	}
	fs := flag.NewFlagSet("key show", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(rest); err != nil {
		return 1
	}
	home, err := config.ResolveHome()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	kr, err := crypto.LoadKeyring(home)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	pubHex := hex.EncodeToString(kr.Public)
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(map[string]string{
			"key_id":     kr.KeyID,
			"public_key": pubHex,
			"pin_env":    crypto.TrustedKeyEnv + "=" + kr.KeyID,
		})
		return 0
	}
	fmt.Fprintf(stdout, "key_id:     %s\npublic_key: %s\npin_env:    export %s=%s\n", kr.KeyID, pubHex, crypto.TrustedKeyEnv, kr.KeyID)
	return 0
}

func cmdPolicy(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: deadbolt policy list [--pack NAME] [--json] | validate [--repo DIR]")
		return 1
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "list":
		fs := flag.NewFlagSet("policy list", flag.ContinueOnError)
		fs.SetOutput(stderr)
		pack := fs.String("pack", "", "filter by pack")
		asJSON := fs.Bool("json", false, "JSON output")
		if err := fs.Parse(rest); err != nil {
			return 1
		}
		var rules []policy.RuleMeta
		for _, r := range policy.Catalog() {
			if *pack != "" && r.Pack != *pack {
				continue
			}
			rules = append(rules, r)
		}
		if *asJSON {
			_ = json.NewEncoder(stdout).Encode(rules)
			return 0
		}
		for _, r := range rules {
			fmt.Fprintf(stdout, "%-28s %-12s %-5s %s\n", r.ID, r.Pack, r.DefaultDecision, r.Title)
		}
		return 0
	case "validate":
		fs := flag.NewFlagSet("policy validate", flag.ContinueOnError)
		fs.SetOutput(stderr)
		repoFlag := fs.String("repo", "", "repository directory")
		if err := fs.Parse(rest); err != nil {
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
		polPath := filepath.Join(repo, config.PolicyFile)
		known := make(map[string]bool)
		for _, r := range policy.Catalog() {
			known[r.ID] = true
		}
		issues, err := config.ValidateFile(polPath, known)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		if len(issues) > 0 {
			for _, iss := range issues {
				fmt.Fprintf(stderr, "INVALID: %s\n", iss)
			}
			return 2
		}
		fmt.Fprintf(stdout, "VALID: %s\n", polPath)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown policy subcommand %q (expected list or validate)\n", sub)
		return 1
	}
}

func cmdDiffSnapshots(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("diff-snapshots", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repoFlag := fs.String("repo", "", "repository directory")
	stat := fs.Bool("stat", false, "print one-line +N ~M -D summary")
	asJSON := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if fs.NArg() < 2 {
		fmt.Fprintln(stderr, "usage: deadbolt diff-snapshots [--repo DIR] [--stat] [--json] <from-id> <to-id>")
		return 1
	}
	ctx, err := openContext(*repoFlag)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	d, err := ctx.vault.DiffSnapshots(fs.Arg(0), fs.Arg(1))
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(d)
		return 0
	}
	if *stat {
		fmt.Fprintf(stdout, "+%d ~%d -%d\n", len(d.Added), len(d.Modified), len(d.Deleted))
		return 0
	}
	fmt.Fprintf(stdout, "Diff %s -> %s: +%d added, ~%d modified, -%d deleted\n", d.FromID, d.ToID, len(d.Added), len(d.Modified), len(d.Deleted))
	for _, p := range d.Added {
		fmt.Fprintf(stdout, "  + %s\n", p)
	}
	for _, p := range d.Modified {
		fmt.Fprintf(stdout, "  ~ %s\n", p)
	}
	for _, p := range d.Deleted {
		fmt.Fprintf(stdout, "  - %s\n", p)
	}
	return 0
}
