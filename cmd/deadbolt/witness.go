package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/vikramwish/deadbolt/internal/config"
	"github.com/vikramwish/deadbolt/internal/crypto"
)

type witnessCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

// cmdWitness implements `deadbolt witness verify` (also aliased as `deadbolt backup-verify`),
// checking local state and backup sets against external pins/anchors outside host root control.
func cmdWitness(args []string, stdout, stderr io.Writer) int {
	sub := "verify"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		rest = args[1:]
	}
	if sub != "verify" {
		fmt.Fprintf(stderr, "unknown witness subcommand %q (expected verify)\n", sub)
		return 1
	}
	return runWitnessVerify(rest, stdout, stderr)
}

func runWitnessVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("witness verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repoFlag := fs.String("repo", "", "optional repository directory to verify against external anchor")
	backupDir := fs.String("backup-dir", "", "optional backup-all directory containing BACKUP_MANIFEST.json")
	anchorPath := fs.String("anchor", "", "optional off-host ledger.anchor.json path")
	requirePin := fs.Bool("require-pin", false, "fail if DEADBOLT_TRUSTED_KEY_ID is unset")
	asJSON := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	// Accept positional backup directory for `deadbolt backup-verify <dir>`.
	if *backupDir == "" && fs.NArg() > 0 {
		*backupDir = fs.Arg(0)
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

	checks := []witnessCheck{}
	okAll := true
	add := func(name, status, detail string) {
		if status == "FAIL" {
			okAll = false
		}
		checks = append(checks, witnessCheck{Name: name, Status: status, Detail: detail})
	}

	// 1. External key pin check (detects full $DEADBOLT_HOME / keyring replacement under root compromise).
	pinEnv := strings.TrimSpace(os.Getenv(crypto.TrustedKeyEnv))
	if pinEnv == "" {
		if *requirePin {
			add("external_key_pin", "FAIL", crypto.TrustedKeyEnv+" is unset (--require-pin set)")
		} else {
			add("external_key_pin", "WARN", crypto.TrustedKeyEnv+" unset; host keyring replacement cannot be detected")
		}
	} else if perr := crypto.CheckTrustedKeyPin(kr); perr != nil {
		add("external_key_pin", "FAIL", perr.Error())
	} else {
		add("external_key_pin", "PASS", "key_id="+kr.KeyID+" matches external pin")
	}

	// 2. Verify backup-all manifest signature and every artifact SHA-256 digest.
	if *backupDir != "" {
		mPath := filepath.Join(*backupDir, "BACKUP_MANIFEST.json")
		raw, rerr := os.ReadFile(mPath)
		if rerr != nil {
			add("backup_manifest", "FAIL", fmt.Sprintf("read BACKUP_MANIFEST.json: %v", rerr))
		} else {
			var bm backupAllManifest
			if jerr := json.Unmarshal(raw, &bm); jerr != nil {
				add("backup_manifest", "FAIL", fmt.Sprintf("invalid JSON: %v", jerr))
			} else if bm.KeyID != kr.KeyID {
				add("backup_manifest", "FAIL", fmt.Sprintf("untrusted key_id %q (want %q)", bm.KeyID, kr.KeyID))
			} else {
				var sigParts []string
				allMatch := true
				for _, a := range bm.Artifacts {
					// Reject path traversal inside manifest entries.
					if a.File == "" || filepath.Base(a.File) != a.File || strings.Contains(a.File, "..") {
						add("backup_artifact:"+a.File, "FAIL", "unsafe artifact filename in manifest")
						allMatch = false
						continue
					}
					sigParts = append(sigParts, a.File+":"+a.SHA256)
					sum, size, serr := sha256File(filepath.Join(*backupDir, a.File))
					if serr != nil {
						add("backup_artifact:"+a.File, "FAIL", serr.Error())
						allMatch = false
					} else if sum != a.SHA256 || size != a.Bytes {
						add("backup_artifact:"+a.File, "FAIL", fmt.Sprintf("digest/size mismatch (expected %s/%d, got %s/%d)", a.SHA256[:12], a.Bytes, sum[:12], size))
						allMatch = false
					}
				}
				if !kr.VerifyHex(bm.RepoID+":"+strings.Join(sigParts, ","), bm.Signature) {
					add("backup_manifest", "FAIL", "Ed25519 signature invalid")
				} else if allMatch {
					add("backup_manifest", "PASS", fmt.Sprintf("%d backup artifacts verified (encrypted=%v)", len(bm.Artifacts), bm.Encrypted))
				}
			}
		}
	}

	// 3. External ledger anchor verification against local repo ledger.
	if *anchorPath != "" {
		if *repoFlag == "" {
			add("external_anchor", "FAIL", "--repo is required with --anchor")
		} else if ctx, cerr := openContext(*repoFlag); cerr != nil {
			add("external_anchor", "FAIL", cerr.Error())
		} else if rep, verr := ctx.ledger.VerifyAnchorFile(*anchorPath); verr != nil {
			add("external_anchor", "FAIL", verr.Error())
		} else if !rep.Valid {
			add("external_anchor", "FAIL", fmt.Sprintf("anchor mismatch at seq %d: %s", rep.BrokenSeq, rep.Reason))
		} else {
			add("external_anchor", "PASS", fmt.Sprintf("%d entries verified against external anchor", rep.Count))
		}
	}

	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(map[string]any{
			"verified": okAll,
			"checks":   checks,
			"note":     "Protects against local root/disk rewrite only when key pin, anchor, and backup set are stored off-host or on write-once media.",
		})
	} else {
		for _, c := range checks {
			fmt.Fprintf(stdout, "%-5s %-22s %s\n", c.Status, c.Name, c.Detail)
		}
		fmt.Fprintln(stdout, "NOTE: Root compromise detection requires storing DEADBOLT_TRUSTED_KEY_ID, anchor, and backup set off-host.")
	}
	if !okAll {
		return 2
	}
	return 0
}
