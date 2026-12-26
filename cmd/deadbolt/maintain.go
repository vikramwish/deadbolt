package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"

	"github.com/vikramwish/deadbolt/internal/integrity"
	"github.com/vikramwish/deadbolt/internal/vault"
)

type maintainReport struct {
	Healthy      bool               `json:"healthy"`
	LedgerValid  bool               `json:"ledger_valid"`
	LedgerCount  int                `json:"ledger_count"`
	SealValid    bool               `json:"seal_valid"`
	VaultHealthy bool               `json:"vault_healthy"`
	Snapshots    int                `json:"snapshots"`
	VaultIssues  []string           `json:"vault_issues"`
	Prune        *vault.PruneResult `json:"prune,omitempty"`
	AnchorOut    string             `json:"anchor_out,omitempty"`
	Refused      string             `json:"refused,omitempty"`
}

func cmdMaintain(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("maintain", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repoFlag := fs.String("repo", "", "repository directory")
	keep := fs.Int("keep", 0, "optional safe GC keeping newest N snapshots (0 skips pruning)")
	anchorOut := fs.String("anchor-out", "", "optional path to export refreshed signed ledger.head anchor")
	dryRun := fs.Bool("dry-run", true, "preview prune/anchor actions without writing")
	yes := fs.Bool("yes", false, "execute prune and anchor export")
	asJSON := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if *yes {
		*dryRun = false
	}
	if *keep < 0 {
		fmt.Fprintf(stderr, "keep must be >= 0 (got %d)\n", *keep)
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
	srep, err := integrity.VerifySeal(ctx.home, ctx.repo, ctx.pol, ctx.kr)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	snaps, issues, err := ctx.vault.ListDeep()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if issues == nil {
		issues = []string{}
	}

	rep := maintainReport{
		LedgerValid:  lrep.Valid,
		LedgerCount:  lrep.Count,
		SealValid:    srep.Valid,
		VaultHealthy: len(issues) == 0,
		Snapshots:    len(snaps),
		VaultIssues:  issues,
	}
	rep.Healthy = rep.LedgerValid && rep.SealValid && rep.VaultHealthy

	if !rep.Healthy {
		if *keep > 0 || *anchorOut != "" {
			rep.Refused = "refusing automated prune/anchor export while ledger, seal, or vault is unhealthy"
		}
	} else {
		if *keep > 0 {
			pr, perr := ctx.vault.Prune(*keep, *dryRun)
			if perr != nil {
				fmt.Fprintln(stderr, perr)
				return 1
			}
			rep.Prune = &pr
		}
		if *anchorOut != "" && !*dryRun {
			if _, aerr := ctx.ledger.ExportAnchor(*anchorOut); aerr != nil {
				fmt.Fprintln(stderr, aerr)
				return 1
			}
			rep.AnchorOut = *anchorOut
		}
	}

	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(rep)
	} else {
		fmt.Fprintf(stdout, "Maintain (healthy=%v, dry_run=%v): ledger=%v(%d) seal=%v vault=%v(%d snaps, %d issues)\n",
			rep.Healthy, *dryRun, rep.LedgerValid, rep.LedgerCount, rep.SealValid, rep.VaultHealthy, rep.Snapshots, len(rep.VaultIssues))
		if rep.Refused != "" {
			fmt.Fprintf(stdout, "  REFUSED: %s\n", rep.Refused)
		}
		if rep.Prune != nil {
			fmt.Fprintf(stdout, "  Prune: kept=%d pruned=%d blobs_removed=%d bytes=%d\n",
				rep.Prune.KeptSnapshots, len(rep.Prune.PrunedSnapshots), rep.Prune.RemovedBlobs, rep.Prune.ReclaimedBytes)
		}
		if rep.AnchorOut != "" {
			fmt.Fprintf(stdout, "  Anchor exported: %s\n", rep.AnchorOut)
		}
	}
	if !rep.Healthy {
		return 2
	}
	return 0
}
