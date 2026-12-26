package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/vikramwish/deadbolt/internal/config"
	"github.com/vikramwish/deadbolt/internal/crypto"
	"github.com/vikramwish/deadbolt/internal/integrity"
	"github.com/vikramwish/deadbolt/internal/ledger"
)

type backupArtifact struct {
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
}

type backupAllManifest struct {
	Version   string           `json:"version"`
	CreatedAt string           `json:"created_at"`
	RepoID    string           `json:"repo_id"`
	KeyID     string           `json:"key_id"`
	Encrypted bool             `json:"encrypted"`
	Artifacts []backupArtifact `json:"artifacts"`
	Signature string           `json:"signature"`
}

func sha256File(path string) (string, int64, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", 0, err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), int64(len(b)), nil
}

func cmdBackupAll(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("backup-all", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repoFlag := fs.String("repo", "", "repository directory")
	outDir := fs.String("out-dir", "", "destination directory for full signed backup set")
	encrypt := fs.Bool("encrypt", false, "encrypt offline git bundle with DEADBOLT-ENC-V1")
	passFile := fs.String("passphrase-file", "", "file containing backup passphrase (defaults to DEADBOLT_BACKUP_PASSPHRASE)")
	asJSON := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if *outDir == "" {
		fmt.Fprintln(stderr, "specify --out-dir DIR")
		return 1
	}
	ctx, err := openContext(*repoFlag)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}

	// Refuse backing up degraded/tampered local state so backup sets stay trustworthy.
	lrep, err := ctx.ledger.Verify()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if !lrep.Valid {
		fmt.Fprintf(stderr, "refusing backup-all: ledger invalid at seq %d: %s\n", lrep.BrokenSeq, lrep.Reason)
		return 2
	}
	srep, err := integrity.VerifySeal(ctx.home, ctx.repo, ctx.pol, ctx.kr)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if !srep.Valid {
		fmt.Fprintf(stderr, "refusing backup-all: seal invalid (%d modified, %d missing, %d added)\n", len(srep.Modified), len(srep.Missing), len(srep.Added))
		return 2
	}

	absOut, err := filepath.Abs(*outDir)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if err := os.MkdirAll(absOut, 0o700); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}

	var files []string
	if *encrypt {
		pw, perr := crypto.ReadBackupPassphrase(*passFile)
		if perr != nil {
			fmt.Fprintln(stderr, perr)
			return 1
		}
		encPath := filepath.Join(absOut, filepath.Base(ctx.repo)+".bundle.dbenc")
		if _, err := integrity.CreateEncryptedBundle(ctx.repo, encPath, pw, crypto.DefaultPBKDF2Iterations, ctx.kr); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		files = append(files, encPath)
	} else {
		bundlePath := filepath.Join(absOut, filepath.Base(ctx.repo)+".bundle")
		if _, err := integrity.CreateBundle(ctx.repo, bundlePath, ctx.kr); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		files = append(files, bundlePath, bundlePath+".manifest.json")
	}

	// Copy signed seal.json if one exists.
	sealSrc := filepath.Join(config.VaultDir(ctx.home, ctx.pol.RepoID), "seal.json")
	if sealRaw, rerr := os.ReadFile(sealSrc); rerr == nil {
		sealDst := filepath.Join(absOut, "seal.json")
		if err := crypto.WriteFileAtomic(sealDst, sealRaw, 0o600); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		files = append(files, sealDst)
	}

	// Record backup-all in ledger first, then export signed monotonic ledger.head anchor
	// covering this backup event too.
	if _, err := ctx.ledger.Append(ledger.Input{
		EventType: ledger.EventBundle,
		Decision:  ledger.DecisionInfo,
		Tool:      "CLI",
		Summary:   fmt.Sprintf("Exported full signed backup set (encrypted=%v)", *encrypt),
		Target:    absOut,
	}); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}

	anchorPath := filepath.Join(absOut, "ledger.anchor.json")
	if _, err := ctx.ledger.ExportAnchor(anchorPath); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	files = append(files, anchorPath)

	artifacts := make([]backupArtifact, 0, len(files))
	for _, p := range files {
		sum, size, serr := sha256File(p)
		if serr != nil {
			fmt.Fprintln(stderr, serr)
			return 1
		}
		artifacts = append(artifacts, backupArtifact{File: filepath.Base(p), SHA256: sum, Bytes: size})
	}
	sort.Slice(artifacts, func(i, j int) bool { return artifacts[i].File < artifacts[j].File })

	var sigParts []string
	for _, a := range artifacts {
		sigParts = append(sigParts, a.File+":"+a.SHA256)
	}
	bm := backupAllManifest{
		Version:   version,
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
		RepoID:    ctx.pol.RepoID,
		KeyID:     ctx.kr.KeyID,
		Encrypted: *encrypt,
		Artifacts: artifacts,
	}
	bm.Signature = ctx.kr.SignHex(bm.RepoID + ":" + strings.Join(sigParts, ","))

	raw, err := json.MarshalIndent(bm, "", "  ")
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	manifestPath := filepath.Join(absOut, "BACKUP_MANIFEST.json")
	if err := crypto.WriteFileAtomic(manifestPath, append(raw, '\n'), 0o600); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}

	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(bm)
		return 0
	}
	fmt.Fprintf(stdout, "Backup set written to %s (%d artifacts, encrypted=%v, manifest=BACKUP_MANIFEST.json)\n", absOut, len(bm.Artifacts), bm.Encrypted)
	return 0
}
