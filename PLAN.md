# Deadbolt — Implementation Plan

Ordered walking-skeleton-first. Each task is test-first (RED -> GREEN -> refactor -> commit).

1. **Bootstrap & Hygiene** (`SPEC.md`, `PLAN.md`, `DESIGN.md`, `design-briefs/deadbolt.md`, `LICENSE`, `.gitignore`, `.env.example`, `reports/`)
   - Verify: `git status` clean after initial commit on `main`, branch `autopilot/feat-deadbolt-mvp` created.
2. **Crypto & Config** (`internal/crypto/keys.go`, `internal/config/config.go`, tests)
   - Ed25519 key generation/load (`0600` private key), canonical SHA-256 hashing, deterministic repo ID, `deadbolt.json` load/save/defaults.
   - Verify: `go test -race ./internal/crypto ./internal/config`.
3. **Tamper-Evident Ledger** (`internal/ledger/ledger.go`, tests)
   - `flock`-serialized append-only JSONL ledger, hash chaining, Ed25519 signing, verification reporting exact broken seq/reason, concurrent writer stress test.
   - Verify: `go test -race ./internal/ledger`.
4. **Shell Lexer & Command Parser** (`internal/shell/parser.go`, tests)
   - Quote-aware splitter, subshells, pipes, redirects, heredocs, env/wrapper stripping, nested `sh -c`/`bash -c`/`eval` recursion (depth <= 4).
   - Verify: `go test -race ./internal/shell`.
5. **Policy Rule Engine & Diff Sabotage Analyzer** (`internal/policy/rules.go`, `internal/policy/diff.go`, `internal/policy/engine.go`, tests)
   - 5 rule packs (destructive git/fs, shell evasion, test/CI weakening, exfiltration & rogue remotes, self-protection), delta-based Edit/Write/MultiEdit/git-diff analysis, dynamic synthetic credential fixture tests.
   - Verify: `go test -race ./internal/policy`.
6. **Detached Vault & Recovery** (`internal/vault/vault.go`, tests)
   - Content-addressed blob store outside repo, symlink-escape rejection, snapshot, list, diff, atomic dry-run/real restore with safety pre-restore snapshot.
   - Verify: `go test -race ./internal/vault`.
7. **Integrity Seals, Upstream Drift & Offline Bundles** (`internal/integrity/seal.go`, `internal/integrity/remote.go`, `internal/integrity/bundle.go`, tests)
   - Signed SHA-256 seal & verify, bare-repo upstream history-rewrite detector test, `git bundle` create + signed manifest verify.
   - Verify: `go test -race ./internal/integrity`.
8. **Claude Code Hook Adapter & Safe Installer** (`internal/hooks/claude.go`, `internal/hooks/install.go`, tests)
   - Exact `PreToolUse` JSON protocol, safe `.bak` merge for settings JSON, non-destructive git hook chaining, `--dry-run`.
   - Verify: `go test -race ./internal/hooks`.
9. **CLI Walking Skeleton & Demo Fixtures** (`cmd/deadbolt/main.go`, `internal/demo/demo.go`, integration tests)
   - Wire all CLI subcommands, auto-snapshot on deny option, structured JSON outputs, realistic synthetic incident generator.
   - Verify: `go test -race ./cmd/deadbolt ./internal/demo && go build -o deadbolt ./cmd/deadbolt`.
10. **Embedded Local Forensics Workbench & Static HTML Exporter** (`internal/ui/server.go`, `internal/ui/static/{index.html,styles.css,app.js}`, tests)
    - `127.0.0.1`-only HTTP server, Host/token/CSP protections, interactive Hash-Chain Strip with Simulate Tamper, live Command Tester, Incidents, Snapshots, Seals/Drift, Policy/Hooks, standalone HTML exporter (`deadbolt export-html --demo --out site/index.html`).
    - Verify: `go test -race ./internal/ui && ./deadbolt export-html --demo --out site/index.html`.
11. **Playwright E2E, Screenshots & CI** (`e2e/`, `.github/workflows/ci.yml`, `.github/workflows/pages.yml`, `.github/dependabot.yml`, `README.md`)
    - E2E tests covering navigation, tamper simulation, live command check, mobile responsiveness, zero external network requests, zero console errors. Capture `docs/screenshot-desktop.png` (1440×900) and `docs/screenshot-mobile.png` (390×844).
    - Verify: `npx playwright test`, `go test -race ./...`, `go vet ./...`, secret scan clean.
12. **PR, Review, Merge, Public Flip & GitHub Pages Deploy**
    - Open PR, run `pr-review`, fix any Critical/High issues, wait for green CI, squash-merge, flip repo public, enable/verify GitHub Pages live demo URL, wire URL into README & repo metadata.
