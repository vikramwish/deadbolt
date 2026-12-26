# Deadbolt: Local-first anti-sabotage guardrails and detached vault

[![CI](https://github.com/vikramwish/deadbolt/actions/workflows/ci.yml/badge.svg)](https://github.com/vikramwish/deadbolt/actions/workflows/ci.yml)
![License](https://img.shields.io/badge/license-MIT%20(No%20Anthropic)-1E4675)
![Go](https://img.shields.io/badge/go-1.24%20stdlib--only-196B48)

![Deadbolt Forensics Workbench desktop view showing the interactive hash-chain integrity strip and blocked sabotage attempts](docs/screenshot-desktop.png)

**Interactive demo:** [Live static forensics workbench](https://vikramwish.github.io/deadbolt/) (generated offline with `deadbolt export-html --demo`, zero external network requests).

## Why it exists
Prompt instructions ("do not break tests or delete code") are advisory—AI coding agents ignore them or get prompt-injected, and third-party auto-updaters, compromised dependencies, or upstream force-pushes can silently corrupt or rewrite work outside any agent session. Deadbolt enforces hard pre-execution checks, keeps content-addressed recovery checkpoints outside `.git`, detects file and upstream history tampering with Ed25519 signatures, and records every event in a tamper-evident hash-chained ledger. It is built for solo developers, SDETs, and DevOps/Security engineers who want local defense that does not rely on vendor goodwill.

## Features
- **Intercept** destructive git/filesystem commands (`git reset --hard`, `git push --force`, `git clean -fd`, `rm -rf .git`, `--no-verify`, `core.hooksPath` overrides) in 9.2 ms median end-to-end hook latency (including Ed25519 signing and `fsync`).
- **Unwrap** shell obfuscation including `bash -c`, `sh -lc`, `eval`, command substitutions `$(...)`, wrapper prefixes (`sudo`, `env`, `timeout`), base64-to-shell pipes, `curl | bash`, and inline Python/Node deletion scripts.
- **Prevent** silent quality-gate sabotage using delta-based diff inspection that blocks newly added test skips, >50% assertion removal, CI `continue-on-error: true`, gutted `package.json` test scripts, embedded credentials, and edits to protected guardrail files—without false-positiving on legacy unchanged skips.
- **Snapshot** the working tree into an external content-addressed vault (`~/.deadbolt/vault/<repo-id>/`) completely detached from `.git`, skipping symlinks escaping the repo root and taking a pre-restore safety snapshot before every rollback.
- **Verify** critical workflows, lockfiles, and hooks against Ed25519-signed SHA-256 seals (`seal` / `verify`) and flag upstream force-pushes or history rewrites (`remote-check` ancestry verification).
- **Archive** full commit history into SHA-256 + Ed25519 signed offline `git bundle` exports (`bundle` / `bundle-verify`) so work survives vendor lockouts or account takedowns.
- **Audit** every decision and vault action inside an `flock`-serialized, SHA-256 hash-chained, Ed25519-signed JSONL ledger (`audit` / `ledger-verify`) that catches edits, deletions, and reorders.
- **Inspect** incidents, snapshots, seals, upstream drift, and rule packs in a zero-dependency `127.0.0.1` forensics workbench (`deadbolt ui`) with CSP, Host-header, and per-session CSRF token guards—or export a 69 KB standalone offline HTML report (`deadbolt export-html`).

![Deadbolt Forensics Workbench on a 390px mobile viewport](docs/screenshot-mobile.png)

## Architecture
```mermaid
flowchart LR
  Agent["Coding agent or shell"] -->|"PreToolUse JSON / CLI"| Hook["deadbolt hook agent / check"]
  Hook --> Lexer["Shell Lexer\n(unwraps nested shells)"]
  Hook --> Diff["Delta Diff Analyzer\n(tests, CI, secrets)"]
  Lexer --> Engine["Policy Engine\n(33 built-in rules)"]
  Diff --> Engine
  Engine -->|"allow / ask / deny"| Agent
  Engine -->|"flock + SHA-256 + Ed25519"| Ledger["Detached Audit Ledger\n(~/.deadbolt/vault)"]
  CLI["deadbolt snapshot / seal / bundle"] --> Vault["Content-Addressed Vault\n(outside .git)"]
  CLI --> Drift["Remote Ancestry Check\n(HISTORY_REWRITE)"]
  Vault --> Ledger
  Drift --> Ledger
  Ledger --> UI["Embedded 127.0.0.1 Workbench\n& Standalone HTML Export"]
```

## Tech stack
| Layer | Choice | Why |
|---|---|---|
| Core CLI, parser, policy, crypto, vault | Go 1.24 (stdlib only, 0 external runtime deps) | Minimal trusted computing base for an anti-sabotage tool; single 10 MB static binary with 9.2 ms median hook latency |
| Cryptography | `crypto/sha256` + `crypto/ed25519` | Deterministic hash chaining, signed snapshots/seals/bundles, offline verification |
| Local UI & static demo | Embedded vanilla HTML/CSS/JS (`go:embed`) | Zero CDN requests, zero `node_modules` attack surface, 69 KB standalone HTML export |
| E2E verification | Playwright (`e2e/`) at `1440×900` and `390×844` | Validates interactive tamper simulation, live `/api/check`, drawer navigation, mobile overflow, and zero external requests |
| CI & hosting | GitHub Actions + GitHub Pages | Automated `go vet`, `go test -race`, binary build, Playwright E2E, and static demo publishing |

## Quick start
```bash
# Build the zero-dependency binary
git clone https://github.com/vikramwish/deadbolt.git
cd deadbolt
go build -o deadbolt ./cmd/deadbolt

# Initialize policy + detached Ed25519 vault for a repository
./deadbolt init --repo .
./deadbolt snapshot --reason "initial baseline"
./deadbolt seal

# Test sabotage detection (exit code 2 on deny)
./deadbolt check --cmd "git push --force origin main" --raw
./deadbolt check --cmd "echo cm0gLXJmIC5naXQ= | base64 -d | sh" --raw

# Pipe a standard PreToolUse JSON hook payload
echo '{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git reset --hard"}}' | ./deadbolt hook agent

# Preview non-destructive agent settings merge and git hook chaining
./deadbolt install --git-hooks --dry-run

# Verify critical file seals, upstream ancestry, and audit ledger
./deadbolt verify
./deadbolt remote-check --remote origin --fetch
./deadbolt ledger-verify

# Export a full signed backup set (bundle, seal, ledger anchor, BACKUP_MANIFEST.json), or tamper-checked audit CSV/JSONL
./deadbolt backup-all --encrypt --out-dir /path/to/backup-set
./deadbolt export-audit --format csv --out /path/to/audit.csv
./deadbolt maintain --keep 10 --dry-run

# Deep-verify vault bit-rot, inspect health, compare snapshots, or emit SARIF 2.1.0 for CI
./deadbolt doctor
./deadbolt status
./deadbolt key show
./deadbolt policy list --pack quality
./deadbolt policy validate
./deadbolt vault-verify
./deadbolt vault-prune --keep 10 --dry-run
./deadbolt diff-snapshots <from-id> <to-id>
./deadbolt verify --sarif

# Pin the expected Ed25519 key outside $DEADBOLT_HOME to detect keyring replacement
export DEADBOLT_TRUSTED_KEY_ID="$(./deadbolt key show --json | node -e "console.log(JSON.parse(require('fs').readFileSync(0,'utf8')).key_id)")"

# Open the local forensics workbench (synthetic demo or live repo)
./deadbolt ui --demo
```

## Testing
```bash
# Unit and race-detector integration tests across all 9 Go packages
go vet ./...
go test -race -count=1 ./...

# Playwright E2E suite (desktop 1440x900 + mobile 390x844)
cd e2e
npm ci
npx playwright test
```
What is covered:
- Ed25519 keygen/reload (`0600` private key perms), signing, tampering rejection, and deterministic repo IDs.
- `flock`-serialized concurrent ledger appends (12 goroutines × 5 writes), content mutation detection, and line-deletion chain breaks.
- Quote-aware shell splitting, wrapper/env stripping, heredocs, subshells, and bounded nested `sh -c`/`eval` recursion.
- 32 command policy cases, delta-based Edit/Write sabotage detection (legacy skips ignored), audit mode, and rule disabling.
- Detached snapshot + restore surviving complete `.git` deletion, dry-run safety, pre-restore checkpointing, and symlink-escape refusal.
- Seal tampering/deletion/addition detection, real bare-repo force-push `HISTORY_REWRITE` detection, and signed bundle corruption checks.
- PreToolUse JSON hook protocol, idempotent `.bak` settings merge, non-destructive git hook chaining, loopback Host/CSRF/CSP protections, and offline Playwright E2E checks.
- **Automated CI, nightly assurance & releases:** every PR/push enforces zero third-party Go dependencies, `go vet`, `go test -race`, cross-platform builds (`linux/amd64`, `darwin/arm64`, `windows/amd64`), and Playwright E2E (`1440×900` & `390×844`). A nightly workflow (`.github/workflows/nightly-assurance.yml`) runs `./scripts/fault-matrix.sh`, bounded fuzzers (`FuzzShellParserAndPolicy`, `FuzzLedgerVerify`, `FuzzEnvelopeDecrypt`), and benchmarks; `v*` tags trigger `.github/workflows/release.yml` to build stripped cross-platform binaries with `SHA256SUMS.txt`.

## Threat model and limitations
- **What Deadbolt enforces locally:** pre-execution hook/policy blocking, multi-language assertion lexers (Go/TS/Python/Rust), detached snapshots & encrypted `backup-all` sets, signed file seals & upstream force-push detection, **non-root kernel OS sandboxing** (`deadbolt sandbox`: macOS Seatbelt, Linux bubblewrap, Docker/Podman, VM spec), and **default-deny egress auditing** (`deadbolt proxy` / `--proxy-allow`, with kernel-enforced proxy-only TCP on Seatbelt).
- **Hard physical limits (honest boundaries):** no same-host binary, container, or Seatbelt profile can stop a **compromised host root (`uid 0`) / kernel**—mitigate with separate VMs and detect/recover via off-host `backup-all` + `DEADBOLT_TRUSTED_KEY_ID` + `deadbolt witness verify --require-pin`. Likewise, **closed-source remote vendor servers** cannot be inspected from any client; run offline (`deadbolt sandbox` with network denied) or restrict destinations via `--proxy-allow`.
- See [CLI Reference](docs/CLI.md) and [Threat Model](docs/THREAT_MODEL.md) for full command flags, exit codes, and trust boundaries.

## Roadmap
- Add optional `age` wire-format compatibility alongside Deadbolt's native `DEADBOLT-ENC-V1` (AES-256-GCM + PBKDF2-HMAC-SHA256) encrypted bundles.
- Add automated guest-image bootstrapper for `deadbolt sandbox --backend vm` (Lima/Tart/QEMU).
- Add Ed25519 key rotation workflow (`deadbolt key rotate`) re-signing local baselines cleanly with old-key provenance.

## What I learned
- Keeping an anti-sabotage tool on Go's standard library alone eliminates an entire dependency supply-chain surface while delivering 9.2 ms end-to-end hook latency including `flock`, SHA-256 chaining, Ed25519 signing, and `fsync`.
- Writing a quote-aware shell lexer with recursive unwrapping caught obfuscation vectors (`bash -lc`, `sudo env`, `$(...)`, `require('fs').rmSync`) that flat regex guards routinely miss.
- Modeling upstream force-push detection against a real bare git remote and storing content-addressed snapshots outside `.git` turns "backup advice" into testable, reversible invariants.

## License
Released under a custom source-available **MIT License with Anthropic/Claude Exclusion** (`LicenseRef-MIT-NoAnthropic`). See [LICENSE](LICENSE) for full terms. Because of the entity and use exclusion, this is **not** an OSI-approved open-source license and is provided without legal advice. Independent developers and organizations who are not excluded entities may use Deadbolt locally to protect their own repositories from any coding agent.
