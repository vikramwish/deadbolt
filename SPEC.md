# Deadbolt — Specification

## 1. Problem
Developers relying on AI coding agents (Claude Code, Codex, Cursor, Gemini CLI) and third-party tools face five concrete sabotage vectors—both accidental and adversarial:

1. **Destructive agent commands** (`git reset --hard`, `git push --force`, `rm -rf`, `.git` destruction) executed autonomously or via indirect prompt injection.
2. **Shell evasion and obfuscation** (`bash -c "..."`, `eval`, base64-decoded pipes to shell, `python -c "shutil.rmtree(...)"`, `--no-verify`).
3. **Silent quality-gate weakening** (adding `.skip`/`@pytest.mark.skip`, deleting assertions, inserting `@ts-ignore`/`eslint-disable`, adding `continue-on-error: true` to CI, turning `package.json` test scripts into `exit 0`).
4. **Outbound exfiltration and self-tampering** (uploading `.env`/keys with `curl`/`scp`, adding rogue git remotes, modifying `.claude/settings*.json`, `.git/hooks/*`, `.git/config`, or Deadbolt's own policy and vault).
5. **Third-party / vendor / upstream sabotage** (silent out-of-band tampering with lockfiles or CI by compromised packages or auto-updaters, upstream force-pushes rewriting commit history, or vendor lockout/outage deleting cloud access).

Prompt instructions ("please don't break things") are advisory—models ignore them or get prompt-injected. Deadbolt provides a deterministic, zero-dependency local enforcement layer, an independent detached checkpoint vault, and a tamper-evident forensics ledger.

## 2. Users
- **Solo developers** using AI coding agents locally who want hard pre-execution guardrails and instant rollback.
- **SDET / QA engineers** who want to prevent silent test skipping, assertion deletion, and CI weakening.
- **DevOps / Security engineers** who want signed integrity seals on workflows/lockfiles, upstream history-rewrite detection, and offline git bundles.

## 3. User Stories
1. As a developer using Claude Code, I want every `Bash`, `Edit`, `Write`, and `MultiEdit` tool call checked in <10 ms before execution so destructive commands and obfuscated evasions are blocked with a clear reason.
2. As an SDET, I want newly added test skips, assertion drops, lint suppressions, and CI `continue-on-error` edits caught before they land so agents cannot fake green builds.
3. As a developer protecting secrets and guardrails, I want attempts to exfiltrate credentials, add unknown remotes, or edit `.claude/settings*.json` / `.git/hooks/*` / `deadbolt.json` denied automatically.
4. As a developer recovering from a mistake or rogue process outside hooks, I want full working-tree snapshots stored in an external detached vault (`~/.deadbolt/vault/<repo-id>/`) so even `rm -rf .git` cannot destroy my checkpoints, and rollback creates a safety pre-restore snapshot first.
5. As a maintainer defending against upstream/vendor sabotage, I want Ed25519-signed SHA-256 seals on critical files, upstream force-push/history-rewrite detection, and verified offline `git bundle` exports.
6. As an incident reviewer, I want every event appended to an `flock`-serialized, SHA-256 hash-chained, Ed25519-signed JSONL ledger that fails verification loudly if any historical entry is edited, reordered, or deleted.
7. As a user inspecting what happened, I want a zero-dependency local web workbench (`127.0.0.1`) and a standalone offline HTML export showing the hash chain, incidents, snapshots, integrity seals, upstream drift, and policy rules.

## 4. Acceptance Criteria (Testable)
- [ ] **AC1 (PreToolUse hook protocol)**: `deadbolt hook agent` reads standard PreToolUse JSON on stdin and emits valid `hookSpecificOutput` JSON (`hookEventName: "PreToolUse"`, `permissionDecision: "deny" | "ask" | "allow"`, `permissionDecisionReason`), exiting `0`; `deadbolt check --raw` exits `2` on deny and `0` on allow.
- [ ] **AC2 (Destructive + evasion detection)**: Lexer/parser splits chained commands (`&&`, `||`, `;`, `|`, `$(...)`), strips env/wrapper prefixes (`env`, `sudo`, `command`, `exec`, `timeout`), unwraps nested `sh -c`/`bash -c`/`eval` up to depth 4, catches base64-to-shell, python/node destructive one-liners, `git -C ... -c core.hooksPath=...`, `--no-verify`, force-push, hard reset, clean `-fd`, and dangerous `rm -rf`. Safe temp cleanup and normal git/test commands pass.
- [ ] **AC3 (Diff sabotage detection)**: Compares before/after file content so *newly added* skips, assertion drops (>50% removed in test files), lint suppressions, CI bypasses, `package.json` script gutting, embedded credential patterns, and self-protection file edits are blocked without false-positiving on legacy unchanged skips.
- [ ] **AC4 (Detached vault & safe rollback)**: Snapshots store content-addressed SHA-256 blobs outside the repository, ignore configured dirs, refuse symlinks escaping repo root, preserve work even if `.git` is deleted, and `restore` validates path traversal, supports `--dry-run`, and takes a pre-restore safety snapshot before writing.
- [ ] **AC5 (Signed seals, drift, and bundles)**: `seal` and `verify` detect 1-byte tampering, missing files, and unexpected new files in protected globs using Ed25519 + SHA-256. `remote-check` records known commit ancestry and flags `HISTORY_REWRITE` when a tracked ref is no longer an ancestor of the new remote head (tested locally against a real bare git remote!). `bundle` creates and verifies a `git bundle` + signed manifest.
- [ ] **AC6 (Tamper-evident ledger)**: Concurrent appends serialize via `flock`, chain `prev_hash -> entry_hash` with SHA-256, and sign with Ed25519. Mutating, deleting, or reordering any line causes `ledger-verify` to return non-zero naming the broken sequence index.
- [ ] **AC7 (Safe install & self-protection)**: `deadbolt init` writes `deadbolt.json` and initializes vault keys; `deadbolt install --dry-run` previews Claude Code hook merge and git hook chaining without mutating files; real installs create `.bak` backups and chain existing git hooks non-destructively.
- [ ] **AC8 (Workbench security & UX)**: `deadbolt ui` binds exclusively to `127.0.0.1`, validates `Host` and per-session token on API routes, sends strict CSP headers (`default-src 'self'; connect-src 'self'`), makes zero external network requests, passes Playwright E2E and screenshot capture at `1440×900` and `390×844`, and `deadbolt export-html --demo` outputs a fully standalone offline interactive demo.
- [ ] **AC9 (Zero runtime dependencies)**: `go.mod` contains zero third-party `require` dependencies. `go test -race ./...`, `go vet ./...`, and `go build` succeed cleanly.

## 5. Non-Goals
1. **Kernel-level OS sandboxing / root compromise defense**: Deadbolt runs in user space and complements—not replaces—containers, VMs, Seatbelt, or bubblewrap.
2. **Remote vendor server inspection**: Deadbolt cannot inspect Anthropic's, GitHub's, or any SaaS vendor's backend infrastructure; it protects local state, history, CI/test integrity, and offline recoverability.
3. **Full multi-language AST taint analysis / secret vault replacement**: Targets high-signal sabotage, credential exfiltration, and CI/test weakening patterns without trying to replace dedicated SAST scanners.
4. **Cloud sync, telemetry, or paid accounts**: 100% local-first.

## 6. Data Model
- **Policy (`deadbolt.json`)**: `version`, `repo_id`, `mode` (`enforce` | `audit`), `allowed_remotes[]`, `protected_globs[]`, `seal_globs[]`, `ignore_dirs[]`, `max_blob_bytes`, `disabled_rules[]`, `auto_snapshot_on_deny`.
- **LedgerEntry (`vault/<repo-id>/ledger.jsonl`)**: `seq`, `timestamp`, `repo_id`, `event_type` (`DECISION` | `SNAPSHOT` | `RESTORE` | `SEAL` | `VERIFY` | `DRIFT` | `BUNDLE` | `INSTALL`), `decision` (`ALLOW` | `ASK` | `DENY` | `INFO` | `FAIL`), `tool`, `rule_id`, `severity`, `summary`, `target`, `detail`, `prev_hash`, `entry_hash`, `signature`, `key_id`.
- **SnapshotManifest (`vault/<repo-id>/snapshots/<id>.json`)**: `id`, `created_at`, `reason`, `repo_root`, `git_head`, `file_count`, `total_bytes`, `files[]` (`path`, `mode`, `size`, `sha256`), `manifest_hash`, `signature`, `key_id`.
- **SealManifest (`vault/<repo-id>/seal.json`)**: `created_at`, `repo_id`, `files[]` (`path`, `sha256`, `size`, `mode`), `manifest_hash`, `signature`, `key_id`.
- **RemoteState (`vault/<repo-id>/remotes.json`)**: map of `remote/branch -> {commit_sha, recorded_at, history_shas[], signature}`.

## 7. CLI & HTTP API Surface
CLI:
- `deadbolt init [--repo DIR] [--mode enforce|audit]`
- `deadbolt check [--cmd "..."] [--file PATH] [--raw] [--json]`
- `deadbolt hook agent` (stdin JSON -> `PreToolUse` stdout JSON)
- `deadbolt snapshot [--reason "..."]`
- `deadbolt snapshots [--json]`
- `deadbolt diff <snapshot-id>`
- `deadbolt restore <snapshot-id> [--dry-run] [--yes]`
- `deadbolt seal [--repo DIR]`
- `deadbolt verify [--repo DIR] [--json]`
- `deadbolt remote-check [--remote origin] [--fetch] [--json]`
- `deadbolt bundle [--out PATH] [--repo DIR]`
- `deadbolt bundle-verify <bundle-path> [--json]`
- `deadbolt audit [--limit N] [--decision DENY] [--json]`
- `deadbolt ledger-verify [--json]`
- `deadbolt install [--scope repo|user] [--git-hooks] [--dry-run]`
- `deadbolt ui [--port 0] [--demo] [--no-open]`
- `deadbolt export-html [--demo] [--out PATH]`

Local Workbench API (`127.0.0.1` only, token-protected on mutating/check endpoints):
- `GET /api/state` (redacted status, chain verification, incidents, snapshots, seals, drift, policy, rules)
- `POST /api/check` (evaluate a command or edit payload live against active rules)
- `POST /api/ledger/verify` (re-verify ledger integrity)
- `GET /api/snapshot/{id}` (snapshot file manifest + diff against workspace)

## 8. UI Screens
See `DESIGN.md` and `design-briefs/deadbolt.md`.
1. Overview (Integrity status strip + interactive Hash-Chain Visualizer + Simulate Tamper toggle + recent blocked feed)
2. Incidents & Ledger (searchable/filterable table + live Command Tester + incident inspector drawer)
3. Vault Snapshots (checkpoint list + file manifest + workspace drift preview)
4. Seals & Drift (protected file SHA-256/Ed25519 table + upstream ancestry history-rewrite view)
5. Policy & Hooks (rule pack toggle matrix + Claude Code hook config generator + Threat Model & Limitations)

## 9. Risks & Mitigations
- **False positives blocking legitimate developer work**: Every rule includes clear `ASK` vs `DENY` severity, explicit safe exceptions (e.g., `rm -rf` inside `/tmp`), delta-based diff inspection (only *newly added* suppressions/skips), and policy `disabled_rules` / `audit` mode.
- **Concurrent hook writes corrupting ledger**: Guarded by `syscall.Flock` exclusive lock + atomic write-and-sync for state files.
- **Self-bypass**: `deadbolt.json`, `.deadbolt/`, `$DEADBOLT_HOME`, `.claude/settings*.json`, `.git/hooks/*`, and `.git/config` are protected by default rules.
- **Local UI DNS rebinding / CSRF**: Binds strictly to `127.0.0.1`, validates `Host` header, checks `X-Deadbolt-Token` on `POST`, and emits strict CSP with no external origins.
- **Symlink escape during snapshot/restore**: Refuses symlinks whose resolved path leaves the repo root.
