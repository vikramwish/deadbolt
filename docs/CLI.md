# Deadbolt CLI Reference

All commands run offline except `remote-check --fetch`, use zero third-party Go dependencies, and accept `--repo DIR` (defaults to current working directory).

## Exit Codes
- `0`: Healthy / allowed / command succeeded.
- `1`: Runtime, configuration, keyring, I/O, or audit ledger append error.
- `2`: Security finding or policy block (`DENY`, seal mismatch, corrupt snapshot, `HISTORY_REWRITE`, tampered ledger, anchor rollback, failed `doctor`, invalid policy).

## Core Commands
| Command | Purpose |
|---|---|
| `deadbolt init [--mode enforce\|audit]` | Create vault, Ed25519 keyring, ledger, and `deadbolt.json` (in that order so failed init leaves no stray policy). |
| `deadbolt status [--json]` | One-glance summary of policy mode, ledger, snapshots, seals, and remote baselines (exits `0` on read success). |
| `deadbolt doctor [--json]` | Run all 6 health checks: keyring perms/pin (POSIX `0600` check skipped on Windows), strict policy, ledger+anchor, deep vault SHA-256, seals, and remote signatures. Emits structured JSON `FAIL` (exit `2`) even on mismatched `DEADBOLT_TRUSTED_KEY_ID`. |
| `deadbolt check --cmd "..." \| --file PATH \| --staged [--raw\|--json\|--sarif]` | Evaluate a shell command, file, or staged git diff against all 33 built-in rules. |
| `deadbolt hook agent` | Standard `PreToolUse` JSON stdin/stdout hook (`claude` accepted as compatibility alias). |
| `deadbolt sandbox [--backend auto\|seatbelt\|bwrap\|docker\|podman\|vm] [--allow-network\|--proxy-allow hosts] [--dry-run] [--json] -- <cmd>` | Execute a command inside kernel/namespace isolation blocking raw syscalls bypassing hooks (`$DEADBOLT_HOME`, keys, `deadbolt.json`, `.git/hooks`, `.git/config`, and network blocked by default; Seatbelt enforces proxy-only TCP). |
| `deadbolt proxy [--repo DIR] [--allow-host host1,*.domain]` | Loopback default-deny HTTP/HTTPS `CONNECT` egress audit proxy (blocks plaintext secret leaks; logs host/port/bytes without TLS MITM). |
| `deadbolt witness verify [--repo DIR] [--backup-dir DIR] [--anchor PATH] [--require-pin] [--json]` | Verify local state and `backup-all` sets (`BACKUP_MANIFEST.json` SHA-256 + Ed25519) against off-host pins/anchors (aliased as `deadbolt backup-verify <dir>`). |
| `deadbolt policy list [--pack NAME] [--json]` | Inspect built-in rules by pack. |
| `deadbolt policy validate [--repo DIR]` | Strictly validate `deadbolt.json` (rejects unknown fields, invalid globs, negative sizes, unknown rule IDs). |
| `deadbolt key show [--json]` | Display Ed25519 key fingerprint, public key hex, and `DEADBOLT_TRUSTED_KEY_ID` export line. |
| `deadbolt snapshot [--reason "..."] [--json]` | Capture content-addressed checkpoint outside `.git`. |
| `deadbolt snapshots [--deep] [--json]` | List valid checkpoints and flag corrupt/missing-blob snapshots (`--deep` checks full blob SHA-256). |
| `deadbolt diff <snapshot-id> [--json]` | Compare a snapshot against the live workspace (content + mode). |
| `deadbolt diff-snapshots [--stat] [--json] <from-id> <to-id>` | Compare any two stored snapshots directly (content + mode); `--stat` prints `+N ~M -D`. |
| `deadbolt restore [--dest DIR] <snapshot-id> --dry-run\|--yes` | Pre-validated atomic rollback (takes pre-restore safety snapshot on in-place restore; `--dest` leaves live repo untouched). |
| `deadbolt vault-verify [--json]` | Full SHA-256 bit-rot verification across all snapshots and referenced blobs. |
| `deadbolt vault-prune --keep N --dry-run\|--yes [--json]` | Safe GC removing older manifests and unreferenced blobs (refuses to run if any snapshot fails deep verify). |
| `deadbolt maintain [--keep N] [--anchor-out PATH] --dry-run\|--yes [--json]` | Automated safe housekeeping: verifies ledger, seals, and deep vault SHA-256; runs safe GC prune and/or exports a refreshed `ledger.head` anchor only when all checks pass (exits `2` and refuses mutations if unhealthy). |
| `deadbolt seal [--json]` / `deadbolt verify [--json\|--sarif]` | Pin and verify SHA-256 + POSIX mode bits on critical workflows, lockfiles, and hooks. |
| `deadbolt remote-check [--remote origin] [--fetch] [--json]` | Ancestry check detecting upstream force-pushes / `HISTORY_REWRITE` with ledger anchor protection. |
| `deadbolt bundle [--out PATH] [--encrypt] [--passphrase-file PATH]` / `deadbolt bundle-verify <path>` / `deadbolt bundle-decrypt --out <path> [--passphrase-file PATH] <enc-path>` | Atomic offline `git bundle` export, optional `DEADBOLT-ENC-V1` encryption (AES-256-GCM + PBKDF2-HMAC-SHA256 600k iter, passphrase via `DEADBOLT_BACKUP_PASSPHRASE` or `--passphrase-file`), and strict Ed25519 + SHA-256 verification before writing plaintext. |
| `deadbolt audit [--limit N] [--decision DENY]` / `deadbolt ledger-verify` | Query and verify `flock`/`LockFileEx`-serialized, hash-chained, Ed25519-signed `ledger.jsonl` + `ledger.head`. |
| `deadbolt backup-all --out-dir DIR [--encrypt] [--passphrase-file PATH] [--json]` | Verify ledger & seals, then export a complete signed backup set (git bundle or `.bundle.dbenc`, `seal.json`, `ledger.anchor.json`, and signed `BACKUP_MANIFEST.json`). Refuses unhealthy state (exit `2`). |
| `deadbolt export-audit --out PATH [--format jsonl\|csv] [--since SEQ] [--allow-tampered]` | Export hash-chained audit entries for SIEM or archives (verifies ledger first; refuses tampered ledger with exit `2` unless `--allow-tampered` is passed). |
| `deadbolt anchor export --out PATH` / `deadbolt anchor verify <path>` | Export and verify an off-vault signed monotonic ledger head checkpoint. |
| `deadbolt install [--scope repo\|user] [--git-hooks] [--dry-run]` | Non-destructive hook merge (`.bak` backup) and linked-worktree-aware git hook chaining. |
| `deadbolt ui [--port 0] [--demo]` / `deadbolt export-html [--demo] [--out PATH]` | Loopback-only (`127.0.0.1`) forensics workbench with CSP + Host + CSRF token guards, or standalone offline HTML export. |
