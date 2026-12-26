# Changelog

All notable changes to Deadbolt are documented in this file.

## v0.6.0 (2026-12-26)
### Kernel Sandboxing, Egress Control & Off-Host Witness Verification
- Added `deadbolt sandbox` (`internal/sandbox/sandbox.go`, `cmd/deadbolt/sandbox.go`) supporting macOS Seatbelt (`sandbox-exec` SBPL `(deny default)` with canonicalized symlink paths and live XNU EPERM tests), Linux bubblewrap (`--unshare-all --cap-drop ALL --unshare-net --ro-bind`), Docker/Podman (`--read-only --cap-drop ALL --security-opt no-new-privileges --network none`), and hardened VM spec output (`deadbolt-ephemeral-vm-spec/v1`).
- Added loopback default-deny egress audit proxy (`internal/proxy/proxy.go`, `cmd/deadbolt/proxy.go`) and `deadbolt sandbox --proxy-allow host1,host2` (kernel-enforced proxy-only TCP on macOS Seatbelt; blocks plaintext credential leaks; logs HTTPS `CONNECT` metadata without silent TLS MITM).
- Added `deadbolt witness verify` / `deadbolt backup-verify` (`cmd/deadbolt/witness.go`) verifying `BACKUP_MANIFEST.json` signatures + every artifact SHA-256, external `ledger.anchor.json`, and `DEADBOLT_TRUSTED_KEY_ID` (`--require-pin`).
- Updated `docs/THREAT_MODEL.md` and `README.md` with honest physical boundaries separating non-root kernel isolation (now mitigated locally) from host root (`uid 0`) compromise and closed-source remote vendor servers.
- Bumped CLI `version` to `0.6.0`.

## v0.5.0 (2026-12-26)
### Security, Policy & Assurance
- Added zero-dependency, O(n) comment- and string-aware assertion lexers (`internal/policy/assertions.go`) for **TypeScript/JavaScript** (strips `//`, `/* */`, quotes, and backtick template literals), **Python** (strips `#`, quotes, and triple-quoted docstrings), and **Rust** (strips `//`, nested `/* /* */ */` block comments, raw strings `r#"..."#`, and char literals without consuming lifetimes). Also detects Rust integration test deletions (`tests/*.rs`).
- Added `FuzzAssertionLexers` (`internal/policy/assertions_fuzz_test.go`, 127,051 execs / 0 panics) and `FuzzEnvelopeDecrypt` (`internal/crypto/envelope_fuzz_test.go`, 320,195 execs / 0 panics / 0 false authentications), wired into `scripts/fault-matrix.sh`.
- Hardened PR/push CI (`.github/workflows/ci.yml`) with zero-third-party dependency enforcement and 3-platform cross-compilation; added scheduled `.github/workflows/nightly-assurance.yml` and tag-triggered `.github/workflows/release.yml` (5 stripped binaries + `SHA256SUMS.txt` via built-in `gh release create`).

### Features & Operability
- Added `deadbolt backup-all --out-dir DIR [--encrypt] [--passphrase-file PATH] [--json]`: refuses degraded state (exit `2`), exports offline git bundle (plain or `DEADBOLT-ENC-V1`), `seal.json`, signed `ledger.anchor.json`, and signed `BACKUP_MANIFEST.json` SHA-256 index (`0600` atomic writes).
- Added `deadbolt maintain [--keep N] [--anchor-out PATH] --dry-run|--yes [--json]` safe automated housekeeping.
- Added `deadbolt export-audit --out PATH [--format jsonl|csv] [--since SEQ] [--allow-tampered]` (refuses tampered ledger unless forensic override passed).
- Added `deadbolt diff-snapshots --stat` one-line `+N ~M -D` output.
- Added CSRF-protected `POST /api/vault/restore-preview` and interactive "Preview restore (dry-run)" button in the local workbench UI (non-mutating; desktop & mobile E2E verified).
- Bumped CLI `version` to `0.5.0`.

## v0.4.0 (2026-12-26)
### Security & Backup Encryption
- Added zero-dependency `DEADBOLT-ENC-V1` authenticated backup encryption (`internal/crypto/envelope.go`, `internal/integrity/bundle_enc.go`) using Go 1.24 stdlib `crypto/pbkdf2` (PBKDF2-HMAC-SHA256, 600,000 default iterations, `[100k, 10M]` bounds) + AES-256-GCM with the full 40-byte header as AAD, random salt/nonce, key zeroing (`clear(key)`), and `0600` atomic writes.
- Added `deadbolt bundle --encrypt [--passphrase-file PATH]` and `deadbolt bundle-decrypt --out <bundle-path> [--passphrase-file PATH] <enc-path>` (reads passphrase from `DEADBOLT_BACKUP_PASSPHRASE` or file, never argv; verifies AEAD, SHA-256, Ed25519 `key_id`/signature, and `git bundle verify` inside a private temp dir before writing plaintext).
- Added Go AST / token-scanner assertion counting (`internal/policy/ast_go.go`) defeating comment-stuffing and string-literal spoofing against `quality.assertions-removed`.
- Blocked `git push --mirror` (`git.force-push`) and `go test -run '^$'` in CI workflows (`ci.weaken-gate`).

### Workbench UI & CLI Polish
- Added CSRF-protected `POST /api/vault/verify` and `POST /api/vault/diff` endpoints plus interactive "Deep verify SHA-256" and "Diff checkpoints" controls in the Snapshots view (desktop & mobile E2E covered).
- Updated `deadbolt doctor --json` to report mismatched `DEADBOLT_TRUSTED_KEY_ID` as structured `keyring: FAIL` (exit `2`) while keeping `openContext` fail-closed (exit `1`), and gated POSIX `0600` mode check on `runtime.GOOS != "windows"`.
- Bumped CLI `version` to `0.4.0`.

## v0.3.0 (2026-12-26)
### Security & Policy
- Added 6 new sabotage-detection rules (33 total): `git.history-wipe`, `git.stash-drop`, `exfil.package-publish`, `fs.chmod-unsafe`, `quality.test-file-deleted`, and `ci.workflow-deleted`.
- Added strict policy schema validator (`internal/config/validate.go`, exposed via `deadbolt policy validate`) rejecting unknown fields, invalid globs, negative sizes, and unknown rule IDs.
- Added external Ed25519 key-pinning via `DEADBOLT_TRUSTED_KEY_ID` (`internal/crypto/pin.go`), enforced across `openContext`, `init`, `bundle-verify`, and `doctor` to detect full `$DEADBOLT_HOME` or keyring replacement.

### Features & Observability
- Added `deadbolt doctor` (6 health checks: keyring perms/pin, strict policy, ledger+anchor, deep vault SHA-256, seals, remote baseline signatures).
- Added `deadbolt status`, `deadbolt key show`, `deadbolt policy list|validate`, and `deadbolt diff-snapshots <from-id> <to-id>`.
- Separated `snapshot_issues` from `ledger_verify` in `WorkbenchState` (`internal/demo/demo.go`, `internal/ui/server.go`) and rendered vault corruption alerts directly in the workbench topbar, overview readout, and snapshots view so degraded vaults never produce false-healthy views or misattribute faults to the ledger.
- Added comprehensive [CLI Reference](docs/CLI.md) and [Threat Model](docs/THREAT_MODEL.md) guides and bumped CLI `version` to `0.3.0`.

## v0.2.0 (2026-12-26)
### Security & Correctness
- Fixed 12 empirically reproduced defects across seal permission checks (`INV-SEAL-MODE`), strict Ed25519 `key_id` enforcement (`INV-KEY-PIN`), cross-repo ledger transplant rejection (`INV-LEDGER-REPO`), fail-loud ledger/snapshot error handling (`INV-LEDGER-WRITE`), truncated blob repair (`INV-BLOB-REPAIR`), pre-validated atomic restores with `--dest DIR` and permission-mode restoration (`INV-VAULT-BLOB`, `INV-RESTORE-EXACT`), ledger-anchored `remote-check` (`INV-REMOTE-ANCHOR`), atomic bundle creation, missing-keyring `bundle-verify`, absolute/parent-relative self-protection (`INV-SELF-PATH`), linked worktree and packed-ref support (`INV-WORKTREE`), and honest UI remote verification (`INV-UI-HONEST`).
- Added signed monotonic `ledger.head` anchor and `deadbolt anchor export|verify` to detect complete ledger deletion and rollback truncation.
- Added overlapping seal-glob deduplication (`internal/integrity/seal.go`).
- Added 3 new policy rules (27 total): `fs.truncate-source`, `git.push-repo-flag`, and `evasion.xargs-rm`, plus protection for `ledger.head` and `*.anchor.json`.
- Added native Windows `LockFileEx`/`UnlockFileEx` cross-process locking (`internal/ledger/lock_windows.go`, zero third-party deps).

### Features
- Added SARIF 2.1.0 CI output via `deadbolt check --sarif` and `deadbolt verify --sarif`.
- Added `deadbolt snapshots --deep`, `deadbolt vault-verify`, and safe `deadbolt vault-prune --keep N --dry-run|--yes` (refuses pruning if any manifest is corrupt).
- Added stdlib-only assurance harness (`internal/harness`) with 16-combo four-layer matrix, independent reference model, bounded sequences, seeded state machines, fuzzers, and benchmarks (`scripts/fault-matrix.sh`).

### Performance (Apple M4, Go 1.24)
- `SealVerify_LargeTree` (500 files): **1.280 ms → 0.106 ms (12.1× faster)**, **16.0× fewer allocs**; held-out 2,000-file repo runs in **0.119 ms** (`O(1)`).
- `LedgerAppendBatch_50`: **2.93 ms total (0.059 ms/entry, 135.7×/entry)** with one atomic `fsync`.
- `LedgerAppend_3000Existing`: **7.54 MB → 10.5 KB (721× less memory)**, **18,476 → 37 allocs (499× fewer)**.
- `VaultSnapshot_LargeFiles_NoChange` (32 MiB): **20.00 ms → 8.18 ms (2.44× faster)**, **33.66 MB → 56.7 KB (594× less heap)**.
- `VaultRestore_SmallFiles_Full`: **80.58 ms → 45.23 ms (1.78× faster)** even with added full SHA-256 pre-verification, mode restoration, and directory `fsync`.

## v0.1.0 (2026-12-26)
- Initial MVP release: zero-dependency Go CLI, 24 policy rules, detached vault, seals, remote drift detection, offline bundles, tamper-evident ledger, embedded `127.0.0.1` forensics workbench, and standalone HTML demo under `LicenseRef-MIT-NoAnthropic`.
