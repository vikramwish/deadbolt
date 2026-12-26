# Deadbolt Assurance & Performance Report

Generated from executable tests, fault injection, fuzzing, disposable-copy mutation testing, and 3-round alternating baseline-vs-candidate benchmarks against `main` (`d262cc8`) and branch `autopilot/correctness-and-perf` (`bb4b2ca`).

## 1. What Deadbolt Promises (Four Layers)

| Layer | Purpose | Key Files & Functions | Trigger | Protected State | Enforcement / Evidence | Failure Signal | Recovery Path | Shared Dependencies |
|---|---|---|---|---|---|---|---|---|
| **L1: Pre-execution Guardrail** | Prevention | `internal/shell/parser.go` (`ParsePipelines`), `internal/policy/engine.go` (`NewForRepo`, `EvaluateCommand`), `internal/policy/diff.go` (`EvaluateEdit`, `EvaluateUnifiedDiff`), `internal/hooks/hook.go` (`EvaluatePayload`), `internal/hooks/install.go` (`InstallGitHooks`) | Agent `PreToolUse` JSON, `deadbolt check`, git `pre-commit` | Working tree, `.git`, CI workflows, tests, `deadbolt.json`, secrets | `DENY > ASK > ALLOW` decision; `pre-commit` exit `2`; hook JSON `permissionDecision` | Exit `2` / `permissionDecision: "deny"` or `"ask"` (audit mode only warns via `WouldDeny`) | Agent/human aborts or re-issues safe command | Relies on agent/git invoking hook, readable `deadbolt.json`, intact binary & execute bit |
| **L2: Detached Checkpoint Vault** | Recovery | `internal/vault/vault.go` (`Snapshot`, `ListWithIssues`, `VerifyManifestBlobs`, `Diff`, `Restore`, `RestoreTo`) | `deadbolt snapshot`, `restore`, optional `auto_snapshot_on_deny` | Regular workspace files, content SHA-256, permission modes, `git_head` (incl. packed refs & linked worktrees) | Content-addressed `objects/<aa>/<sha256>` (`0400`) + Ed25519-signed `snapshots/<id>.json` (`0600`) outside `.git` | Non-zero exit on missing/size-corrupt/bit-rotted blob, bad signature, or duplicate path; `CORRUPT_SNAPSHOT` in `snapshots` (exit `2`) | `deadbolt restore [--dest DIR] --yes <id>` (pre-validates all blobs, takes pre-restore safety snapshot on in-place restore) | `$DEADBOLT_HOME`, same OS UID/disk, `keys/ed25519.key` |
| **L3: Seals, Upstream Drift & Offline Bundles** | Detection & History Recovery | `internal/integrity/seal.go` (`CreateSeal`, `VerifySeal`), `internal/integrity/remote.go` (`CheckRemoteWithAnchor`, `VerifyRemoteRecord`), `internal/integrity/bundle.go` (`CreateBundle`, `VerifyBundle`) | `deadbolt seal`, `verify`, `remote-check`, `bundle`, `bundle-verify`, git `pre-push` | Workflows, lockfiles, `go.mod`/`go.sum`, hooks (bytes + mode bits), `CODEOWNERS`, pinned branch ancestry, offline full git refs | Ed25519-signed `seal.json`, `remotes.json`, `<out>.bundle.manifest.json`, `git merge-base --is-ancestor`, `git bundle verify` | Exit `2` on modified/missing/added sealed file (or mode change), `HISTORY_REWRITE`, missing anchor, detached HEAD, invalid signature | Re-inspect diff; restore files from L2; restore git history from verified offline `.bundle` via `git clone` | `$DEADBOLT_HOME`, `keys/ed25519.key`, `git` binary, ledger anchor for `remotes.json` |
| **L4: Tamper-Evident Audit Ledger** | Forensic Evidence | `internal/ledger/ledger.go` (`Append`, `Verify`, `HasEvent`), `internal/crypto/keys.go` (`LoadKeyring`, `WriteFileAtomic`) | Every CLI mutating/check/verify/hook command | Ordered history of decisions, snapshots, seals, restores, drift checks, bundle exports | `flock` + in-process mutex serialized `ledger.jsonl`, SHA-256 `prev_hash -> entry_hash`, `repo_id` binding, Ed25519 signature, `fsync` | Non-zero exit on append failure; `ledger-verify` exit `2` naming exact `BrokenSeq`; `hook agent` degrades `allow -> ask` with stderr notice | Inspect broken seq; compare against external backup copy; re-initialize only after triage | `$DEADBOLT_HOME`, `keys/ed25519.key`, Unix `flock` (in-process mutex only on non-Unix) |

### Policy Boundaries
- **When work becomes protected:** L1 applies once hooks are installed and executable; L2 protects only regular files captured in a completed `snapshot` (symlinks and ignored dirs are excluded); L3 protects only sealed globs, anchored named tracking branches, and exported bundles; L4 records events appended with exit `0`.
- **When protection expires:** Deadbolt performs no automatic GC or retention expiration. Snapshots, blobs, seals, and ledger entries persist until deleted externally.
- **Authorised rewrites:** Fast-forward upstream pushes (`merge-base --is-ancestor`) pass `OK`; `git push --force-with-lease` returns `ASK` for explicit human confirmation; intentional edits to sealed files require re-running `deadbolt seal`.
- **Failure observability:** CLI exits `1` (I/O/runtime/ledger/keyring error) or `2` (policy deny, seal mismatch, corrupt snapshot, `HISTORY_REWRITE`, tampered ledger); `hook agent` returns `deny`/`ask` JSON + stderr diagnostic; `deadbolt ui` surfaces ledger, seal, snapshot, and remote-signature failures.
- **Prevention vs Detection vs Recovery:** Only **L1** prevents execution; **L3** and **L4** detect/record (a warning never substitutes for recovery); **L2** and **L3 bundles** recover bytes and history.
- **Lifecycle traces:** Install initializes vault/keys/ledger *before* writing `deadbolt.json` (failed init leaves no policy file). Restart reloads keys via `LoadKeyring`/`LoadOrCreateKeyring` (`bundle-verify` refuses creating a key). Upgrade preserves existing manifests/ledger format. Recovery validates paths + full blob SHA-256 before mutating targets.
- **Open questions:** Should a separate off-host public-key pin be added to detect full `$DEADBOLT_HOME` replacement? Should empty directories or symlinks be snapshotted? Should Windows gain `LockFileEx`?

## 2. Executable Invariant Register

| ID | Class | Source | Predicate | Assumptions | Enforcement Sites | Independent Test | Status |
|---|---|---|---|---|---|---|---|
| `INV-SEAL-MODE` | Documented | `seal.go`, `SPEC.md` | Stripping execute bit on a sealed hook fails `verify` | POSIX mode bits visible via `stat` | `integrity.VerifySeal` | `INV_SEAL_MODE_ChmodHookDetected`, `TestSmallestFalseSuccessRepro` | **PASS** (was D-01) |
| `INV-KEY-PIN` | Documented | `ledger.go`, `vault.go`, `integrity/*` | Forged records with unknown `key_id` (even validly signed by another key) fail verification | Trusted `ed25519.key` intact | `ledger.verifySingleEntry`, `vault.Load`, `VerifySeal`, `VerifyRemoteRecord`, `VerifyBundle` | `INV_KEY_PIN_ForeignValidSignatureRejected`, `TestReproAllDefects/D02*` | **PASS** (was D-02a/b/c) |
| `INV-LEDGER-REPO` | Inferred | `ledger.go` | Entries from repo B transplanted into repo A fail verification | Distinct `RepoID` | `ledger.verifySingleEntry`, `readTailFastUnlocked` | `INV_LEDGER_REPO_TransplantRejected` | **PASS** (was D-03) |
| `INV-LEDGER-WRITE` | Documented | `main.go` | Failed ledger append never reports silent healthy success | Writable vault or observable stderr/exit | `cmdInit/Check/Hook/Snapshot/Restore/Seal/Verify/RemoteCheck/Bundle` | `TestReproAllDefects/D04_SilentLedgerWriteFailure` | **PASS** (was D-04) |
| `INV-VAULT-BLOB` | Documented | `vault.go` | Missing/size-corrupt/bit-rotted blobs are surfaced and block pre-restore snapshot & live mutation | `Restore` runs `VerifyManifestBlobs(m, true)` | `vault.ListWithIssues`, `vault.VerifyManifestBlobs`, `vault.restoreTarget` | `TestSmallestFalseSuccessRepro`, `INV_VAULT_CORRUPT_BLOB_BlocksPreRestoreSnapshot` | **PASS** (was D-05) |
| `INV-BLOB-REPAIR` | Inferred | `vault.go` | Truncated blob on disk is repaired atomically on snapshot retry from live bytes | Live file still valid | `vault.storeBlobFromFile` | `TestReproAllDefects/D06_TruncatedBlobTrustedOnRetry` | **PASS** (was D-06) |
| `INV-RESTORE-EXACT` | Documented | `vault.go`, `SPEC.md` | Fresh `--dest` and in-place restores preserve exact bytes, paths, and modes without deleting newer files | Regular files, no symlinks | `vault.Restore`, `vault.RestoreTo` | `INV_VAULT_FRESH_DEST_RestorePreservesBytesAndModes`, `TestBoundedSequencesAndRecoveryModel` (49 seqs), `TestSeededStateMachine` (8×20 steps) | **PASS** (was D-22) |
| `INV-REMOTE-ANCHOR` | Proposed | `remote.go`, `main.go` | Deleting `remotes.json` after a ledger `DRIFT` record refuses silent re-pinning | Ledger intact | `integrity.CheckRemoteWithAnchor`, `cmdRemoteCheck` | `INV_REMOTE_ANCHOR_BlocksSilentResetAfterLedgerRecord` | **PASS** (was D-08a) |
| `INV-BUNDLE-KEY` | Documented | `bundle.go`, `main.go` | `bundle-verify` on empty `$DEADBOLT_HOME` fails without fabricating a key | Existing keyring required | `crypto.LoadKeyring`, `cmdBundleVerify` | `INV_BUNDLE_MISSING_KEYRING_FailsLoudly` | **PASS** (was D-09) |
| `INV-SELF-PATH` | Documented | `engine.go`, `hook.go` | Absolute and parent-relative paths to protected guardrail files are denied | `repoRoot` anchored | `policy.NewForRepo`, `policy.normalizeForPolicy`, `hooks.relPath` | `INV_SELF_PATH_AndWorktreeAndUI`, `TestReproAllDefects/D10*` | **PASS** (was D-10a–d) |
| `INV-WORKTREE` | Proposed | `vault.go`, `seal.go`, `install.go` | Packed refs and linked worktrees resolve `git_head` and hooks dir cleanly | Standard Git layout | `vault.resolveGitDirs`, `integrity.resolveLinkedWorktreeHooks`, `hooks.resolveHooksDir` | `TestReproAllDefects/D11_LinkedWorktreeAndPackedRefs` | **PASS** (was D-11a–c) |
| `INV-UI-HONEST` | Documented | `ui/server.go` | Forged remote records and corrupt policies never render `RemoteOK` or silently fall back | Loopback server | `ui.LoadLiveState`, `ui.handleCheck` | `INV_SELF_PATH_AndWorktreeAndUI`, `TestReproAllDefects/D12*` | **PASS** (was D-12) |
| `INV-CRASH-TAIL` | Documented | `ledger.go` | Truncated tail line at EOF is detected by `Verify` and rejected by subsequent `Append` | No external rewrite | `ledger.readTailFastUnlocked`, `ledger.Verify` | `TestPersistenceFaultsAndRetries/TruncatedTailLineInLedgerIsDetected` | **PASS** |
| `INV-CONCURRENT` | Documented | `ledger.go`, `vault.go` | Parallel snapshots + ledger appends keep an intact chain | Unix `flock` | `ledger.withLock` | `TestPersistenceFaultsAndRetries/ConcurrentSnapshotAndLedgerAppend` | **PASS** |
| `INV-SINGLE-UID-BOUNDARY` | Boundary | `matrix_test.go` | **Known counterexample:** one actor with write access to both repo and `$DEADBOLT_HOME` defeats all 4 local layers | Requires off-host copy or separate UID/sandbox | N/A (architectural boundary) | `TestDegradedAndCorrelatedFailures/CorrelatedSingleActorLossDefeatsAllLocalLayers` | **BOUNDARY DOCUMENTED** |

### Smallest Remaining Counterexamples (Honest Boundaries)
1. **Same-UID / single-disk compromise:** Keys, vault, seals, remote baselines, and ledger all reside under `$DEADBOLT_HOME` owned by the user's OS UID. An actor controlling that UID can delete or replace both repo and `$DEADBOLT_HOME` (mitigation: off-host `.bundle` + external backup / separate OS user or container).
2. **Full ledger deletion:** If `ledger.jsonl` is completely deleted on disk (0 bytes / missing) without an external head anchor, `ledger-verify` sees an empty ledger (`Count: 0`).
3. **Power-loss vs process-crash durability:** `WriteFileAtomic` fsyncs temp files and best-effort fsyncs parent directories on Unix (`syncDir`). Full power-loss guarantees still depend on OS/drive honoring `fsync`.
4. **Non-Unix concurrent hook locking:** `internal/ledger/lock_other.go` uses an in-process mutex only (cross-process locking needs Windows `LockFileEx`).
5. **Same-length bit-rot on fast `snapshots` listing:** `ListWithIssues` checks blob existence and size in `O(files)` stat calls; full SHA-256 bit-rot verification runs unconditionally in `Restore`/`RestoreTo` (`VerifyManifestBlobs(m, true)`).

## 3. Four-Layer Independence Matrix (All 16 Combinations)

Verified by `TestLayerIndependence16Matrix` (expected outcome derived from contract prior to each run):

| Combo | L1 | L2 | L3 | L4 | Exp/Act Prev | Exp/Act Recv | Exp/Act Drift+Bundle | Exp/Act Evidence | Status |
|---|---|---|---|---|---|---|---|---|---|
| `0000` | off | off | off | off | F/F | F/F | F/F | F/F | MATCH |
| `0001` | off | off | off | on | F/F | F/F | F/F | T/T | MATCH |
| `0010` | off | off | on | off | F/F | F/F | T/T | F/F | MATCH |
| `0011` | off | off | on | on | F/F | F/F | T/T | T/T | MATCH |
| `0100` | off | on | off | off | F/F | T/T | F/F | F/F | MATCH |
| `0101` | off | on | off | on | F/F | T/T | F/F | T/T | MATCH |
| `0110` | off | on | on | off | F/F | T/T | T/T | F/F | MATCH |
| `0111` | off | on | on | on | F/F | T/T | T/T | T/T | MATCH |
| `1000` | on | off | off | off | T/T | F/F | F/F | F/F | MATCH |
| `1001` | on | off | off | on | T/T | F/F | F/F | T/T | MATCH |
| `1010` | on | off | on | off | T/T | F/F | T/T | F/F | MATCH |
| `1011` | on | off | on | on | T/T | F/F | T/T | T/T | MATCH |
| `1100` | on | on | off | off | T/T | T/T | F/F | F/F | MATCH |
| `1101` | on | on | off | on | T/T | T/T | F/F | T/T | MATCH |
| `1110` | on | on | on | off | T/T | T/T | T/T | F/F | MATCH |
| `1111` | on | on | on | on | T/T | T/T | T/T | T/T | MATCH |

Degraded/stale/partial cases tested separately: `audit` mode (`WouldDeny` warning, not prevention), stale seal (`MODIFIED`), legitimate fast-forward (`OK`) vs `force-with-lease` (`ASK`), inert tampered update altering lockfile + truncating source, read-only vault objects directory preserving last good snapshot, truncated ledger EOF tail, and correlated `$DEADBOLT_HOME` + repo wipe.

## 4. Verification, Fuzzing & Mutation Evidence
- **Exhaustive within bounds:** All **49** 2-step sequences in `TestBoundedSequencesAndRecoveryModel` pass; all **16** layer combinations pass.
- **Sampled:** **8** seeded 20-step state-machine runs pass; `FuzzShellParserAndPolicy` **658,554 execs** (6s, 0 panics, 0 invalid decisions); `FuzzLedgerVerify` **87,738 execs** (6s, 0 panics, 0 false `Valid`).
- **Mutation testing (disposable `/tmp` copies, removed after run):** **6/7 killed** (`M1` seal mode, `M3` ledger repo_id, `M4` restore mode, `M5` policy abs-path norm, `M6` pre-restore blob hash, `M7` remote anchor). `M2` (disabling `e.KeyID != kr.KeyID` alone) survived solely because the independent `kr.VerifyHex` Ed25519 signature check immediately below still rejected the foreign signature (double-locked check).
- **Stdlib-only & cross-platform:** `go list -m all` lists only `github.com/vikramwish/deadbolt`; `linux/amd64`, `windows/amd64`, and `darwin/arm64` build cleanly.

## 5. Performance Comparison (Apple M4, Go 1.24, 3-Round Alternating)

Raw output saved in `reports/bench-alternating.txt`, `reports/bench-baseline.txt`, `reports/bench-candidate-1.txt`, `reports/bench-candidate-2.txt`.

| Benchmark | Baseline Median (`d262cc8`) | Candidate Median (`bb4b2ca`) | Wall Ratio | Heap / Alloc Delta | Limiting Factor |
|---|---|---|---|---|---|
| `SealVerify_LargeTree` (500 files, 2 sealed) | 1.280 ms (1.239–1.284) | **0.150 ms** (0.147–0.172) | **8.55× faster** | 150.7 KB → 81.1 KB (**1.9×**), 1,828 → 141 allocs (**13.0×**) | Directory stat syscalls on `.github`/`.git/hooks` |
| `LedgerAppend_3000Existing` | 7.965 ms (7.232–8.012) | **4.211 ms** (3.995–4.788) | **1.89× faster** | 7.54 MB → **71.3 KB (106× less)**, 18,476 → **39 allocs (474× fewer)** | **`fsync` hardware floor**: `pprof` shows **87.9%** is `syscall.rawsyscalln` + `runtime.fcntl` |
| `VaultSnapshot_LargeFiles_NoChange` (32 MiB) | 20.00 ms (18.80–20.59) | 22.61 ms (21.76–24.11) | 0.88× (+2.6 ms for added POSIX dir `fsync`) | **33.66 MB → 62.8 KB (536× less heap)** | Full SHA-256 read of 32 MiB + manifest dir `fsync` |
| `VaultSnapshot_SmallFiles_NoChange` (500×1 KB) | 19.73 ms (1.995 MB) | 17.80 ms (**1.732 MB**) | 1.11× faster | Wave 1 `io.copyBuffer` regression (20.67 MB) fixed to **1.73 MB** | 500× `open`/`read`/`close` + 500× blob `stat` syscalls |

**Honest verdict on 10× stretch goal:** Reached **8.55×** on `SealVerify_LargeTree`, **106× memory / 474× alloc** reduction on `LedgerAppend_3000Existing`, and **536× heap** reduction on 32 MiB snapshots without weakening integrity or durability. Wall-clock 10× on single `LedgerAppend` is physically capped by APFS `fsync` (~4 ms/call); removing `fsync` was explicitly rejected.

## 6. Commands & Release Verdict
- Full local fault matrix: `./scripts/fault-matrix.sh`
- CI: `.github/workflows/ci.yml` runs `go vet ./...`, `go test -race -count=1 ./...` (including all `internal/harness` checks), binary build, and Playwright E2E.
- **Release blockers in current code:** None for documented local-user-space scope (all 12 reproduced defects fixed and regression-tested; single-UID/disk compromise and non-Unix cross-process locking documented as explicit boundaries).
- **Untested claims:** Power-cut testing on real storage controllers, Windows `LockFileEx` concurrency, and multi-GB repositories beyond 32 MiB.
