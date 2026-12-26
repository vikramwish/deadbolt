# Summary — Deadbolt

- **Status**: `v0.3.0` shipped on branch `autopilot/cli-doctor-and-docs` (PR #13). 12 confirmed correctness/security/recovery defects fixed, regression-tested, fuzz-tested, mutation-tested (6/7 killed; M2 double-locked), optimized through Wave 4 (**12.1× faster** `SealVerify`, **135.7× faster/entry** `AppendBatch`, **2.44× faster / 594× less heap** 32 MiB `Snapshot`), expanded to 33 policy rules, SARIF 2.1.0, signed monotonic `ledger.head` anchor, Windows `LockFileEx`, strict policy validation, external `DEADBOLT_TRUSTED_KEY_ID` key pinning, deep vault verification/GC, `doctor`/`status`/`key show`/`policy`/`diff-snapshots`, and separated UI `snapshot_issues` alerts.
- **Repo**: https://github.com/vikramwish/deadbolt (public, stdlib-only Go 1.24, `LicenseRef-MIT-NoAnthropic`).
- **PRs merged**: PR #1 (MVP), PR #7 (`autopilot/correctness-and-perf`), PR #8 (`reports/ASSURANCE.md`), PR #9 (Wave 3/4 perf), PR #10 (signed `ledger.head` anchor & SARIF 2.1.0), PR #11 (deep vault verify/GC, 27 rules, seal dedup, Windows `LockFileEx`), PR #12 (33 rules, strict policy validator, `DEADBOLT_TRUSTED_KEY_ID`, `DiffSnapshots`), and PR #13 (CLI ops, key-pin enforcement, UI `snapshot_issues`, `docs/CLI.md`, `docs/THREAT_MODEL.md`, `v0.3.0`).
- **Live demo**: https://vikramwish.github.io/deadbolt/
- **Top measured gains (vs original baseline `d262cc8`, Apple M4, Go 1.24)**:
  - `SealVerify_LargeTree`: `1.280 ms → 0.106 ms` (**12.1× faster**, **16.0× fewer allocs**); held-out 2,000-file repo: **0.119 ms** (`O(1)`)
  - `LedgerAppendBatch_50`: `2.93 ms` total (**0.059 ms/entry**, **135.7× faster/entry**)
  - `LedgerAppend_3000Existing`: `7.965 ms → 4.70–5.29 ms` (**721× less memory**: `7.54 MB → 10.5 KB`, **499× fewer allocs**; APFS `fsync` hardware floor)
  - `VaultSnapshot_LargeFiles_NoChange` (32 MiB): `20.00 ms → 8.18 ms` (**2.44× faster**, **594× less heap**: `33.66 MB → 56.7 KB`)
  - `VaultSnapshot_SmallFiles_NoChange` (500×1 KB): `19.73 ms → 10.17 ms` (**1.94× faster**)
  - `VaultRestore_SmallFiles_Full`: `80.58 ms → 45.23 ms` (**1.78× faster**, *with* added full SHA-256 pre-verify, mode restore, and dir `fsync`)
- **Residual boundaries**: see `reports/ASSURANCE.md` and `docs/THREAT_MODEL.md` (same-UID/root/single-disk compromise without off-host `.bundle` + `DEADBOLT_TRUSTED_KEY_ID` + off-vault `anchor export`, physical power-cut storage semantics, and default `snapshots` size-only listing vs `snapshots --deep` / `vault-verify` full SHA-256 scan).
