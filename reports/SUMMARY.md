# Summary — Deadbolt

- **Status**: `v0.6.0` ready on branch `autopilot/egress-proxy-and-witness` (PR #21). Zero third-party Go runtime deps, 33 policy rules with Go/TS/Python/Rust comment-aware assertion checks, 4 fuzz targets, `DEADBOLT-ENC-V1` encrypted backups, `backup-all` + `witness verify` / `backup-verify`, `deadbolt sandbox` (verified live on macOS XNU Seatbelt; bwrap/Docker/Podman/VM spec), `deadbolt proxy` (default-deny egress + Seatbelt proxy-only TCP), `maintain`, `export-audit`, UI deep verify/diff/restore-preview, nightly assurance CI, and 5-target release workflow.
- **Repo**: https://github.com/vikramwish/deadbolt (public, stdlib-only Go 1.24, `LicenseRef-MIT-NoAnthropic`).
- **PRs merged**: PR #1 (MVP), PR #7–#19 (`v0.2.0`–`v0.5.0`), PR #20 (`deadbolt sandbox` kernel isolation), and PR #21 (`deadbolt proxy`, `deadbolt witness verify` / `backup-verify`, `v0.6.0`).
- **Live demo**: https://vikramwish.github.io/deadbolt/
- **Top measured gains (vs original baseline `d262cc8`, Apple M4, Go 1.24)**:
  - `SealVerify_LargeTree`: `1.280 ms → 0.106 ms` (**12.1× faster**, **16.0× fewer allocs**); held-out 2,000-file repo: **0.119 ms** (`O(1)`)
  - `LedgerAppendBatch_50`: `2.93 ms` total (**0.059 ms/entry**, **135.7× faster/entry**)
  - `LedgerAppend_3000Existing`: `7.965 ms → 4.70–5.29 ms` (**721× less memory**: `7.54 MB → 10.5 KB`, **499× fewer allocs**; APFS `fsync` hardware floor)
  - `VaultSnapshot_LargeFiles_NoChange` (32 MiB): `20.00 ms → 8.18 ms` (**2.44× faster**, **594× less heap**: `33.66 MB → 56.7 KB`)
  - `VaultSnapshot_SmallFiles_NoChange` (500×1 KB): `19.73 ms → 10.17 ms` (**1.94× faster**)
  - `VaultRestore_SmallFiles_Full`: `80.58 ms → 45.23 ms` (**1.78× faster**, *with* added full SHA-256 pre-verify, mode restore, and dir `fsync`)
- **Residual boundaries**: see `reports/ASSURANCE.md` and `docs/THREAT_MODEL.md` (same-UID/root/single-disk compromise without off-host `.bundle` + `DEADBOLT_TRUSTED_KEY_ID` + off-vault `anchor export`, physical power-cut storage semantics, and default `snapshots` size-only listing vs `snapshots --deep` / `vault-verify` full SHA-256 scan).
