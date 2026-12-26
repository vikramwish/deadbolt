# Summary — Deadbolt

- **Status**: Complete. 12 confirmed correctness/security/recovery defects reproduced, fixed, regression-tested, fuzz-tested, mutation-tested (6/7 killed; M2 double-locked), and benchmarked across 3 alternating rounds.
- **Repo**: https://github.com/vikramwish/deadbolt (public, stdlib-only Go 1.24, `LicenseRef-MIT-NoAnthropic`).
- **PRs merged**: PR #1 (MVP), PR #7 (`autopilot/correctness-and-perf`), opening PR #8 (`reports/ASSURANCE.md`).
- **Live demo**: https://vikramwish.github.io/deadbolt/
- **Top measured gains**:
  - `SealVerify_LargeTree`: `1.280 ms → 0.150 ms` (**8.55× faster**, **13.0× fewer allocs**)
  - `LedgerAppend_3000Existing`: `7.965 ms → 4.211 ms` (**1.89× faster**; **106× less memory**, **474× fewer allocs**; remaining 87.9% is APFS `fsync`)
  - `VaultSnapshot_LargeFiles_NoChange` (32 MiB): `33.66 MB → 62.8 KB` (**536× less heap**)
- **Residual boundaries**: see `reports/ASSURANCE.md` (single-UID/disk compromise, full ledger deletion without external head pin, power-cut storage semantics, non-Unix `LockFileEx`, fast listing size-only check vs full SHA-256 on restore).
