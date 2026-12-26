# Deadbolt Threat Model

Deadbolt is a user-space, zero-dependency, local-first defense against accidental or adversarial repository sabotage. It complements—not replaces—OS isolation and off-host backups.

## Assets Protected
- Working-tree source files (content bytes and POSIX mode bits).
- Git history, refs, hooks, and `.git/config`.
- CI workflows, lockfiles, `package.json` scripts, and test suites.
- Local secrets (`.env`, SSH keys, cloud credentials, private keys).
- Guardrail integrity (`deadbolt.json`, `ledger.jsonl`, `ledger.head`, `seal.json`, `remotes.json`).

## Trust Boundaries
1. **Repository vs `$DEADBOLT_HOME`:** Vault blobs, signed manifests, seals, remote baselines, ledger, and Ed25519 keys live outside the repo directory so `rm -rf .git` or `git reset --hard` cannot erase recovery points.
2. **External key & anchor pins:** Exporting `DEADBOLT_TRUSTED_KEY_ID` (from `deadbolt key show`) outside `$DEADBOLT_HOME` detects keyring replacement. Exporting `deadbolt anchor export` off-vault detects ledger rollback or truncation even if `ledger.head` is also tampered.
3. **Off-host offline bundles:** Copying `.bundle` + `.manifest.json` files to a separate drive or host survives total single-disk loss or same-UID compromise.

## Attacks Mitigated
- Destructive shell/git commands (`reset --hard`, `clean -f`, `push --force`, `filter-branch`, `reflog expire`, `rm -rf`, `truncate`, `cp /dev/null`, `dd`, `chmod -R 777`).
- Shell evasion (`bash -lc`, `eval`, `$(...)`, backticks, `base64 -d | sh`, `curl | bash`, `xargs rm`, inline Python/Node deletion).
- Silent quality sabotage (newly added skips, >50% assertion removal with comment/string/docstring-aware scanning across Go, TypeScript/JS, Python, and Rust, deleted test/workflow files including `tests/*.rs`, `continue-on-error: true`, `go test -run '^$'`, gutted `package.json` scripts).
- Credential exfiltration/writes and rogue git remotes (`git remote add`, `push --repo=`, `push --mirror`).
- Self-tampering via relative, parent-relative (`../`), or absolute paths targeting policy, hooks, or anchor files.
- Out-of-band file/mode tampering (sealed files, hook execute bit removal), truncated/bit-rotted blobs, upstream force-pushes, and forged records signed with unknown Ed25519 keys.
- Plaintext exposure of off-host backups via `DEADBOLT-ENC-V1` authenticated encryption (AES-256-GCM + PBKDF2-HMAC-SHA256, 600k iterations, wrapping both bundle and manifest JSON).

## Out of Scope / Honest Limitations
- **Root or same-UID OS compromise:** One actor controlling both the repo and `$DEADBOLT_HOME` without off-host backups/pins can delete or replace every local copy. Pair with containers, VMs, macOS Seatbelt, or Linux bubblewrap.
- **Closed-source remote vendor infrastructure:** Deadbolt cannot inspect remote cloud servers or model weights.
- **Physical power-loss testing:** Deadbolt issues `fsync` on temp files and best-effort parent-directory `fsync` on Unix, but physical drive power-cut behavior depends on OS and hardware compliance.
