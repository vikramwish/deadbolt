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
- Destructive shell/git commands (`reset --hard`, `clean -f`, `push --force`, `push --mirror`, `filter-branch`, `reflog expire`, `rm -rf`, `truncate`, `cp /dev/null`, `dd`, `chmod -R 777`).
- Shell evasion (`bash -lc`, `eval`, `$(...)`, backticks, `base64 -d | sh`, `curl | bash`, `xargs rm`, inline Python/Node deletion).
- Raw syscalls bypassing user-space hooks (for non-root processes) via `deadbolt sandbox`: macOS Seatbelt (`sandbox-exec` SBPL `(deny default)`), Linux bubblewrap (`--unshare-all --cap-drop ALL --unshare-net`), Docker/Podman (`--read-only --cap-drop ALL --security-opt no-new-privileges --network none`), and hardened VM spec (`deadbolt-ephemeral-vm-spec/v1`).
- Unauthorized outbound destinations and plaintext credential uploads via `deadbolt proxy` / `deadbolt sandbox --proxy-allow` (with kernel-enforced loopback proxy-only TCP on macOS Seatbelt).
- Silent quality sabotage (newly added skips, >50% assertion removal with comment/string/docstring-aware scanning across Go, TypeScript/JS, Python, and Rust, deleted test/workflow files including `tests/*.rs`, `continue-on-error: true`, `go test -run '^$'`, gutted `package.json` scripts).
- Credential exfiltration/writes and rogue git remotes (`git remote add`, `push --repo=`, `push --mirror`).
- Self-tampering via relative, parent-relative (`../`), or absolute paths targeting policy, hooks, or anchor files.
- Out-of-band file/mode tampering (sealed files, hook execute bit removal), truncated/bit-rotted blobs, upstream force-pushes, and forged records signed with unknown Ed25519 keys.
- Plaintext exposure of off-host backups via `DEADBOLT-ENC-V1` authenticated encryption (AES-256-GCM + PBKDF2-HMAC-SHA256, 600k iterations, wrapping both bundle and manifest JSON).

## Hard Physical Limits (Honest Boundaries)
- **Host root (`uid 0`) or host kernel compromise:** No same-host user-space tool, Seatbelt profile, bubblewrap namespace, or container can stop an attacker who controls the host kernel or root account from bypassing hooks, reading RAM, or deleting local files. Mitigate with a separate VM/machine for untrusted execution, and **detect/recover** rewrites by storing `DEADBOLT_TRUSTED_KEY_ID`, `ledger.anchor.json`, and `backup-all` sets off-host (or on write-once media) and auditing via `deadbolt witness verify --require-pin`.
- **Closed-source remote vendor servers:** No client-side tool can mathematically or practically inspect proprietary code, prompts, weights, or retention happening on remote servers you do not control. Use `deadbolt sandbox` (offline `--allow-network=false`) to prevent data from leaving the host, or `--proxy-allow` to default-deny and log every outbound host/port/byte count (without silent TLS MITM).
- **Automated VM boot:** `deadbolt sandbox --backend vm` emits an auditable hardened VM specification (zero host vault/secret mounts) rather than pretending a guest image is pre-provisioned.
- **Physical power-loss testing:** Deadbolt issues `fsync` on temp files and best-effort parent-directory `fsync` on Unix, but physical drive power-cut behavior depends on OS and hardware compliance.
