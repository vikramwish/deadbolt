# UI Design Brief: Deadbolt (archived — implemented directly without external design tools)

**Repo:** https://github.com/vikramwish/deadbolt
**What it is:** Zero-dependency local-first anti-sabotage guardrail, detached checkpoint vault, and tamper-evident forensics workbench for AI coding agents and untrusted upstream changes.
**Who it's for:** Solo developers, SDETs, and DevOps/Security engineers who need to verify in 10 seconds whether their repo, tests, CI workflows, and audit ledger are intact—and inspect blocked sabotage attempts.

## Aesthetic direction
- Direction: Hardware Security Vault / Swiss Precision Instrument — matte machined aluminum (`#ECEEF1`), crisp plate panels (`#F7F8FA`), anodized ink (`#161B22`), 1px mechanical hairlines, vermilion (`#B83220`) reserved strictly for `DENY` and tamper breaks, relay emerald (`#196B48`) for verified seals, amber (`#8F5400`) for `ASK`, cobalt (`#1E4675`) for snapshots and focus.
- References: Braun/Rams hardware test instruments, Fluke calibration readouts, classic Swiss railway timetables.
- Type: Offline system neo-grotesque (`IBM Plex Sans` fallback stack) + monospace (`IBM Plex Mono` fallback stack) exclusively for SHAs, commands, diffs, and timestamps. Zero external CDN requests.
- Avoid: generic SaaS rounded cards, purple gradients, dark neon-green hacker clichés, warm-cream/terracotta editorial defaults, emoji icons, arrow button suffixes.

## Screens and states
1. **Overview**: Hairline-divided readout band, interactive **Hash-Chain Integrity Strip** (with Simulate Tamper button that breaks the chain visually from the mutated block onward), recent blocked sabotage feed, and live command dry-run input.
2. **Incidents & Ledger**: Search/filter controls (`All`, `DENY`, `ASK`, `ALLOW`, `SNAPSHOT`, `SEAL`, `DRIFT`), live command/edit tester, tabular event log, and slide-over Inspector Drawer showing rule ID, rationale, diff snippet, `prev_hash`, `entry_hash`, and Ed25519 signature status.
3. **Vault Snapshots**: Checkpoint timeline with file count, size, git HEAD at capture, dry-run diff preview, and manifest inspection.
4. **Seals & Drift**: Protected critical files table (expected vs actual SHA-256 + Ed25519 signature badge) and upstream branch ancestry panel flagging force-push / history rewrites.
5. **Policy & Hooks**: Rule pack summary with rule IDs and severities, copyable Claude Code `PreToolUse` hook JSON config, and honest Threat Model & Limitations section.

For every screen, also show: empty, loading, tamper-error, and mobile (390px).

## Components (use these names)
- `RailNav`, `StatusReadoutBand`, `HashChainStrip`, `ChainBlockInspector`, `CommandTester`, `IncidentTable`, `IncidentDrawer`, `SnapshotList`, `SealTable`, `DriftPanel`, `PolicyPackList`, `HookConfigBox`, `ThreatModelPanel`

## Content
Use real rule IDs, CLI commands, and threat-model copy from `SPEC.md` and `internal/demo/demo.go`. No lorem ipsum.

## Deliverables
- Interactive prototype of all screens
- Design tokens (color, type scale, spacing, radii)
- Edge cases: broken hash chain, missing seal file, upstream `HISTORY_REWRITE` alert, empty filter match, mobile 390px
- Export: "Send to local coding agent"
