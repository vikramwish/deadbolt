# Needs Owner — Deadbolt

- Optional: run `design-briefs/deadbolt.md` in Claude Design (`claude.ai`, Artifacts tab, Claude Design, Import repo, Export, Send to local coding agent) for a design upgrade.
- Optional: if you want Deadbolt enabled globally across all your local Claude Code sessions, run `deadbolt install --scope user --dry-run` to review the hook config first (Deadbolt intentionally did NOT touch `~/.claude/settings.json` during this build).
- Optional: to guard against total local disk loss in addition to vendor/agent sabotage, copy `.bundle` + `.manifest.json` files produced by `deadbolt bundle` to an encrypted external drive or independent second host.
