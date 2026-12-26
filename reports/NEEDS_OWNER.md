# Needs Owner — Deadbolt

- Optional: to enable Deadbolt globally across all local agent sessions on this machine, run `deadbolt install --scope user --dry-run` to review the hook config first (Deadbolt intentionally leaves your user-level config files untouched during this build).
- Optional: to guard against total local disk loss in addition to agent or vendor sabotage, copy `.bundle` and `.manifest.json` files produced by `deadbolt bundle` to an encrypted external drive or independent second host.
