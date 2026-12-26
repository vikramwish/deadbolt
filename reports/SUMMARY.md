# Summary — Deadbolt

- **Status**: MVP built, tested (`go vet`, `go test -race` across 9 packages, 6/6 Playwright E2E across 1440×900 and 390×844), screenshots verified; opening PR for review and CI.
- **Repo**: `github.com/vikramwish/deadbolt` (PRIVATE until CI is green and PR merges, then flip PUBLIC and deploy GitHub Pages).
- **License**: Custom source-available **MIT License with Anthropic/Claude Exclusion** (`LicenseRef-MIT-NoAnthropic`). Not OSI-approved open source; documented honestly in `LICENSE` and `README.md`.
- **Measured metrics**:
  - 0 third-party Go runtime dependencies (stdlib only)
  - 24 built-in sabotage rules across 5 packs
  - 9.2 ms median end-to-end `deadbolt hook agent` latency (min 8.7 ms, max 12.6 ms) including `flock`, SHA-256 chain, Ed25519 sign, and `fsync`
  - 10 MB static binary; 69 KB standalone offline HTML demo (`site/index.html`)
- **PRs merged**: Opening PR on `autopilot/feat-deadbolt-mvp`.
- **Live URL**: Pending GitHub Pages deploy after merge and public flip.
- **Open risks**:
  - Windows file locking falls back to in-process mutex (Unix uses `syscall.Flock`).
  - Assertion-drop detection uses regex heuristics rather than language-specific AST parsing (noted on Roadmap).
- **Next**: Run `pr-review`, fix any Critical/High issues, wait for green CI, squash-merge, flip repo public, enable GitHub Pages, verify live URL.
