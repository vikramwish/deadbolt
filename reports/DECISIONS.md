# Decisions Log — Deadbolt

## D1: Original name `Deadbolt`
- **What**: Named the tool and repo `deadbolt` (`github.com/vikramwish/deadbolt`).
- **Why**: Short, mechanical security metaphor, not a clone of existing tools (`dcg`, `omamori`, `witness`), unused on `vikramwish`.
- **Rejected**: `anticlaude` (workspace folder name — too vendor-narrow and sounds antagonistic rather than engineering-grade), `witness` (clashes with TestifySec Witness).

## D2: Go stdlib-only core (zero third-party runtime dependencies)
- **What**: Core CLI, parser, policy engine, crypto (`crypto/ed25519`, `crypto/sha256`), detached vault, git-bundle verifier, and embedded HTTP forensics workbench written in pure Go with zero external `require` lines in `go.mod`.
- **Why**: An anti-sabotage tool should have the smallest possible trusted computing base—no `node_modules` or PyPI supply-chain surface to hijack. Single static binary also launches in ~2–5 ms for Claude Code `PreToolUse` hooks (vs ~50–80 ms on Node/Python). Adds a Go security/DevOps project to the portfolio alongside existing Rust/Python/TS repos.
- **Rejected**: TypeScript CLI (heavier supply chain, slower hook cold start), Rust (slower iteration and build time for embedded web workbench + regex/JSON ergonomics; Go compiles in <1s and cross-compiles trivially).

## D3: Content-addressed detached vault instead of shadow git index
- **What**: Store snapshots as SHA-256 content-addressed blobs and Ed25519-signed manifests under `$DEADBOLT_HOME/vault/<repo-id>/` outside the repo, completely independent of `.git/`.
- **Why**: Survives `rm -rf .git`, corrupted indexes, and non-git directories. Supports instant dry-run diffs and pre-restore safety checkpoints. Git history is separately backed up via `deadbolt bundle`.
- **Rejected**: Shadow `.git` object store inside repo (destroyed if `.git/` is wiped).

## D4: Hardware Security Vault light theme, zero external CDN assets
- **What**: Built the embedded workbench UI and standalone static demo using matte aluminum `#ECEEF1`, plate `#F7F8FA`, anodized ink `#161B22`, hairline borders, vermilion/emerald/amber/cobalt semantic accents, and offline system font stacks.
- **Why**: Follows `claude-design-bridge` Part C fallback rules and `frontend-design` cliché calibration. Zero external network requests ensures an anti-sabotage tool never phones home or leaks metadata.
- **Rejected**: Google Fonts CDN, dark neon-green hacker aesthetic, purple-gradient SaaS cards.

## D5: MIT License, private-first repo visibility
- **What**: MIT license. Create `vikramwish/deadbolt` as `PRIVATE` until CI is green, secret scan is clean, and README + screenshots are complete; then flip to `PUBLIC` and enable GitHub Pages for the static demo.
- **Why**: Follows `AGENTS.md` autonomy dials and hard floor.
## D6: MIT License + zero Claude dependency (owner direction)
- **What**: Confirmed MIT license in `LICENSE`, removed Claude Design handoff dependency from `NEEDS_OWNER.md`, and kept all design, code, commits, and primary CLI hook interface vendor-agnostic (`deadbolt hook agent` primary, with optional compatibility support for standard `PreToolUse` JSON hooks used by multiple agents).
- **Why**: Owner explicitly requested `MIT + no claude`.
- **Rejected**: Invoking Claude CLI/Design or branding the tool exclusively around one vendor.
## D7: Custom MIT License with Anthropic/Claude Exclusion (`LicenseRef-MIT-NoAnthropic`)
- **What**: Updated `LICENSE` from plain MIT to a custom source-available MIT-based license excluding Anthropic, PBC, its affiliates, successors, contractors acting on its behalf, and its models/products/agents (including Claude and Claude Code) from using, copying, distributing, embedding, training on, or evaluating the Software in any way. Clarifies that independent users may still run Deadbolt locally to protect their own repos from any coding agent.
- **Why**: Explicit owner instruction (`I mean a licesne taht does'nt allow anthropic and claude to use it in anyway`).
- **Caveat**: Because of the entity/use exclusion, this is not OSI-approved open source and is not formal legal advice.

## D8: Native `DEADBOLT-ENC-V1` backup encryption (Go 1.24 stdlib `crypto/pbkdf2` + AES-256-GCM)
- **What**: Implemented `internal/crypto/envelope.go` and `internal/integrity/bundle_enc.go` encrypting both the offline `git bundle` and its signed `.manifest.json` inside one `.bundle.dbenc` container using PBKDF2-HMAC-SHA256 (600,000 default iterations, `[100k, 10M]` header bounds) and AES-256-GCM with the full 40-byte header as AAD. Passphrases come only from `DEADBOLT_BACKUP_PASSPHRASE` or `--passphrase-file`.
- **Why**: Preserves Deadbolt's zero-third-party-dependency invariant while protecting off-host backups and manifest metadata from plaintext exposure and offline tampering.
- **Rejected**: Pulling in `filippo.io/age` (adds external supply-chain deps); accepting `--passphrase` CLI flag (leaks secrets in `ps` and shell history).

## D9: Go AST + scanner assertion counting
- **What**: Used stdlib `go/parser` + `go/ast` for complete `*_test.go` files and `go/scanner` fallback (ignoring comments, strings, and chars) for partial unified-diff fragments.
- **Why**: Closes comment-stuffing and string-literal spoofing bypasses of `quality.assertions-removed` without adding tree-sitter or external parsers.
- **Rejected**: Regex-only counting (trivially spoofed by `// t.Fatal(...)` comments).

## D10: Zero-dependency lexical assertion scanners for TypeScript/JS, Python, and Rust
- **What**: Implemented single-pass O(n) scanners (`internal/policy/assertions.go`) blanking comments, quotes, template literals, Python triple-quoted docstrings, and Rust nested block comments / raw strings (`r#"..."#`) before counting assertions. Fuzzed with `FuzzAssertionLexers`.
- **Why**: Closes comment/docstring/string spoofing across the top four portfolio languages without pulling in tree-sitter C bindings or external parsers.
- **Rejected**: Shipping CGO/tree-sitter dependencies (breaks zero-dependency static cross-compilation).

## D11: Tamper-checked `export-audit` and unified `backup-all`
- **What**: `export-audit` refuses to export a tampered ledger (exit `2`) unless `--allow-tampered` is explicitly supplied for forensic dumps; `backup-all` verifies ledger+seals before writing bundle, `seal.json`, `ledger.anchor.json`, and signed `BACKUP_MANIFEST.json` with SHA-256 digests.
- **Why**: Ensures off-host archives and SIEM exports never silently launder corrupted evidence as clean.

## D12: Kernel sandboxing via `deadbolt sandbox` (Seatbelt, bwrap, Docker/Podman, VM spec)
- **What**: Implemented `internal/sandbox/sandbox.go` with macOS Seatbelt `(deny default)` (symlink-canonicalized, split `(allow signal (target self))`, `file-map-executable`, proxy-only `(remote ip "localhost:<port>")`), Linux `bwrap`, Docker/Podman, and VM spec JSON.
- **Why**: Stops non-root agents and raw syscalls bypassing hooks. Explicitly verified live against XNU (`Operation not permitted` / `PermissionError`, rejecting exit `71` `execvp` failures).
- **Rejected**: Claiming same-host sandboxes stop `uid 0` / host kernel compromise (physically impossible); pretending an unprovisioned VM image booted.

## D13: Default-deny egress audit proxy (`deadbolt proxy`) and `deadbolt witness verify` without silent TLS MITM
- **What**: Built loopback HTTP/HTTPS `CONNECT` allowlisting proxy (`internal/proxy/proxy.go`) recording host/port/bytes and blocking plaintext secret leaks, plus `witness verify` / `backup-verify` checking external pins/anchors and `BACKUP_MANIFEST.json` digests.
- **Why**: Gives honest outbound visibility and off-host root-compromise detection without weakening TLS trust or making false claims about inspecting closed-source remote vendor servers.
