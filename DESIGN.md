# Design System — Deadbolt Forensics Workbench

**Aesthetic direction:** Hardware Security Vault / Swiss Precision Instrument (self-authored standalone design system — zero external design-tool or font-CDN dependencies).

## Review against generic-AI clichés
- Avoided warm-cream + serif + terracotta (`#D97757`), avoided dark-mode + neon acid green, avoided purple-gradient SaaS cards, avoided identical rounded cards with soft grey shadows, avoided all-caps eyebrow spam, avoided emoji icons and `→` button suffixes.
- Committed instead to a **matte machined-aluminum light instrument panel** with anodized hairline borders, crisp tabular telemetry, geometric 1px inline SVG icons, and a **single memorable centerpiece**: the interactive **Hash-Chain Integrity Strip** across the top of Overview where clicking "Simulate tamper" mutates one historical byte in-browser and snaps every downstream link vermilion.

## Color Tokens
- `--plate-bg`: `#ECEEF1` (matte aluminum ground)
- `--panel-bg`: `#F7F8FA` (elevated instrument plate)
- `--panel-sunken`: `#E3E6EB` (recessed command/diff well)
- `--ink`: `#161B22` (anodized charcoal ink)
- `--ink-muted`: `#44505E` (secondary steel ink, >= 6:1 contrast on `#F7F8FA`)
- `--rule`: `#C9CFD8` (1px crisp mechanical hairline)
- `--rule-strong`: `#9AA4B2` (focused / active border)
- `--vermilion`: `#B83220` (`DENY` / tamper / history rewrite — high-contrast >= 5.2:1 on light plates)
- `--vermilion-soft`: `#FBECE9`
- `--emerald`: `#196B48` (`ALLOW` / verified seal / intact chain)
- `--emerald-soft`: `#E6F3EC`
- `--amber`: `#8F5400` (`ASK` / modified / caution — AA contrast on light plates)
- `--amber-soft`: `#FAF1DF`
- `--cobalt`: `#1E4675` (snapshots / active selection / neutral actions)
- `--cobalt-soft`: `#E8EFF7`

## Typography (100% offline — zero external font requests)
- Sans display & UI: `"IBM Plex Sans", "Helvetica Neue", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif`
- Monospace (hashes, SHAs, commands, diffs, timestamps): `"IBM Plex Mono", "SF Mono", ui-monospace, SFMono-Regular, Menlo, monospace`
- `font-variant-numeric: tabular-nums` on counts, sizes, sequences, and timestamps.
- Body line length capped below `80ch` for prose blocks (Threat Model, Incident reasons).

## Layout & Wireframe
Left-aligned precision workspace with a fixed `220px` mechanical rail on desktop (`>= 960px`) collapsing to a clean top bar + horizontal tab strip on mobile (`390px`):

```
+---------------+--------------------------------------------------+
| [LOCK]        | Chain Status: INTACT (12 entries)  [Mode: DEMO]  |
| Deadbolt      +--------------------------------------------------+
|               | Overview metrics (flat hairline-divided band)    |
|  Overview     +--------------------------------------------------+
|  Incidents    | HASH-CHAIN INTEGRITY STRIP  [Simulate tamper]    |
|  Snapshots    | [00]--[01]--[02]--[03]--[04]--[05]--[06]--HEAD   |
|  Seals/Drift  | Click block to inspect SHA-256 + Ed25519 link    |
|  Policy/Hooks +--------------------------------------------------+
|               | Recent blocked sabotage  |  Quick command check  |
| Vault status  | (rows w/ rule + reason)  |  (live dry-run input) |
+---------------+--------------------------------------------------+
```

## Motion & Accessibility
- Single purposeful state transition on Hash-Chain tamper snap and drawer open; disabled automatically under `prefers-reduced-motion: reduce`.
- Semantic `<nav>`, `<main>`, `<header>`, `<button>`, visible `:focus-visible` cobalt ring, ARIA `aria-selected` tabs and `aria-live="polite"` status region for verification and command check results.
- Responsive from `390px` to `1440px+` with zero horizontal page overflow.
