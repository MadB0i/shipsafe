# Changelog

All notable changes to **ShipSafe** will be documented in this file.

## [0.1.0] - 2026-11-29

### Added
- **20 Local-First Security Rules**:
  - 10 secret & credential detection rules (`SS-SEC-001` through `SS-SEC-010`) covering OpenAI, Anthropic, Stripe live keys, AWS Access Key IDs, Supabase `service_role`/JWT secrets, Google/Gemini/Firebase API keys, GitHub PATs, database URIs with embedded passwords, PEM private keys, and Slack/Discord tokens & webhooks.
  - 10 security misconfiguration rules (`SS-CFG-001` through `SS-CFG-010`) covering unignored `.env` files, client-bundled `NEXT_PUBLIC_`/`VITE_` secrets, wide-open Firebase rules, Supabase RLS misconfigurations, dangerous CORS wildcard configs, dynamic unsanitized XSS sinks, `eval()`/`new Function()`, command injection in `exec`/`execSync`, weak/hardcoded JWT secrets, and disabled TLS verification.
- **Launch Readiness HUD Sidebar**:
  - 0–100 Launch Readiness Score gauge with severity breakdown (`critical`, `high`, `medium`), filterable findings grouped by severity, and click-to-jump editor navigation.
  - Live Status Bar score indicator and automatic debounced scan-on-save (`shipsafe.scanOnSave`).
- **Diagnostics & Quick Fixes**:
  - Native VS Code squiggles in the **Problems** panel with `ShipSafe: Copy AI Fix Prompt` Code Action (`Ctrl+.` / `Cmd+.`) and automatic secret redaction (`***REDACTED***`).
- **Master AI Fix Prompt (Pro)**:
  - `ShipSafe: Copy All AI Fix Prompts` generates a single prioritized, secret-redacted remediation prompt across all workspace findings.
- **Markdown Security Report (Pro)**:
  - `ShipSafe: Export Markdown Security Report` creates a client-ready, redacted `SHIPSAFE-REPORT.md` audit summary.
- **Pro Licensing via `SecretStorage`**:
  - `$19 One-Time` Pro license activation, validation, and deactivation backed by VS Code `SecretStorage` (`shipsafe.activateLicense`, `shipsafe.deactivateLicense`, `shipsafe.upgradeToPro`).
- **Git Pre-Commit Security Guard (Pro)**:
  - `ShipSafe: Install Pre-Commit Security Guard (Pro)` installs a zero-dependency local `.git/hooks/pre-commit` hook that blocks staged secrets and active `.env` files before commit.
- **Marketplace Packaging**:
  - Added `scripts/generateIcon.mjs` generating `media/icon.png` (`128x128` RGBA PNG), `.vscodeignore`, `README.md`, and VS Code Marketplace / Open VSX metadata in `package.json`.
