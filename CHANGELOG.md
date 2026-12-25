# Changelog

All notable changes to **ShipSafe** will be documented in this file.

## [0.3.1] - 2026-12-25

### Security & Hardening
- **`R-01` (Arbitrary File Edit Defense):** Locked `shipsafe.ignoreFinding` strictly to authoritative findings in `DiagnosticsManager`, validated `ruleId` against `/^SS-(?:SEC|CFG)-\d{3}$/`, enforced `realpath`-verified workspace containment, and blocked `//` inline comments inside `.json`/`.jsonc`/`.ipynb` files.
- **`R-02` (Symlink & Workspace Containment Parity):** Enforced `lstat` + `realpath` containment across `readSingleFile()`, `loadIgnoreChainForFile()`, and `openFinding()` (blocking parent-directory symlinks escaping workspace root).
- **`R-04` (Hover Markdown Hardening):** Narrowed `markdown.isTrusted` to `{ enabledCommands: [...] }`, percent-encoded `(` / `)` in command URI args, and escaped Markdown control characters in `ruleId`, `title`, and `explanation`/`message`.
- **`R-05` (DB URI Query-String Redaction):** Added canonical `SENSITIVE_QUERY_PARAM_SOURCE` and `redactUriQuerySecrets()` across `fixPromptBuilder.ts` and pre-commit hook stderr previews.
- **`R-06`, `R-08`, `R-09` (ReDoS & Tail-Latency Elimination):** Replaced backtracking `DIRECTIVE_RE` with an `O(n)` parser (`suppression.ts` & hook), replaced backtracking `.gitignore`/`.shipsafeignore` regexes with a deterministic zero-backtracking `O(m * n)` DP glob matcher (`fileWalker.ts`), and linearized `scanDbUris`, `redactPemBlocks`, and `stripOuterParens`.
- **`R-07` & `R-13` (Pre-Commit Guard Parity):** Scoped NUL binary check to leading 8 KB, printed stderr warnings for staged `>500 KB` skips, parsed split `.ipynb` chunks, inspected `.cursor/mcp.json` / `mcp.json` (`SS-SEC-014`), checked webhook secret segments (not team/channel IDs) in `isPlaceholder`, and deduplicated `'whsec_'` in `KNOWN_SAFE_PREFIXES`.
- **`R-10`, `R-11`, `R-12`, `R-14` (Supply Chain & Hygiene):** Added `permissions: contents: read` and SHA-pinned `actions/checkout` (`v4.4.0`) and `actions/setup-node` (`v4.4.0`) in `.github/workflows/ci.yml`, set `password: true` on license input, updated stale `"21 security rules"` prompt copy to `24`, bounded Webview message strings to `<= 1024` chars, and synced `package-lock.json` version.

## [0.3.0] - 2026-12-25

### Added
- **3 New High-Precision Secret Rules (24 total: 14 secrets, 10 misconfigs):**
  - `SS-SEC-012`: Hardcoded AWS Secret Access Key (`AWS_SECRET_ACCESS_KEY` / `secretAccessKey`).
  - `SS-SEC-013`: Hardcoded AI / Platform API Keys (`whsec_`, `re_`, `r8_`, `gsk_`, `sk-or-v1-`, `vca_`/`vcp_`/`vercel_`, `SG.`, `npm_`).
  - `SS-SEC-014`: Hardcoded Secrets in MCP Configs (`.cursor/mcp.json`, `mcp.json`, `.vscode/mcp.json`, `claude_desktop_config.json`).
- **Suppression & Ignore Workflow:** Added `.shipsafeignore` (root + nested), `shipsafe.ignorePaths` setting, inline `shipsafe-ignore` / `shipsafe-ignore-next-line` comments (optionally rule-scoped), and `ignoredCount` transparency across sidebar, Status Bar tooltip, and reports.
- **Native VS Code Editor UX:** Added `ShipSafeHoverProvider` (with `Copy Redacted Fix` and `Ignore Line` links), `Ignore finding on this line` Quick Fix (`Ctrl+.`), `shipsafe.ignoreFinding` command, `shipsafe.maxFileSizeKb` setting, `view/title` Codicon toolbar actions, and `editor/context` menu entries.
- **Notebook Chunk Parsing:** Parses `.ipynb` JSON so secrets split across `source[]`, `outputs[].text[]`, `traceback[]`, and `outputs[].data[]` arrays are joined before scanning.
- **Lifecycle & Licensing Reliability:** Added `onDidDeleteFiles` / `onDidRenameFiles` diagnostic sync, stale-retention when a saved file crosses `maxFileSizeKb`, collision-free multi-root `Finding.id`, and proactive `LicenseService.needsRevalidation()` / `validateStoredLicense()` refresh after the 7-day offline cache.
- **Flat 2-Color Geometric Brand System:** Replaced Marketplace icon with a crisp flat 2-color `256x256` PNG (`media/icon.png` + vector source `media/logo-mark.svg`) and replaced `media/shipsafe-icon.svg` with a solid `evenodd` `currentColor` monochrome glyph.

### Changed
- **Zero-Leak Redaction & Canonical Patterns (`src/rules/patterns.ts`):** Replaced the 16 KB PEM cap with an unbounded linear block scanner (handling unterminated blocks and base64url lines), added generic secret key-value redaction (`secretAccessKey`, `client_secret`, `password`, etc.), fixed Stripe `_` suffix boundaries, synced DB/broker URI schemes (`postgres`, `mysql`, `mongodb`, `redis`, `rediss`, `amqp`, `amqps`, `mssql`, `cockroachdb`) with `/` and `@` password support, stripped webhook query strings, tightened `Bearer` detection, scrubbed `extraContext`, and handled multiline concatenated DB URIs.
- **False-Positive Reduction:** Demoted `firebase-client` context matches on `SS-SEC-006` to `info` (`0` score penalty, `DiagnosticSeverity.Information`); skipped `.env.example`/`.sample`/`.template`/`.dist` in secret rules; excluded non-secret suffixes (`_URL`, `_EMAIL`, `_HOST`, etc.) from `SS-CFG-002` while adding `EXPO_PUBLIC_`, `PUBLIC_`, and `NUXT_PUBLIC_`; skipped object/class method definitions in `SS-CFG-007`; widened `.env` detection (`prod.env`, `.env_local`, `.env.production.local`).
- **Pre-Commit Guard Parity:** Generated `.git/hooks/pre-commit` rules from canonical `src/rules/patterns.ts` (covering `SS-SEC-001..013`, `SS-CFG-001`, inline ignore, and `/[/:?#]/` host split) with a loud stderr warning when `node` is missing from `PATH`.
- **Native Anti-Slop Sidebar UI:** Rewrote `src/vscode/webviewHtml.ts` (2,923 → 1,411 lines; 94 KB → 49 KB) with zero hardcoded hex/rgba colors, zero gradients/shadows/blur/animations/emojis, full Dark / Light / High Contrast parity via `--vscode-*` tokens, wrapping titles (zero truncation), compact 1-line summary header, and monochrome Codicon-matched inline SVGs.
- **VSIX Diet, Docs & Hygiene:** Excluded README screenshots and dev/demo assets from `.vscodeignore` (`422 KB → <100 KB`), removed `"Other"` category and buzzword copy, removed Google Fonts from `docs/visualizer.html`, updated `docs/` and `docs/og-preview.png` to `24 RULES`, removed stale `demo-fixture/`, and added `AUDIT_REPORT.md` to `.gitignore`.

## [0.2.0] - 2026-12-08

### Added
- **Free Rule `SS-SEC-011` (Hugging Face Access Tokens):** Detects hardcoded `hf_` token literals in source files and small `.ipynb` notebooks with provider-specific scope caveats and `HF_TOKEN` / Space Secrets remediation, while ignoring `os.environ["HF_TOKEN"]`, `process.env.HF_TOKEN`, `.env.example` templates, public repo IDs, and already-redacted `hf_***REDACTED***` strings.
- **Paired Regression Suite & Redaction Coverage:** Expanded automated suite to 89 tests across 30 suites covering `SS-SEC-011`, paired `SS-SEC-006` context classification, `NOT ASSESSED` / `>500 KB` incomplete-coverage states, and whole-secret redaction with preserved non-secret code.

### Changed
- **Context-Aware `SS-SEC-006` (`AIza` Keys):** Retains `AIza` detection across files while branching diagnostics and `Copy Fix` prompts across Firebase client config, Gemini / server credentials, and ambiguous keys.
- **Scan Coverage Semantics:** Tracks per-reason file skips (`too-large`, etc.) while keeping the `500 KB` per-file guardrail and explicit `NOT ASSESSED` verdicts.

## [0.1.0] - 2026-11-29

### Added
- Initial release with 20 local-first security rules (`SS-SEC-001`..`010`, `SS-CFG-001`..`010`), inline diagnostics, Quick Fix copy prompt, Markdown report export (Pro), Git pre-commit guard (Pro), and Dodo Payments licensing via `SecretStorage`.
