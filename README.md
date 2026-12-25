<div align="center">

<img src="media/icon.png" alt="ShipSafe" width="64" />

# ShipSafe

**Local-first security scanner for VS Code & Cursor.**

Catches leaked API keys, MCP config secrets, and misconfigured database rules locally — with secret-redacted AI fix prompts, inline diagnostics, hover actions, suppression, and a Git pre-commit guard.

<p>
  <a href="https://github.com/MadB0i/shipsafe/actions/workflows/ci.yml"><img src="https://github.com/MadB0i/shipsafe/actions/workflows/ci.yml/badge.svg?style=flat-square" alt="CI Status" /></a>
  <a href="https://open-vsx.org/extension/shipsafe/shipsafe-security"><img src="https://img.shields.io/badge/Open_VSX-v0.3.0-0F172A?style=flat-square" alt="Open VSX v0.3.0" /></a>
  <img src="https://img.shields.io/badge/License-MIT-334155?style=flat-square" alt="License: MIT" />
</p>

<p>
  <a href="https://marketplace.visualstudio.com/items?itemName=shipsafe.shipsafe-security">VS Code Marketplace</a> ·
  <a href="https://open-vsx.org/extension/shipsafe/shipsafe-security">Open VSX (Cursor / Windsurf)</a> ·
  <a href="https://madb0i.github.io/shipsafe/">Website</a> ·
  <a href="#built-in-security-rules">24 Rules</a> ·
  <a href="#free-vs-pro">Free vs Pro</a>
</p>

</div>

---

## Screenshots

<table>
  <tr>
    <th width="50%">Findings View (Dark+)</th>
    <th width="50%">Clean Workspace (Dark+)</th>
  </tr>
  <tr>
    <td align="center" valign="top">
      <img src="https://raw.githubusercontent.com/MadB0i/shipsafe/main/media/hud-danger.png" alt="ShipSafe Dark+ sidebar showing Score 30/100, coverage and ignored counts, wrapped finding titles, severity icons, and redacted snippets" width="320" />
    </td>
    <td align="center" valign="top">
      <img src="https://raw.githubusercontent.com/MadB0i/shipsafe/main/media/hud-safe.png" alt="ShipSafe Dark+ sidebar showing Score 100/100 and clean empty state" width="320" />
    </td>
  </tr>
</table>

---

## Core Workflow

1. **Native Editor Diagnostics** — Scans your workspace locally on open and on save (`shipsafe.scanOnSave`), surfacing inline squiggles in the **Problems** panel, a concise Status Bar score, and hover tooltips with `Copy Redacted Fix` and `Ignore Line` links.
2. **Quick Fixes (`Ctrl+.` / `Cmd+.`)** — Copy a secret-redacted remediation prompt straight to your clipboard (`sk_live_***REDACTED***`, `[REDACTED_PRIVATE_KEY]`, generic secret key-value scrubbing) or insert a language-appropriate `shipsafe-ignore` comment.
3. **Suppression & Honest Coverage** — Exclude paths via `.shipsafeignore` or `shipsafe.ignorePaths`, suppress lines via `shipsafe-ignore` / `shipsafe-ignore-next-line`, and see exact scanned, skipped (`>maxFileSizeKb`), and ignored counts in the sidebar header and Status Bar tooltip.
4. **Git Pre-Commit Guard (Pro)** — Installs a marker-delimited `.git/hooks/pre-commit` hook generated from the same canonical secret patterns as the extension (warns visibly on stderr if `node` is missing from `PATH`).

---

## Installation

- **VS Code:** Install [ShipSafe on the VS Code Marketplace](https://marketplace.visualstudio.com/items?itemName=shipsafe.shipsafe-security) (`vscode >= 1.85.0`) or run:
  ```bash
  code --install-extension shipsafe.shipsafe-security
  ```
- **Cursor / Windsurf:** Install [ShipSafe on Open VSX](https://open-vsx.org/extension/shipsafe/shipsafe-security).
- **From source:**
  ```bash
  npm install
  npm run compile   # Typecheck + bundle dist/extension.js (zero runtime dependencies)
  npm test          # Automated scanner, redaction, suppression, XSS, and integration tests
  npm run generate:demo
  ```

---

## Redacted Fix Prompt Example

```markdown
Fix the following security vulnerability detected by ShipSafe:

- **Rule**: `[SS-SEC-003]` Hardcoded Stripe Live Secret or Restricted Key (CRITICAL)
- **File**: `src/lib/stripe.ts` (line 4)

### Flagged Code (redacted)
```
const stripeKey = "sk_live_***REDACTED***";
```

### Why This Is Risky
Stripe live secret (`sk_live_`) and restricted (`rk_live_`) keys grant live
payment, refund, and customer PII access. Never commit them or ship them to client code.

### How to Fix
Replace the hardcoded Stripe live key with `process.env.STRIPE_SECRET_KEY` on a
trusted backend route, never expose it with `NEXT_PUBLIC_` or `VITE_`, and roll the key.

Please update `src/lib/stripe.ts` around line 4 to fix this issue securely while
preserving existing functionality and never hardcoding secrets.
```

---

## Free vs Pro

The MIT-licensed core scanner includes **16 rules** free forever with zero account required. **Pro ($19 one-time, up to 3 devices)** unlocks the remaining 8 rules and team/export workflows.

| Capability | Free (`$0` · MIT) | Pro (`$19` One-Time) |
| --- | :---: | :---: |
| **16 Core Rules** *(OpenAI, Anthropic, Stripe, AWS Access & Secret Keys, Supabase `service_role`, Google/Gemini/Firebase, Hugging Face, AI/SaaS platform keys, MCP configs, DB/broker URIs, `.env` gitignore, client-bundled env leaks, open Firebase rules, XSS, `eval`)* | Included | Included |
| **Native Diagnostics, Hover Tooltips, `Ctrl+.` Quick Fixes & Suppression** | Included | Included |
| **Unlimited Redacted `Copy Fix Prompt`** *(on Free rules)* | Included | Included |
| **All 24 Rules** *(+ GitHub PAT, PEM Private Keys, Slack/Discord, Supabase RLS, CORS wildcard, Command Injection, Weak JWT, Disabled TLS)* | — | Included |
| **Master `Copy All AI Fix Prompts`** *(prioritized across all findings)* | — | Included |
| **Export `SHIPSAFE-REPORT.md`** *(redacted Markdown audit report)* | — | Included |
| **Local Git Pre-Commit Guard** *(shared canonical secret patterns)* | — | Included |

[Unlock ShipSafe Pro — $19 One-Time](https://checkout.dodopayments.com/buy/pdt_0NtZGcOvsjL2cTNdmnfjw?quantity=1)

---

## Built-in Security Rules

Launch Readiness Score starts at `100` and deducts `20` per `critical`, `10` per `high`, `4` per `medium`, and `0` per `info` finding (floored at `0`).

<details>
<summary><b>Inspect all 24 built-in rules (14 secrets · 10 misconfigs)</b></summary>
<br />

#### Secrets & Credentials (`SS-SEC-001` – `SS-SEC-014`)

| Rule ID | Title | Severity | Tier |
| --- | --- | --- | --- |
| `SS-SEC-001` | Hardcoded OpenAI API Key | `critical` | Free |
| `SS-SEC-002` | Hardcoded Anthropic API Key | `critical` | Free |
| `SS-SEC-003` | Hardcoded Stripe Live Secret or Restricted Key *(incl. `_` suffixes)* | `critical` | Free |
| `SS-SEC-004` | Hardcoded AWS Access Key ID | `critical` | Free |
| `SS-SEC-005` | Hardcoded Supabase `service_role` Key or JWT Secret | `critical` | Free |
| `SS-SEC-006` | Hardcoded Google / Gemini / Firebase API Key *(context-aware; `info` / 0 penalty for Firebase client config)* | `high` / `info` | Free |
| `SS-SEC-007` | Hardcoded GitHub Personal Access Token | `critical` | Pro |
| `SS-SEC-008` | Database / Broker URI with Embedded Password *(`postgres`, `mysql`, `mongodb`, `redis`, `amqp`, `mssql`, `cockroachdb`)* | `critical` | Free |
| `SS-SEC-009` | Exposed Private Key Block *(unbounded linear PEM redaction)* | `critical` | Pro |
| `SS-SEC-010` | Hardcoded Slack or Discord Webhook / Bot Token | `high` | Pro |
| `SS-SEC-011` | Hardcoded Hugging Face Access Token | `critical` | Free |
| `SS-SEC-012` | Hardcoded AWS Secret Access Key | `critical` | Free |
| `SS-SEC-013` | Hardcoded AI / Platform API Key *(`whsec_`, `re_`, `r8_`, `gsk_`, `sk-or-v1-`, `vca_`, `SG.`, `npm_`)* | `critical` | Free |
| `SS-SEC-014` | Hardcoded Secret in MCP Configuration *(`.cursor/mcp.json`, `mcp.json`, `claude_desktop_config.json`)* | `critical` | Free |

> **Notebook scanning:** Jupyter `.ipynb` files are parsed as JSON so secrets split across `source[]`, `outputs[].text[]`, `traceback[]`, and `outputs[].data[]` array chunks are joined and detected.

#### Misconfigurations (`SS-CFG-001` – `SS-CFG-010`)

| Rule ID | Title | Severity | Tier |
| --- | --- | --- | --- |
| `SS-CFG-001` | Active `.env` File Not Excluded in `.gitignore` *(covers `.env`, `.env.*`, `.env_*`, `*.env`)* | `critical` | Free |
| `SS-CFG-002` | Secret Exposed via Client-Bundled Env Var Prefix *(`NEXT_PUBLIC_`, `VITE_`, `EXPO_PUBLIC_`, `NUXT_PUBLIC_`, `PUBLIC_`)* | `critical` | Free |
| `SS-CFG-003` | Wide-Open Firebase Security Rules | `critical` | Free |
| `SS-CFG-004` | Supabase Row-Level Security Disabled or Permissive Write Policy | `high` | Pro |
| `SS-CFG-005` | Dangerous CORS Wildcard with Credentials or Auth Headers | `high` | Pro |
| `SS-CFG-006` | Dynamic Unsanitized XSS Sink | `high` | Free |
| `SS-CFG-007` | Arbitrary Code Execution via `eval()` or `new Function()` *(skips method definitions)* | `high` | Free |
| `SS-CFG-008` | OS Command Injection Risk in `exec` / `execSync` | `critical` | Pro |
| `SS-CFG-009` | Hardcoded or Weak Fallback JWT Secret | `high` | Pro |
| `SS-CFG-010` | Disabled TLS Certificate Verification | `medium` | Pro |

</details>

<details>
<summary><b>Commands & Settings</b></summary>
<br />

| Command / Setting | ID | Description |
| --- | --- | --- |
| **Scan Workspace** | `shipsafe.scanWorkspace` | Run a `.gitignore`- and `.shipsafeignore`-aware workspace scan |
| **Scan Current File** | `shipsafe.scanCurrentFile` | Scan only the active file |
| **Copy AI Fix Prompt** | `shipsafe.copyFixPrompt` | Copy a secret-redacted prompt for the active finding |
| **Ignore Finding on Current Line** | `shipsafe.ignoreFinding` | Insert a language-appropriate `shipsafe-ignore` comment |
| **Open Security Dashboard** | `shipsafe.openDashboard` | Focus the ShipSafe sidebar view |
| **Copy All AI Fix Prompts** | `shipsafe.copyAllFixPrompts` | Copy prioritized master prompt across all findings *(Pro)* |
| **Export Markdown Security Report** | `shipsafe.exportReport` | Write a secret-redacted `SHIPSAFE-REPORT.md` *(Pro)* |
| **Install Pre-Commit Security Guard (Pro)** | `shipsafe.installPreCommitHook` | Install/update `.git/hooks/pre-commit` guard *(Pro)* |
| **Activate / Deactivate / Upgrade Pro** | `shipsafe.{activateLicense,deactivateLicense,upgradeToPro}` | Manage Pro license in encrypted `SecretStorage` |
| **Scan On Save** *(setting)* | `shipsafe.scanOnSave` | Scan active file on save (default `true`, 300ms debounce) |
| **Ignore Paths** *(setting)* | `shipsafe.ignorePaths` | Extra gitignore-syntax globs to exclude (default `[]`) |
| **Max File Size (KB)** *(setting)* | `shipsafe.maxFileSizeKb` | Per-file scan limit (default `500`, range `50–5120`) |

</details>

---

## Suppression

- **Workspace file:** Create `.shipsafeignore` (gitignore syntax) at the repo root or subdirectories.
- **Settings:** Add globs to `shipsafe.ignorePaths`.
- **Inline comments:**
  ```ts
  const key = getFixtureKey(); // shipsafe-ignore SS-SEC-003
  // shipsafe-ignore-next-line SS-SEC-006
  const config = { apiKey: "..." };
  ```
- Suppressed counts are surfaced transparently in scan metadata, the sidebar header, the Status Bar tooltip, and `SHIPSAFE-REPORT.md`.

---

## Privacy & Redaction Guarantee

- **Zero network calls in scanner core:** Scanning, scoring, redaction, Markdown reporting, and the pre-commit hook contain zero `http`, `https`, `net`, `fetch`, or WebSocket calls (verified by automated tests).
- **Zero telemetry:** No analytics, crash reporting, filenames, or code snippets leave your machine.
- **Hardened Webview CSP:** `default-src 'none'` with per-render cryptographic nonces, strictly `--vscode-*` theme tokens, and zero `innerHTML` sinks.
- **Opt-in license verification only:** Outbound HTTPS requests occur only to Dodo Payments (`live.dodopayments.com`) when activating, deactivating, or revalidating a Pro key after the 7-day offline grace cache. During activation, the license key and device hostname (`os.hostname()`) are sent to register the device seat; locally, the key and masked entitlement are stored in VS Code's encrypted `SecretStorage`.
- **Zero-leak redaction:** Unbounded linear PEM block redaction, generic secret key-value scrubbing (`secretAccessKey`, `client_secret`, `password`, etc.), Stripe `_` suffix handling, webhook query stripping, `Bearer` tightening, and canonical DB URI parsing apply across prompts, diagnostics, reports, and sidebar state.

---

<div align="center">
  <sub>MIT License · <a href="LICENSE">LICENSE</a> · <a href="https://madb0i.github.io/shipsafe/terms.html">Terms</a> · <a href="https://madb0i.github.io/shipsafe/privacy.html">Privacy</a> · <a href="https://madb0i.github.io/shipsafe/refund.html">Refund</a> · <a href="https://github.com/MadB0i/shipsafe/issues">Issues</a></sub>
</div>
