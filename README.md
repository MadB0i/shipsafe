<div align="center">

<img src="media/icon.png" alt="ShipSafe" width="76" />

# ShipSafe

**Ship AI-built apps without leaking your keys.**

*100% local VS Code & Cursor security scanner with a 0–100 Launch Readiness Score and secret-redacted 1-click AI Fix Prompts.*

<p>
  <img src="https://img.shields.io/badge/Privacy-100%25_Local_%C2%B7_0_Bytes_Sent-10b981?style=flat-square" alt="100% Local · 0 Bytes Sent" />
  <img src="https://img.shields.io/badge/License-MIT-3f3f46?style=flat-square" alt="License: MIT" />
  <img src="https://img.shields.io/badge/Editors-VS_Code_%C2%B7_Cursor_%C2%B7_Windsurf-3f3f46?style=flat-square" alt="VS Code · Cursor · Windsurf" />
  <img src="https://img.shields.io/badge/Dependencies-Zero_Runtime_Deps-3f3f46?style=flat-square" alt="Zero Runtime Dependencies" />
</p>

<p>
  <a href="https://madb0i.github.io/shipsafe/">Website</a> ·
  <a href="#20-built-in-security-rules">Rules</a> ·
  <a href="#free-vs-pro">Free vs Pro</a> ·
  <a href="#privacy-guarantee">Privacy</a> ·
  <a href="https://github.com/MadB0i/shipsafe">GitHub</a>
</p>

<!-- Marketplace badges: ready to enable once published on VS Code Marketplace & Open VSX -->
<!--
[![VS Code Marketplace](https://img.shields.io/visual-studio-marketplace/v/shipsafe.shipsafe?style=flat-square&label=VS%20Code%20Marketplace)](https://marketplace.visualstudio.com/items?itemName=shipsafe.shipsafe)
[![Open VSX](https://img.shields.io/open-vsx/v/shipsafe/shipsafe?style=flat-square&label=Open%20VSX%20(Cursor%20%2F%20Windsurf))](https://open-vsx.org/extension/shipsafe/shipsafe)
-->

</div>

<!-- Product screenshot slot: save media/preview.png and uncomment below to display in Storefronts & GitHub -->
<!--
![ShipSafe Tactical Security HUD](media/preview.png)
-->

---

## Why ShipSafe?

AI coding assistants move fast — and routinely leave behind hardcoded API keys, `service_role` tokens, unignored `.env` files, permissive database rules, and client-exposed secrets. ShipSafe runs natively inside your editor with zero cloud dependencies:

- **Built for the Vibe-Coding Stack:** Detects OpenAI, Anthropic, Stripe, AWS, Supabase, Google/Gemini/Firebase, GitHub, Slack, and Discord secrets alongside `NEXT_PUBLIC_` / `VITE_` exposures, open Firebase/Supabase RLS rules, XSS sinks, and command injection.
- **Secret-Redacted AI Fix Prompts:** 1 click copies a structured prompt for Cursor, Claude, or Copilot — with real keys automatically masked (for example, `sk_live_***REDACTED***`) so you never paste production credentials into an AI chat.
- **100% Local, Sub-50ms Scans:** Runs entirely on your machine (`<50ms` save scans, debounced 300ms) in a single `158 KB` bundle with zero runtime dependencies. No GitHub OAuth, no cloud upload, no account required.
- **Pre-Commit Git Guard (Pro):** Installs a local `.git/hooks/pre-commit` guard that blocks accidental commits containing live keys or active `.env` files before they ever enter git history.

---

## What `✦ Copy Fix` Generates

Click **✦ Copy Fix** in the sidebar HUD or press `Ctrl+.` / `Cmd+.` on any squiggly diagnostic to copy a redacted remediation prompt straight to your clipboard:

````markdown
Fix the following security vulnerability detected by ShipSafe:

- **Rule**: `[SS-SEC-003]` Hardcoded Stripe Live Secret or Restricted Key (CRITICAL)
- **File**: `src/lib/stripe.ts` (line 4)

### Flagged Code (redacted)
```
const stripeKey = "sk_live_***REDACTED***";
```

### Why This Is Risky
Stripe live secret (`sk_live_`) and restricted (`rk_live_`) keys grant live payment, refund, and customer PII access. Never commit them or ship them to client code.

### How to Fix
Replace the hardcoded Stripe live key with `process.env.STRIPE_SECRET_KEY` on a trusted backend route, never expose it with `NEXT_PUBLIC_` or `VITE_`, and roll the key immediately in your Stripe Dashboard.

Please update `src/lib/stripe.ts` around line 4 to fix this issue securely while preserving existing functionality and never hardcoding secrets.
````

---

## Free vs Pro

The core scanner is **MIT-licensed open source**. Pro unlocks team-ready workflows and pre-commit protection for a **one-time $19 license** — no subscriptions, no telemetry.

| Capability | Free (`$0` forever · MIT Open Core) | Pro (`$19` One-Time Lifetime · up to 3 devices) |
| --- | --- | --- |
| **Launch Readiness Score (`0–100`)** & Sidebar HUD | Included | Included |
| **Inline Diagnostics** & **1-Click `Copy AI Fix Prompt`** | Included (12 Free rules) | Included (All 20 rules) |
| **Automatic Scan on Save** (debounced 300ms) & Status Bar | Included | Included |
| **Core Secret & Misconfig Rules (`12` rules)** | Included | Included |
| **Pro Secret & Code-Execution Rules (`8` rules)** | Locked (`SS-SEC-007/009/010`, `SS-CFG-004/005/008/009/010`) | Unlocked |
| **Copy All AI Fixes** (prioritized master prompt across findings) | — | Included |
| **Export `SHIPSAFE-REPORT.md`** (secret-redacted audit report) | — | Included |
| **Local Git Pre-Commit Security Guard** (`pre-commit` hook) | — | Included |

---

## 20 Built-in Security Rules

Launch Readiness Score starts at `100` and deducts `20` per `critical`, `10` per `high`, and `4` per `medium` finding (clamped at `0`).

### Secrets & Credentials (`SS-SEC-001` – `SS-SEC-010`)

| Rule ID | Title | Severity | Tier |
| --- | --- | --- | --- |
| `SS-SEC-001` | Hardcoded OpenAI API Key | `critical` | Free |
| `SS-SEC-002` | Hardcoded Anthropic API Key | `critical` | Free |
| `SS-SEC-003` | Hardcoded Stripe Live Secret or Restricted Key | `critical` | Free |
| `SS-SEC-004` | Hardcoded AWS Access Key ID | `critical` | Free |
| `SS-SEC-005` | Hardcoded Supabase service_role Key or JWT Secret | `critical` | Free |
| `SS-SEC-006` | Hardcoded Google / Gemini / Firebase API Key | `high` | Free |
| `SS-SEC-007` | Hardcoded GitHub Personal Access Token | `critical` | Pro |
| `SS-SEC-008` | Database Connection URI with Embedded Password | `critical` | Free |
| `SS-SEC-009` | Exposed Private Key Block | `critical` | Pro |
| `SS-SEC-010` | Hardcoded Slack or Discord Webhook / Bot Token | `high` | Pro |

### AI-App Misconfigurations (`SS-CFG-001` – `SS-CFG-010`)

| Rule ID | Title | Severity | Tier |
| --- | --- | --- | --- |
| `SS-CFG-001` | Active .env File Not Excluded in .gitignore | `critical` | Free |
| `SS-CFG-002` | Secret Exposed via Client-Bundled Env Var Prefix | `critical` | Free |
| `SS-CFG-003` | Wide-Open Firebase Security Rules | `critical` | Free |
| `SS-CFG-004` | Supabase Row-Level Security Disabled or Permissive Write Policy | `high` | Pro |
| `SS-CFG-005` | Dangerous CORS Wildcard with Credentials or Auth Headers | `high` | Pro |
| `SS-CFG-006` | Dynamic Unsanitized XSS Sink | `high` | Free |
| `SS-CFG-007` | Arbitrary Code Execution via eval() or new Function() | `high` | Free |
| `SS-CFG-008` | OS Command Injection Risk in exec / execSync | `critical` | Pro |
| `SS-CFG-009` | Hardcoded or Weak Fallback JWT Secret | `high` | Pro |
| `SS-CFG-010` | Disabled TLS Certificate Verification | `medium` | Pro |

---

## Quick Start & Commands

1. **Install ShipSafe** in VS Code, Cursor, or Windsurf (`vscode >= 1.85.0`).
2. **Open any project** — ShipSafe runs an automatic local workspace scan on startup and scans active files on save.
3. **Review & fix** — Click the **ShipSafe** shield in the Activity Bar (or the Status Bar score) to jump to findings or click **✦ Copy Fix** (`Ctrl+.` / `Cmd+.`).

### Command Palette & Settings

| Command / Setting | ID | Description |
| --- | --- | --- |
| **Scan Workspace** | `shipsafe.scanWorkspace` | Run a full `.gitignore`-aware local workspace audit |
| **Scan Current File** | `shipsafe.scanCurrentFile` | Scan only the active editor file |
| **Open Security Dashboard** | `shipsafe.openDashboard` | Focus the Launch Readiness Sidebar HUD |
| **Copy AI Fix Prompt** | `shipsafe.copyFixPrompt` | Copy a secret-redacted prompt for the active finding |
| **Copy All AI Fix Prompts** | `shipsafe.copyAllFixPrompts` | Copy one prioritized master prompt across findings *(Pro)* |
| **Export Markdown Security Report** | `shipsafe.exportReport` | Write a redacted `SHIPSAFE-REPORT.md` report *(Pro)* |
| **Install Pre-Commit Security Guard (Pro)** | `shipsafe.installPreCommitHook` | Install or update `.git/hooks/pre-commit` secret/env guard *(Pro)* |
| **Activate Pro License** | `shipsafe.activateLicense` | Verify and store a Pro key in encrypted `SecretStorage` |
| **Scan On Save** *(setting)* | `shipsafe.scanOnSave` | Automatically scan the active file on save (`true` by default) |

---

## Privacy Guarantee

ShipSafe is designed to be auditable on inspection:

- **Zero network imports in core modules:** The scanner engine, 20 rule evaluators, prompt builder, Markdown report generator, and Git pre-commit guard contain zero `http`, `https`, `net`, `fetch`, or WebSocket calls (verified by automated red-team tests).
- **Zero telemetry or analytics:** No crash reporting, usage metrics, filenames, or code snippets are ever sent anywhere.
- **Hardened Webview CSP:** The Sidebar HUD enforces `default-src 'none'` with per-render cryptographic nonces and builds every dynamic DOM element exclusively with `document.createElement` and `.textContent` (zero `innerHTML`).
- **Opt-in license verification only:** The only outbound HTTPS call ShipSafe can make is to Lemon Squeezy (`api.lemonsqueezy.com`) when you explicitly activate or validate a Pro license key, stored locally using VS Code's encrypted `SecretStorage`.

---

## Contributing & License

Run the scanner and full 85-test verification suite locally:

```bash
npm install
npm test
npm run typecheck
npm run build
```

To launch an Extension Development Host with a local vulnerable demo project:

```bash
npm run generate:demo
```

Then press **`F5`** in VS Code / Cursor to debug ShipSafe in the Extension Development Host.

Licensed under the [MIT License](LICENSE) · [Website](https://madb0i.github.io/shipsafe/) · [Issues](https://github.com/MadB0i/shipsafe/issues)
