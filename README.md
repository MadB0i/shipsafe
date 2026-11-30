<div align="center">

<img src="media/icon.png" alt="ShipSafe" width="76" />

# ShipSafe

**Stop shipping leaked API keys and open databases in AI-built apps.**

*100% local VS Code & Cursor security scanner with a 0–100 Launch Readiness Score and secret-redacted 1-click AI Fix Prompts.*

<p>
  <img src="https://img.shields.io/badge/Privacy-100%25_Local_%C2%B7_0_Bytes_Sent-10b981?style=flat-square" alt="100% Local · 0 Bytes Sent" />
  <img src="https://img.shields.io/badge/Tests-85_Passing-10b981?style=flat-square" alt="85 Tests Passing" />
  <img src="https://img.shields.io/badge/License-MIT-3f3f46?style=flat-square" alt="License: MIT" />
  <img src="https://img.shields.io/badge/Editors-VS_Code_%C2%B7_Cursor_%C2%B7_Windsurf-3f3f46?style=flat-square" alt="VS Code · Cursor · Windsurf" />
</p>

<p>
  <a href="https://madb0i.github.io/shipsafe/"><img src="https://img.shields.io/badge/Website_%26_Live_Preview-18181b?style=for-the-badge" alt="Website & Live Preview" /></a>
  <a href="https://madb0i.github.io/shipsafe/#pricing"><img src="https://img.shields.io/badge/Get_Pro_%E2%80%94_%2419_Lifetime-10b981?style=for-the-badge" alt="Get Pro — $19 Lifetime" /></a>
</p>

<p>
  <a href="#see-it-in-action">See Demo</a> ·
  <a href="#shipsafe-vs-cloud-scanners">Why ShipSafe</a> ·
  <a href="#free-vs-pro">Free vs Pro</a> ·
  <a href="#built-in-security-rules">20 Rules</a> ·
  <a href="#faq">FAQ</a>
</p>

</div>

---

## See It In Action

<!-- Paste GitHub New Issue attachment HD video URL on its own line below when ready:
https://github.com/user-attachments/assets/... -->

<table>
  <tr>
    <th width="50%">Before: <code>0/100 · DO NOT SHIP</code></th>
    <th width="50%">After: <code>100/100 · READY TO SHIP</code></th>
  </tr>
  <tr>
    <td align="center" valign="top">
      <img src="media/hud-danger.png" alt="ShipSafe HUD — 0/100 DO NOT SHIP with redacted findings" width="320" />
      <br />
      <sub>Catches exposed keys, masks secrets with <code>REDACTED</code> pills, and gives 1-click <b>Copy Fix</b> prompts.</sub>
    </td>
    <td align="center" valign="top">
      <img src="media/hud-safe.png" alt="ShipSafe HUD — 100/100 READY TO SHIP" width="320" />
      <br />
      <sub>Clean workspace verified in milliseconds with <code>0 bytes sent</code> and optional Git Guard.</sub>
    </td>
  </tr>
</table>

<details>
<summary><b>Preview: Open-Core Free tier &amp; Pro upgrade state</b></summary>
<br />
<div align="center">
  <img src="media/hud-locked.png" alt="ShipSafe HUD — Free tier with locked PRO indicators" width="320" />
  <br />
  <sub>12 core secret &amp; security rules work unlocked forever in Free mode; Pro-only rules &amp; workflows display clear <code>PRO</code> badges.</sub>
</div>
</details>

---

## The 3-Step Workflow

1. **Scan locally in <50ms** — Automatically catches leaked keys (`sk_live_`, `sk-proj-`, `AKIA`, Supabase `service_role`), unignored `.env` files, open Firebase/Supabase RLS rules, XSS, and command injection.
2. **Click `✦ Copy Fix` (Auto-Redacted)** — Copies a clean Cursor or Claude remediation prompt with real secrets masked (`sk_live_***REDACTED***`) so you never paste production keys into an AI chat.
3. **Block leaks before `git commit`** — Install the local Pre-Commit Security Guard *(Pro)* so a live key or active `.env` file never touches your Git history again.

---

## What `✦ Copy Fix` Generates

Click **✦ Copy Fix** in the sidebar HUD or press `Ctrl+.` / `Cmd+.` on any inline diagnostic to copy a secret-redacted prompt directly to your clipboard:

````markdown
Fix the following security vulnerability detected by ShipSafe:

- **Rule**: `[SS-SEC-003]` Hardcoded Stripe Live Secret (CRITICAL)
- **File**: `src/lib/stripe.ts` (line 4)

### Flagged Code (redacted)
```
const stripeKey = "sk_live_***REDACTED***";
```

### Why This Is Risky
Stripe live (`sk_live_`) and restricted (`rk_live_`) keys grant live
payment, refund, and customer PII access. Never commit or bundle them.

### How to Fix
Replace the hardcoded key with `process.env.STRIPE_SECRET_KEY` on a
trusted server route, avoid `NEXT_PUBLIC_` / `VITE_`, and roll the key.

Please update `src/lib/stripe.ts` around line 4 securely while preserving
existing behavior and never hardcoding secrets.
````

---

## ShipSafe vs Cloud Scanners

| Comparison | ShipSafe | Cloud Scanners *(Snyk / GitGuardian)* |
| --- | --- | --- |
| **Code leaves your machine?** | **Never — 0 bytes sent** | Repo OAuth / cloud upload |
| **AI Editor Fix Workflow** | **1-click redacted Cursor/Claude prompts** | Generic static alerts |
| **Built for Vibe-Coding Stack** | **Next.js, Supabase RLS, Firebase, AI keys** | Enterprise compliance bloat |
| **Scan Speed** | **<50ms local on save** | CI pipeline wait |
| **Pricing** | **Free MIT Core · $19 One-Time Pro** | $20–$40+/seat/month |

---

## Free vs Pro

*One leaked OpenAI, AWS, or Stripe key can burn $1,000+ in minutes. ShipSafe's core scanner is free forever — upgrade once for $19 to unlock full pre-ship protection.*

| Capability | Free (`$0` Forever · MIT) | Pro (`$19` One-Time · 3 Devices) |
| --- | :---: | :---: |
| **Launch Readiness Score (`0–100`) & Tactical HUD** | ✅ | ✅ |
| **12 Core Rules** *(OpenAI, Anthropic, Stripe, AWS, Supabase `service_role`, Gemini/Firebase, DB URIs, `.env` gitignore, `NEXT_PUBLIC_`/`VITE_` leaks, open Firebase rules, XSS, `eval`)* | ✅ | ✅ |
| **Inline Editor Diagnostics & `Scan on Save`** | ✅ | ✅ |
| **Unlimited 1-Click Redacted `✦ Copy Fix` Prompts** *(on Free rules)* | ✅ | ✅ |
| **All 20 Security Rules** *(+ Supabase RLS, CORS wildcard, OS Command Injection, Weak JWT, Disabled TLS, GitHub PAT, Private Keys, Slack/Discord tokens)* | — | ✅ |
| **`✦ Copy All AI Fixes` Master Prompt** *(prioritized across findings)* | — | ✅ |
| **Client-Ready `Export SHIPSAFE-REPORT.md`** *(ideal for freelancers & agencies)* | — | ✅ |
| **1-Click Git Pre-Commit Security Guard** *(blocks staged secrets & `.env`)* | — | ✅ |

<div align="center">
  <a href="https://madb0i.github.io/shipsafe/#pricing">
    <img src="https://img.shields.io/badge/Unlock_ShipSafe_Pro_%E2%80%94_%2419_Lifetime_%E2%86%92-10b981?style=for-the-badge" alt="Unlock ShipSafe Pro — $19 Lifetime" />
  </a>
  <br />
  <sub>One-time payment · Instant license key · Up to 3 devices · No subscription</sub>
</div>

---

## Built-in Security Rules

Launch Readiness Score starts at `100` and deducts `20` per `critical`, `10` per `high`, and `4` per `medium` finding (clamped at `0`).

<details>
<summary><b>Inspect all 20 built-in security rules (12 Free · 8 Pro)</b></summary>
<br />

#### Secrets & Credentials (`SS-SEC-001` – `SS-SEC-010`)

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

#### AI-App Misconfigurations (`SS-CFG-001` – `SS-CFG-010`)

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

</details>

<details>
<summary><b>View all VS Code / Cursor commands &amp; settings</b></summary>
<br />

| Command / Setting | ID | Description |
| --- | --- | --- |
| **Scan Workspace** | `shipsafe.scanWorkspace` | Run a full `.gitignore`-aware local workspace audit |
| **Scan Current File** | `shipsafe.scanCurrentFile` | Scan only the active editor file |
| **Open Security Dashboard** | `shipsafe.openDashboard` | Focus the Launch Readiness Sidebar HUD |
| **Copy AI Fix Prompt** | `shipsafe.copyFixPrompt` | Copy a secret-redacted prompt for the active finding |
| **Copy All AI Fix Prompts** | `shipsafe.copyAllFixPrompts` | Copy a single prioritized master prompt across findings *(Pro)* |
| **Export Markdown Security Report** | `shipsafe.exportReport` | Write a secret-redacted `SHIPSAFE-REPORT.md` report *(Pro)* |
| **Install Pre-Commit Security Guard (Pro)** | `shipsafe.installPreCommitHook` | Install or update `.git/hooks/pre-commit` secret/env guard *(Pro)* |
| **Activate Pro License** | `shipsafe.activateLicense` | Verify and store a Pro key in encrypted `SecretStorage` |
| **Deactivate Pro License** | `shipsafe.deactivateLicense` | Remove the stored Pro license from `SecretStorage` |
| **Upgrade to Pro ($19 One-Time)** | `shipsafe.upgradeToPro` | Open checkout info to unlock Pro |
| **Scan On Save** *(setting)* | `shipsafe.scanOnSave` | Automatically scan active files on save (`true` by default, 300ms debounce) |

</details>

<details>
<summary><b>Run locally &amp; audit the 85-test verification suite</b></summary>
<br />

```bash
npm install
npm test        # 85 automated tests across 30 suites (scanner, redaction, XSS, licensing)
npm run typecheck
npm run build   # Bundles dist/extension.js with zero runtime dependencies
```

To generate a local vulnerable demo project and launch the Extension Development Host:

```bash
npm run generate:demo
```

Then press **`F5`** inside VS Code or Cursor.

</details>

---

## Privacy Guarantee

- **Zero network imports in core code:** Scanner, rules, prompt builder, Markdown exporter, and Git pre-commit guard contain zero `http`, `https`, `net`, `fetch`, or WebSocket calls (verified by automated red-team tests).
- **Zero telemetry:** No usage analytics, crash pings, filenames, or code snippets ever leave your machine.
- **Hardened Webview CSP:** The Sidebar HUD enforces `default-src 'none'` with per-render cryptographic nonces and builds every DOM node exclusively via `document.createElement` and `.textContent` (zero `innerHTML`).
- **Opt-in license verification only:** The only outbound HTTPS request ShipSafe can make is to `api.lemonsqueezy.com` when you manually click **Activate Pro License**, storing your masked entitlement locally in VS Code's encrypted `SecretStorage`.

---

## FAQ

1. **Does ShipSafe upload my code or keys anywhere?**
   No. All scanning, score calculation, redaction, report export, and pre-commit checks run 100% offline inside the open-source MIT extension codebase.
2. **Does it work in Cursor and Windsurf?**
   Yes. ShipSafe targets `vscode >= 1.85.0` with zero native binary dependencies and works identically in VS Code, Cursor, and Windsurf.
3. **Is Pro a monthly subscription?**
   No. Pro is a single **$19 one-time payment** valid for lifetime use on up to 3 devices — no recurring fees.
4. **Why are 8 rules Pro when the repo is open source?**
   ShipSafe uses a transparent Open-Core model: the 12 core secret and vulnerability rules stay Free and MIT-licensed forever so every solo developer stays protected, while Pro funds ongoing rule maintenance and unlocks team/pre-commit workflows.

---

<div align="center">
  <sub>MIT License · <a href="LICENSE">LICENSE</a> · <a href="https://madb0i.github.io/shipsafe/">Website</a> · <a href="https://github.com/MadB0i/shipsafe">GitHub</a> · <a href="https://github.com/MadB0i/shipsafe/issues">Support</a></sub>
</div>
