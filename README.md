# ShipSafe — 100% Local-First Security Scanner for Vibe-Coded Apps

Catch leaked API keys, client-exposed `NEXT_PUBLIC_` / `VITE_` secrets, open Firebase/Supabase rules, and dangerous code patterns before you deploy — with a **0–100 Launch Readiness Score** and **1-click AI Fix Prompts** for Cursor, Claude, and GitHub Copilot.

<!-- Demo GIF coming soon: ![ShipSafe Demo](media/demo.gif) -->

---

## Why ShipSafe?

AI coding assistants move fast — and frequently drop hardcoded keys, `service_role` tokens, unignored `.env` files, or permissive database rules straight into your repo.

ShipSafe runs **entirely inside VS Code / Cursor** with zero cloud uploads and turns every security finding into a ready-to-paste fix prompt:

1. **Scan in milliseconds** — Automatic scan on save (debounced 300 ms) plus full workspace audits from the ShipSafe Activity Bar HUD.
2. **Launch Readiness Score (`0–100`)** — Starts at `100` and deducts `20` per `critical`, `10` per `high`, and `4` per `medium` finding (floored at `0`), giving you a clear pre-launch gate.
3. **1-Click `Copy AI Fix Prompt`** — Click the lightbulb Quick Fix (`Ctrl+.` / `Cmd+.`) or the sidebar action to copy a secret-redacted, context-aware prompt straight into Cursor Chat, Claude, or Copilot.

---

## 100% Local Privacy Promise

Your source code and secrets **never leave your machine**:

- **Zero code uploads** — All 20 detection rules, AST/syntax helpers, prompt generation, and Markdown report rendering run 100% locally in the extension host.
- **Zero telemetry or analytics** — ShipSafe collects no usage metrics, crash reports, or file metadata.
- **Offline scanner engine** — Works completely offline, in air-gapped environments, and on private client repositories.
- **Secret-safe prompts & reports** — Detected secrets are automatically redacted (`***REDACTED***`) in AI Fix Prompts, `SHIPSAFE-REPORT.md`, and Pre-Commit Guard output.
- **Optional Pro licensing** — The only network request ShipSafe can ever make is a single HTTPS call to validate or activate a Pro license key when you explicitly choose **Activate Pro License** (stored securely in VS Code `SecretStorage`).

---

## Complete 20-Rule Reference

### Secret & Credential Detection (`SS-SEC-001` – `SS-SEC-010`)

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

### Security Misconfigurations (`SS-CFG-001` – `SS-CFG-010`)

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

## Free vs Pro (`$19 One-Time`)

No subscriptions — pay once, use locally forever.

| Feature | Free | Pro (`$19 One-Time`) |
| --- | --- | --- |
| 12 core secret & misconfiguration rules | Included | Included |
| Launch Readiness Score (`0–100`) & Sidebar HUD | Included | Included |
| Inline Diagnostics & `Copy AI Fix Prompt` Quick Fix | Included | Included |
| Automatic scan on save & Status Bar indicator | Included | Included |
| **8 Pro rules** (`SS-SEC-007/009/010`, `SS-CFG-004/005/008/009/010`) | — | Unlocked |
| **Copy All AI Fixes** (master remediation prompt for all findings) | — | Unlocked |
| **Export `SHIPSAFE-REPORT.md`** (client-ready redacted audit report) | — | Unlocked |
| **Local Git Pre-Commit Security Guard** (blocks staged secrets & `.env` commits) | — | Unlocked |

---

## Quick Start

1. Install **ShipSafe** in VS Code or Cursor.
2. Open your project — ShipSafe automatically activates and runs an initial local scan.
3. Click the **ShipSafe** shield icon in the Activity Bar (or the Status Bar score) to open the **Launch Readiness** dashboard.
4. Click any finding to jump directly to the line, or press `Ctrl+.` / `Cmd+.` and choose **ShipSafe: Copy AI Fix Prompt** to paste a redacted fix instruction into your AI coding assistant.

---

## Commands & Settings

Open the Command Palette (`Ctrl+Shift+P` / `Cmd+Shift+P`) and run:

- `ShipSafe: Scan Workspace` (`shipsafe.scanWorkspace`) — Scan all supported files in the open workspace.
- `ShipSafe: Scan Current File` (`shipsafe.scanCurrentFile`) — Scan the currently active editor file.
- `ShipSafe: Copy AI Fix Prompt` (`shipsafe.copyFixPrompt`) — Copy a secret-redacted AI fix prompt for a finding.
- `ShipSafe: Open Security Dashboard` (`shipsafe.openDashboard`) — Focus the Launch Readiness sidebar HUD.
- `ShipSafe: Copy All AI Fix Prompts` (`shipsafe.copyAllFixPrompts`) — Copy a single prioritized remediation prompt covering all findings *(Pro)*.
- `ShipSafe: Export Markdown Security Report` (`shipsafe.exportReport`) — Generate a redacted `SHIPSAFE-REPORT.md` audit report *(Pro)*.
- `ShipSafe: Activate Pro License` (`shipsafe.activateLicense`) — Enter and verify a ShipSafe Pro license key.
- `ShipSafe: Deactivate Pro License` (`shipsafe.deactivateLicense`) — Remove the stored Pro license from `SecretStorage`.
- `ShipSafe: Upgrade to Pro ($19 One-Time)` (`shipsafe.upgradeToPro`) — Open the ShipSafe Pro upgrade page.
- `ShipSafe: Install Pre-Commit Security Guard (Pro)` (`shipsafe.installPreCommitHook`) — Install or update the local `.git/hooks/pre-commit` security guard *(Pro)*.

### Settings

- `shipsafe.scanOnSave` (`boolean`, default: `true`) — Automatically scan the active file on save (debounced 300 ms).

---

## License

MIT — see [LICENSE](LICENSE).
