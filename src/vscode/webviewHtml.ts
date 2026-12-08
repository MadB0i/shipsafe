import * as crypto from 'node:crypto';
import type * as vscode from 'vscode';
export { getScoreVerdict } from '../scanner/coverage';

/** Canonical Content-Security-Policy template for the ShipSafe sidebar Webview. */
export const SIDEBAR_CSP_TEMPLATE =
  "default-src 'none'; style-src ${cspSource} 'nonce-${nonce}'; script-src 'nonce-${nonce}'; img-src ${cspSource} data:;";

const HTML_ESCAPE_MAP: Readonly<Record<string, string>> = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#39;',
};

/**
 * Generate a cryptographically random 128-bit URL-safe nonce for Webview CSP tags.
 */
export function generateNonce(): string {
  return crypto.randomBytes(16).toString('base64url');
}

/**
 * Escape special HTML characters (`&`, `<`, `>`, `"`, `'`) to prevent markup breakout.
 */
export function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (char) => HTML_ESCAPE_MAP[char]);
}

/**
 * Build the strict Content-Security-Policy directive string for a given Webview and nonce.
 */
export function buildSidebarCsp(cspSource: string, nonce: string): string {
  const safeCspSource = escapeHtml(cspSource);
  const safeNonce = escapeHtml(nonce);
  return `default-src 'none'; style-src ${safeCspSource} 'nonce-${safeNonce}'; script-src 'nonce-${safeNonce}'; img-src ${safeCspSource} data:;`;
}

/**
 * Build the complete, CSP-locked HTML document for the ShipSafe sidebar Webview.
 */
const SIDEBAR_STYLE = /* @shipsafe-css */ `
    :root {
      /* Surface System */
      --bg-sidebar: var(--vscode-sideBar-background, #0c0c0f);
      --bg-surface: var(--vscode-editor-background, #111114);
      --bg-card: #141418;
      --bg-card: color-mix(in srgb, var(--bg-surface) 85%, white 4%);
      --bg-card-hover: #19191f;
      --bg-card-hover: color-mix(in srgb, var(--bg-surface) 82%, white 7%);
      --bg-code: color-mix(in srgb, var(--bg-surface) 78%, #000000 22%);
      --bg-ghost: rgba(255, 255, 255, 0.06);
      --bg-ghost-hover: rgba(255, 255, 255, 0.11);

      /* Typography & Borders */
      --ink-primary: var(--vscode-editor-foreground, #f4f4f5);
      --ink-secondary: color-mix(in srgb, var(--ink-primary) 78%, transparent);
      --ink-muted: var(--vscode-descriptionForeground, #8b8f9a);
      --border-hairline: rgba(255, 255, 255, 0.08);
      --border-hover: rgba(255, 255, 255, 0.16);
      --border-ghost: rgba(255, 255, 255, 0.12);
      --focus-ring: var(--vscode-focusBorder, #38bdf8);
      --link-fg: var(--vscode-textLink-foreground, #7dd3fc);

      /* Monochrome Primary CTA */
      --cta-bg: #f4f4f5;
      --cta-fg: #09090b;

      /* Semantic Accents */
      --accent-critical: #f43f5e;
      --accent-high: #f59e0b;
      --accent-medium: #38bdf8;
      --accent-safe: #10b981;

      /* Active Tone */
      --tone-color: var(--ink-muted);
      --tone-ink: var(--ink-primary);
      --tone-tint: color-mix(in srgb, var(--tone-color) 14%, transparent);
      --tone-border: color-mix(in srgb, var(--tone-color) 36%, transparent);

      /* Fonts & Scale */
      --font-ui: var(--vscode-font-family, -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, sans-serif);
      --font-mono: var(--vscode-editor-font-family, ui-monospace, SFMono-Regular, Menlo, Consolas, monospace);
      --text-xs: 11px;
      --text-sm: 12px;
      --text-base: 13px;
      --text-score: 24px;

      /* Radius & Motion */
      --radius-sm: 5px;
      --radius-card: 8px;
      --radius-pill: 999px;
      --dur-fast: 140ms;
      --dur-gauge: 420ms;
      --ease-out: cubic-bezier(0.16, 1, 0.3, 1);
    }

    body.vscode-light {
      --bg-card: color-mix(in srgb, var(--bg-surface) 96%, #000000 4%);
      --bg-card-hover: color-mix(in srgb, var(--bg-surface) 92%, #000000 8%);
      --bg-code: color-mix(in srgb, var(--bg-surface) 93%, #000000 7%);
      --bg-ghost: rgba(0, 0, 0, 0.05);
      --bg-ghost-hover: rgba(0, 0, 0, 0.09);
      --border-hairline: rgba(0, 0, 0, 0.1);
      --border-hover: rgba(0, 0, 0, 0.2);
      --border-ghost: rgba(0, 0, 0, 0.14);
      --cta-bg: #18181b;
      --cta-fg: #fafafa;
    }

    *,
    *::before,
    *::after {
      box-sizing: border-box;
    }

    [hidden] {
      display: none !important;
    }

    html,
    body {
      margin: 0;
      padding: 0;
      background: var(--bg-sidebar);
      color: var(--ink-primary);
      font-family: var(--font-ui);
      font-size: var(--text-base);
      line-height: 1.4;
      overflow-x: hidden;
      -webkit-font-smoothing: antialiased;
    }

    .sr-only {
      position: absolute;
      width: 1px;
      height: 1px;
      padding: 0;
      margin: -1px;
      overflow: hidden;
      clip-path: inset(50%);
      white-space: nowrap;
      border: 0;
    }

    .dashboard {
      width: 100%;
      max-width: 100%;
      padding: 10px 12px 16px;
      display: flex;
      flex-direction: column;
      gap: 10px;
    }

    button:focus-visible {
      outline: 2px solid var(--focus-ring);
      outline-offset: 2px;
    }

    button:focus:not(:focus-visible) {
      outline: none;
    }

    /* Top Header Bar */
    .brand-header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      min-width: 0;
    }

    .brand-mark {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      min-width: 0;
      flex: 1 1 auto;
    }

    .brand-icon {
      flex-shrink: 0;
      color: var(--ink-primary);
    }

    .brand-name {
      font-size: var(--text-sm);
      font-weight: 700;
      letter-spacing: -0.01em;
      color: var(--ink-primary);
      flex-shrink: 0;
    }

    .local-tag {
      font-family: var(--font-mono);
      font-size: 9px;
      font-weight: 700;
      letter-spacing: 0.06em;
      color: var(--ink-muted);
      padding: 1px 5px;
      border-radius: var(--radius-sm);
      background: var(--bg-ghost);
      border: 1px solid var(--border-hairline);
      flex-shrink: 0;
    }

    .workspace-pill {
      font-family: var(--font-mono);
      font-size: var(--text-xs);
      color: var(--ink-muted);
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
      min-width: 0;
    }

    .btn-ghost {
      appearance: none;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 5px;
      background: var(--bg-ghost);
      color: var(--ink-primary);
      border: 1px solid var(--border-ghost);
      border-radius: var(--radius-sm);
      font-family: var(--font-ui);
      font-size: var(--text-xs);
      font-weight: 600;
      line-height: 1;
      cursor: pointer;
      transition: background-color var(--dur-fast) var(--ease-out), border-color var(--dur-fast) var(--ease-out), color var(--dur-fast) var(--ease-out), transform var(--dur-fast) var(--ease-out);
      white-space: nowrap;
      flex-shrink: 0;
    }

    .btn-ghost:hover:not(:disabled) {
      background: var(--bg-ghost-hover);
      border-color: var(--border-hover);
    }

    .btn-ghost:active:not(:disabled) {
      transform: translateY(1px);
    }

    .btn-ghost:disabled {
      opacity: 0.65;
      cursor: not-allowed;
    }

    .btn-rescan {
      min-height: 26px;
      padding: 4px 9px;
      border-radius: var(--radius-pill);
    }

    .header-actions {
      display: inline-flex;
      align-items: center;
      gap: 5px;
      flex-shrink: 0;
    }

    .btn-license {
      min-height: 26px;
      padding: 4px 8px;
      border-radius: var(--radius-pill);
      font-family: var(--font-mono);
      font-size: 10px;
      font-weight: 700;
      letter-spacing: 0.03em;
    }

    .btn-license.is-pro {
      background: color-mix(in srgb, var(--accent-safe) 14%, transparent);
      border-color: color-mix(in srgb, var(--accent-safe) 42%, transparent);
      color: #6ee7b7;
    }

    body.vscode-light .btn-license.is-pro {
      color: #047857;
    }

    .rescan-icon {
      flex-shrink: 0;
    }

    .rescan-icon.is-spinning {
      animation: shipsafe-spin 0.85s linear infinite;
    }

    /* Semantic Tones */
    .tone-critical,
    .sev-critical {
      --tone-color: var(--accent-critical);
      --tone-ink: #fda4af;
      --tone-tint: color-mix(in srgb, var(--accent-critical) 14%, transparent);
      --tone-border: color-mix(in srgb, var(--accent-critical) 38%, transparent);
    }

    .tone-high,
    .sev-high {
      --tone-color: var(--accent-high);
      --tone-ink: #fcd34d;
      --tone-tint: color-mix(in srgb, var(--accent-high) 14%, transparent);
      --tone-border: color-mix(in srgb, var(--accent-high) 38%, transparent);
    }

    .tone-medium,
    .sev-medium {
      --tone-color: var(--accent-medium);
      --tone-ink: #7dd3fc;
      --tone-tint: color-mix(in srgb, var(--accent-medium) 14%, transparent);
      --tone-border: color-mix(in srgb, var(--accent-medium) 38%, transparent);
    }

    .tone-safe,
    .sev-safe {
      --tone-color: var(--accent-safe);
      --tone-ink: #6ee7b7;
      --tone-tint: color-mix(in srgb, var(--accent-safe) 14%, transparent);
      --tone-border: color-mix(in srgb, var(--accent-safe) 38%, transparent);
    }

    .tone-neutral {
      --tone-color: var(--ink-muted);
      --tone-ink: var(--ink-muted);
      --tone-tint: color-mix(in srgb, var(--ink-muted) 12%, transparent);
      --tone-border: var(--border-hairline);
    }

    body.vscode-light .tone-critical,
    body.vscode-light .sev-critical {
      --tone-ink: #be123c;
    }

    body.vscode-light .tone-high,
    body.vscode-light .sev-high {
      --tone-ink: #b45309;
    }

    body.vscode-light .tone-medium,
    body.vscode-light .sev-medium {
      --tone-ink: #0369a1;
    }

    body.vscode-light .tone-safe,
    body.vscode-light .sev-safe {
      --tone-ink: #047857;
    }

    /* Score HUD Card */
    .hero-card {
      position: relative;
      background:
        radial-gradient(120% 85% at 50% 0%, color-mix(in srgb, var(--tone-color) 15%, transparent), transparent 70%),
        var(--bg-card);
      border: 1px solid var(--border-hairline);
      border-radius: var(--radius-card);
      padding: 12px 14px;
      display: flex;
      flex-direction: row;
      align-items: center;
      gap: 14px;
      min-width: 0;
      overflow: hidden;
    }

    .gauge-wrap {
      position: relative;
      width: 76px;
      height: 76px;
      display: flex;
      align-items: center;
      justify-content: center;
      flex-shrink: 0;
    }

    .gauge-svg {
      width: 76px;
      height: 76px;
      transform: rotate(150deg);
    }

    .gauge-track {
      fill: none;
      stroke: var(--border-hairline);
      stroke-width: 6;
      stroke-linecap: round;
    }

    .gauge-progress {
      fill: none;
      stroke: var(--tone-color);
      stroke-width: 6;
      stroke-linecap: round;
      filter: drop-shadow(0 0 4px color-mix(in srgb, var(--tone-color) 45%, transparent));
      transition: stroke-dashoffset var(--dur-gauge) var(--ease-out), stroke var(--dur-fast) var(--ease-out), stroke-opacity var(--dur-fast) var(--ease-out);
    }

    .gauge-center {
      position: absolute;
      inset: 0;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      padding-top: 2px;
      line-height: 1;
    }

    .gauge-score {
      font-family: var(--font-ui);
      font-variant-numeric: tabular-nums;
      font-size: var(--text-score);
      font-weight: 700;
      letter-spacing: -0.04em;
      color: var(--ink-primary);
    }

    .gauge-denom {
      font-family: var(--font-mono);
      font-variant-numeric: tabular-nums;
      font-size: 10px;
      color: var(--ink-muted);
      margin-top: 2px;
    }

    .hero-status {
      flex: 1 1 auto;
      min-width: 0;
      display: flex;
      flex-direction: column;
      align-items: flex-start;
      gap: 7px;
    }

    .verdict-pill {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 3px 8px;
      border-radius: var(--radius-pill);
      background: var(--tone-tint);
      border: 1px solid var(--tone-border);
      color: var(--tone-ink);
      font-family: var(--font-mono);
      font-size: 10px;
      font-weight: 700;
      letter-spacing: 0.06em;
      max-width: 100%;
    }

    .verdict-dot {
      width: 6px;
      height: 6px;
      border-radius: var(--radius-pill);
      background: var(--tone-color);
      flex-shrink: 0;
    }

    .hero-card.tone-critical .verdict-dot {
      box-shadow: 0 0 6px var(--accent-critical);
      animation: shipsafe-pulse-dot 1.4s ease-in-out infinite;
    }

    .severity-bar {
      width: 100%;
      height: 4px;
      border-radius: var(--radius-pill);
      background: var(--border-hairline);
      overflow: hidden;
      display: flex;
      gap: 1px;
    }

    .sev-seg {
      height: 100%;
      transition: flex-grow var(--dur-gauge) var(--ease-out);
    }

    .sev-seg-crit {
      background: var(--accent-critical);
    }

    .sev-seg-high {
      background: var(--accent-high);
    }

    .sev-seg-med {
      background: var(--accent-medium);
    }

    .sev-seg-safe {
      background: var(--accent-safe);
    }

    .sev-seg-idle {
      background: var(--border-hover);
    }

    .hero-meta {
      margin: 0;
      font-family: var(--font-mono);
      font-size: var(--text-xs);
      color: var(--ink-muted);
      font-variant-numeric: tabular-nums;
      overflow-wrap: anywhere;
    }

    @media (max-width: 260px) {
      .hero-card {
        flex-direction: column;
        text-align: center;
      }

      .hero-status {
        align-items: center;
        width: 100%;
      }
    }

    /* Primary Action Row */
    .quick-actions {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 6px;
      min-width: 0;
    }

    .btn-cta-mono {
      appearance: none;
      flex: 1 1 auto;
      min-width: 0;
      min-height: 32px;
      padding: 6px 12px;
      border-radius: var(--radius-card);
      border: 1px solid transparent;
      background: var(--cta-bg);
      color: var(--cta-fg);
      font-family: var(--font-ui);
      font-size: var(--text-sm);
      font-weight: 700;
      line-height: 1.2;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      white-space: nowrap;
      transition: opacity var(--dur-fast) var(--ease-out), transform var(--dur-fast) var(--ease-out), background-color var(--dur-fast) var(--ease-out), color var(--dur-fast) var(--ease-out), border-color var(--dur-fast) var(--ease-out);
    }

    .btn-cta-mono:hover:not(:disabled) {
      opacity: 0.9;
      transform: translateY(-0.5px);
    }

    .btn-cta-mono:active:not(:disabled) {
      transform: translateY(1px);
    }

    .btn-export,
    .btn-precommit {
      min-height: 32px;
      padding: 6px 10px;
      border-radius: var(--radius-card);
    }

    .pro-inline-lock {
      display: inline-flex;
      align-items: center;
      gap: 2px;
      margin-left: 5px;
      padding: 1px 5px;
      border-radius: var(--radius-pill);
      font-family: var(--font-mono);
      font-size: 9px;
      font-weight: 700;
      letter-spacing: 0.04em;
      color: #b45309;
      background: color-mix(in srgb, var(--accent-high) 18%, transparent);
      border: 1px solid color-mix(in srgb, var(--accent-high) 45%, transparent);
      flex-shrink: 0;
    }

    .btn-ghost .pro-inline-lock {
      color: var(--accent-high);
      background: color-mix(in srgb, var(--accent-high) 12%, transparent);
      border-color: color-mix(in srgb, var(--accent-high) 38%, transparent);
    }

    body.vscode-light .btn-cta-mono .pro-inline-lock {
      color: #fcd34d;
    }

    body.vscode-light .btn-ghost .pro-inline-lock {
      color: #b45309;
    }

    .btn-cta-mono.is-copied,
    .btn-ghost.is-copied {
      background: color-mix(in srgb, var(--accent-safe) 14%, transparent);
      color: var(--accent-safe);
      border-color: var(--accent-safe);
      opacity: 1;
    }

    /* Error & Scanning Banners */
    .error-banner {
      background: color-mix(in srgb, var(--accent-critical) 12%, var(--bg-card));
      border: 1px solid color-mix(in srgb, var(--accent-critical) 40%, transparent);
      border-radius: var(--radius-card);
      padding: 10px 12px;
      display: flex;
      flex-direction: column;
      gap: 4px;
    }

    .error-title {
      font-size: var(--text-sm);
      font-weight: 700;
      color: var(--accent-critical);
    }

    .error-message {
      margin: 0;
      font-size: var(--text-xs);
      color: var(--ink-primary);
      overflow-wrap: anywhere;
    }

    .scanning-strip {
      display: flex;
      align-items: center;
      gap: 8px;
      padding: 7px 10px;
      background: var(--bg-card);
      border: 1px solid var(--border-hairline);
      border-radius: var(--radius-card);
      font-size: var(--text-xs);
      color: var(--ink-muted);
    }

    .scanning-dot {
      width: 7px;
      height: 7px;
      border-radius: var(--radius-pill);
      background: var(--accent-medium);
      flex-shrink: 0;
      animation: shipsafe-pulse-dot 1.4s ease-in-out infinite;
    }

    /* Sticky Controls: Filter Pills + Grouping Toggle */
    .sticky-controls {
      position: sticky;
      top: 0;
      z-index: 10;
      margin: 0 -12px;
      padding: 6px 12px;
      background: var(--bg-sidebar);
      background: color-mix(in srgb, var(--bg-sidebar) 88%, transparent);
      backdrop-filter: blur(8px);
      border-bottom: 1px solid var(--border-hairline);
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 6px;
    }

    .filter-bar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 4px;
      min-width: 0;
    }

    .filter-pill {
      appearance: none;
      display: inline-flex;
      align-items: center;
      gap: 4px;
      min-height: 24px;
      padding: 2px 8px;
      border-radius: var(--radius-pill);
      border: 1px solid var(--border-hairline);
      background: var(--bg-card);
      color: var(--ink-muted);
      font-family: var(--font-ui);
      font-size: var(--text-xs);
      font-weight: 500;
      font-variant-numeric: tabular-nums;
      cursor: pointer;
      transition: background-color var(--dur-fast) var(--ease-out), border-color var(--dur-fast) var(--ease-out), color var(--dur-fast) var(--ease-out);
    }

    .filter-pill:hover {
      color: var(--ink-primary);
      border-color: var(--border-hover);
    }

    .filter-pill.is-active {
      background: var(--bg-ghost-hover);
      color: var(--ink-primary);
      border-color: color-mix(in srgb, var(--ink-primary) 34%, transparent);
      font-weight: 600;
    }

    .filter-pill.is-active.sev-critical,
    .filter-pill.is-active.sev-high,
    .filter-pill.is-active.sev-medium {
      background: var(--tone-tint);
      border-color: var(--tone-border);
      color: var(--tone-ink);
    }

    .sev-dot {
      width: 6px;
      height: 6px;
      border-radius: var(--radius-pill);
      background: var(--tone-color);
      flex-shrink: 0;
    }

    .view-toggle {
      display: inline-flex;
      align-items: center;
      padding: 2px;
      border-radius: var(--radius-sm);
      background: var(--bg-card);
      border: 1px solid var(--border-hairline);
      flex-shrink: 0;
    }

    .view-pill {
      appearance: none;
      border: none;
      border-radius: 3px;
      background: transparent;
      color: var(--ink-muted);
      font-family: var(--font-ui);
      font-size: 10px;
      font-weight: 600;
      padding: 3px 7px;
      cursor: pointer;
      transition: background-color var(--dur-fast) var(--ease-out), color var(--dur-fast) var(--ease-out);
    }

    .view-pill:hover {
      color: var(--ink-primary);
    }

    .view-pill.is-active {
      background: var(--bg-ghost-hover);
      color: var(--ink-primary);
    }

    /* Findings List & File Groups */
    .findings-section {
      min-width: 0;
    }

    .findings-list {
      display: flex;
      flex-direction: column;
      gap: 6px;
      min-width: 0;
    }

    .file-group {
      display: flex;
      flex-direction: column;
      gap: 6px;
      min-width: 0;
    }

    .file-group-header {
      appearance: none;
      width: 100%;
      display: flex;
      align-items: center;
      gap: 6px;
      padding: 5px 8px;
      border-radius: var(--radius-sm);
      background: var(--bg-ghost);
      border: 1px solid var(--border-hairline);
      color: var(--ink-primary);
      font-family: var(--font-mono);
      font-size: var(--text-xs);
      font-weight: 600;
      text-align: left;
      cursor: pointer;
      min-width: 0;
      transition: background-color var(--dur-fast) var(--ease-out), border-color var(--dur-fast) var(--ease-out);
    }

    .file-group-header:hover {
      background: var(--bg-ghost-hover);
      border-color: var(--border-hover);
    }

    .file-group-path {
      flex: 1 1 auto;
      min-width: 0;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }

    .file-group-count {
      flex-shrink: 0;
      font-variant-numeric: tabular-nums;
      color: var(--ink-muted);
      font-weight: 500;
    }

    .file-group-items {
      display: flex;
      flex-direction: column;
      gap: 6px;
      min-width: 0;
    }

    /* High-Density Expandable Finding Card */
    .finding-card {
      background: var(--bg-card);
      border: 1px solid var(--border-hairline);
      border-left: 2px solid var(--tone-color);
      border-radius: var(--radius-card);
      padding: 8px 10px;
      display: flex;
      flex-direction: column;
      gap: 5px;
      min-width: 0;
      transition: background-color var(--dur-fast) var(--ease-out), border-color var(--dur-fast) var(--ease-out);
    }

    .finding-card:hover {
      background: var(--bg-card-hover);
      border-color: var(--border-hover);
      border-left-color: var(--tone-color);
    }

    .card-meta-toggle {
      appearance: none;
      width: 100%;
      background: transparent;
      border: none;
      padding: 0;
      margin: 0;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 6px;
      cursor: pointer;
      text-align: left;
      color: inherit;
      min-width: 0;
    }

    .finding-meta-left {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      min-width: 0;
      flex-wrap: wrap;
    }

    .severity-tag {
      display: inline-flex;
      align-items: center;
      gap: 4px;
      color: var(--tone-ink);
      font-family: var(--font-mono);
      font-size: 10px;
      font-weight: 700;
      letter-spacing: 0.04em;
      flex-shrink: 0;
    }

    .rule-id {
      font-family: var(--font-mono);
      font-size: 10px;
      font-weight: 600;
      color: var(--ink-muted);
      flex-shrink: 0;
    }

    .tier-pro {
      font-family: var(--font-mono);
      font-size: 9px;
      font-weight: 700;
      letter-spacing: 0.05em;
      padding: 1px 5px;
      border-radius: var(--radius-pill);
      color: var(--accent-high);
      background: color-mix(in srgb, var(--accent-high) 12%, transparent);
      border: 1px solid color-mix(in srgb, var(--accent-high) 38%, transparent);
      flex-shrink: 0;
    }

    .expand-chevron {
      display: inline-block;
      font-size: 11px;
      line-height: 1;
      color: var(--ink-muted);
      transition: transform var(--dur-fast) var(--ease-out), color var(--dur-fast) var(--ease-out);
      flex-shrink: 0;
    }

    .is-expanded .expand-chevron {
      transform: rotate(90deg);
      color: var(--ink-primary);
    }

    .finding-title-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      min-width: 0;
    }

    .finding-title-btn {
      appearance: none;
      flex: 1 1 auto;
      min-width: 0;
      background: transparent;
      border: none;
      padding: 0;
      margin: 0;
      text-align: left;
      cursor: pointer;
      color: inherit;
    }

    .finding-title {
      margin: 0;
      font-size: var(--text-sm);
      font-weight: 600;
      line-height: 1.3;
      color: var(--ink-primary);
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }

    .finding-card.is-expanded .finding-title {
      white-space: normal;
      overflow-wrap: anywhere;
    }

    .btn-copy-fix {
      min-height: 22px;
      padding: 3px 8px;
      border-radius: var(--radius-pill);
      font-size: 10px;
    }

    .finding-card.is-locked {
      cursor: pointer;
    }

    .card-meta-locked {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 6px;
      min-width: 0;
    }

    .locked-bar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      padding: 6px 8px;
      border-radius: var(--radius-sm);
      background: color-mix(in srgb, var(--accent-high) 8%, var(--bg-code));
      border: 1px dashed color-mix(in srgb, var(--accent-high) 34%, transparent);
      min-width: 0;
    }

    .locked-copy {
      font-size: var(--text-xs);
      color: var(--ink-muted);
      line-height: 1.35;
      min-width: 0;
      overflow-wrap: anywhere;
    }

    .btn-unlock-pro {
      min-height: 22px;
      padding: 3px 9px;
      border-radius: var(--radius-pill);
      font-size: 10px;
      color: var(--accent-high);
      background: color-mix(in srgb, var(--accent-high) 14%, transparent);
      border-color: color-mix(in srgb, var(--accent-high) 42%, transparent);
    }

    .btn-unlock-pro:hover:not(:disabled) {
      background: color-mix(in srgb, var(--accent-high) 22%, transparent);
      border-color: color-mix(in srgb, var(--accent-high) 60%, transparent);
    }

    body.vscode-light .btn-unlock-pro {
      color: #b45309;
    }

    /* Row 3: Zero-Gap File Path + Single-Line Code Strip */
    .finding-loc-row {
      display: flex;
      flex-direction: column;
      gap: 4px;
      min-width: 0;
    }

    .file-link {
      appearance: none;
      background: transparent;
      border: none;
      border-radius: 4px;
      padding: 1px 2px;
      margin: 0 -2px;
      max-width: calc(100% + 4px);
      min-width: 0;
      display: inline-flex;
      align-items: center;
      color: var(--link-fg);
      font-family: var(--font-mono);
      font-size: var(--text-xs);
      font-variant-numeric: tabular-nums;
      text-align: left;
      cursor: pointer;
    }

    .file-link:hover {
      background: color-mix(in srgb, var(--link-fg) 10%, transparent);
      text-decoration: underline;
    }

    .file-icon {
      flex-shrink: 0;
      margin-right: 4px;
      opacity: 0.85;
    }

    .file-path-dir {
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
      flex: 0 1 auto;
      min-width: 0;
      opacity: 0.82;
    }

    .file-path-name {
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
      flex: 0 1 auto;
      min-width: 0;
      font-weight: 600;
    }

    .file-path-line {
      flex: 0 0 auto;
      white-space: nowrap;
      font-weight: 600;
      opacity: 0.92;
    }

    .code-strip {
      margin: 0;
      padding: 4px 7px;
      background: var(--bg-code);
      border: 1px solid var(--border-hairline);
      border-radius: var(--radius-sm);
      font-family: var(--font-mono);
      font-size: var(--text-xs);
      line-height: 1.35;
      color: var(--ink-secondary);
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
      max-width: 100%;
    }

    .finding-card.is-expanded .code-strip {
      display: none;
    }

    .code-strip.is-empty,
    .code-full.is-empty {
      color: var(--ink-muted);
      font-style: italic;
    }

    .redacted-pill {
      display: inline-block;
      padding: 0 4px;
      margin: 0 1px;
      border-radius: 3px;
      background: color-mix(in srgb, var(--accent-critical) 18%, transparent);
      border: 1px solid color-mix(in srgb, var(--accent-critical) 38%, transparent);
      color: var(--tone-ink);
      font-family: var(--font-mono);
      font-size: 9px;
      font-weight: 700;
      letter-spacing: 0.04em;
      vertical-align: baseline;
    }

    /* Expanded Drawer */
    .finding-drawer {
      margin-top: 3px;
      padding-top: 8px;
      border-top: 1px solid var(--border-hairline);
      display: flex;
      flex-direction: column;
      gap: 8px;
      min-width: 0;
    }

    .finding-message {
      margin: 0;
      font-size: var(--text-xs);
      line-height: 1.45;
      color: var(--ink-primary);
      overflow-wrap: anywhere;
    }

    .finding-explanation {
      margin: 0;
      font-size: var(--text-xs);
      line-height: 1.5;
      color: var(--ink-muted);
      overflow-wrap: anywhere;
    }

    .inline-code {
      font-family: var(--font-mono);
      font-size: 10.5px;
      padding: 1px 4px;
      border-radius: 3px;
      background: var(--bg-ghost);
      border: 1px solid var(--border-hairline);
      color: var(--ink-primary);
    }

    .code-full {
      margin: 0;
      padding: 7px 9px;
      background: var(--bg-code);
      border: 1px solid var(--border-hairline);
      border-radius: var(--radius-sm);
      font-family: var(--font-mono);
      font-size: var(--text-xs);
      line-height: 1.45;
      color: var(--ink-primary);
      white-space: pre-wrap;
      word-break: break-word;
      overflow-wrap: anywhere;
      max-width: 100%;
    }

    .drawer-actions {
      display: flex;
      align-items: center;
      justify-content: flex-end;
      gap: 6px;
    }

    .btn-open-editor {
      min-height: 24px;
      padding: 4px 9px;
      border-radius: var(--radius-sm);
    }

    /* Clean Empty States */
    .empty-card {
      background: var(--bg-card);
      border: 1px solid var(--border-hairline);
      border-radius: var(--radius-card);
      padding: 20px 16px;
      display: flex;
      flex-direction: column;
      align-items: center;
      text-align: center;
      gap: 8px;
    }

    .empty-icon-wrap {
      display: flex;
      align-items: center;
      justify-content: center;
      width: 44px;
      height: 44px;
      border-radius: var(--radius-pill);
      background: var(--bg-ghost);
      color: var(--ink-muted);
    }

    .safe-shield-wrap {
      background: color-mix(in srgb, var(--accent-safe) 14%, transparent);
      color: var(--accent-safe);
    }

    .shield-pulse {
      background: color-mix(in srgb, var(--accent-medium) 14%, transparent);
      color: var(--accent-medium);
      animation: shipsafe-pulse 1.5s ease-in-out infinite;
    }

    .empty-title {
      margin: 0;
      font-size: var(--text-base);
      font-weight: 600;
      color: var(--ink-primary);
    }

    .empty-copy {
      margin: 0;
      font-size: var(--text-xs);
      color: var(--ink-muted);
      max-width: 30ch;
      overflow-wrap: anywhere;
    }

    .btn-reset-filter {
      min-height: 28px;
      padding: 5px 11px;
    }

    @keyframes shipsafe-spin {
      to {
        transform: rotate(360deg);
      }
    }

    @keyframes shipsafe-pulse {
      0%, 100% {
        transform: scale(1);
        opacity: 0.9;
      }
      50% {
        transform: scale(1.06);
        opacity: 1;
      }
    }

    @keyframes shipsafe-pulse-dot {
      0%, 100% {
        opacity: 1;
        transform: scale(1);
      }
      50% {
        opacity: 0.45;
        transform: scale(0.82);
      }
    }

    @media (prefers-reduced-motion: reduce) {
      *,
      *::before,
      *::after {
        animation-duration: 0.01ms !important;
        animation-iteration-count: 1 !important;
        transition-duration: 0.01ms !important;
        scroll-behavior: auto !important;
      }
    }
`;

const SIDEBAR_BODY = /* @shipsafe-html */ `
  <main class="dashboard">
    <div class="sr-only" aria-live="polite" aria-atomic="true" id="live-status"></div>

    <header class="brand-header">
      <div class="brand-mark">
        <svg class="brand-icon" viewBox="0 0 24 24" width="15" height="15" fill="none" aria-hidden="true">
          <path
            d="M12 2.5L4.75 5.5V11.25C4.75 15.95 7.82 20.15 12 21.5C16.18 20.15 19.25 15.95 19.25 11.25V5.5L12 2.5Z"
            stroke="currentColor"
            stroke-width="1.8"
            stroke-linecap="round"
            stroke-linejoin="round"
          />
          <path
            d="M8.85 12.1L11 14.25L15.35 9.75"
            stroke="currentColor"
            stroke-width="1.9"
            stroke-linecap="round"
            stroke-linejoin="round"
          />
        </svg>
        <span class="brand-name">ShipSafe</span>
        <span class="local-tag">LOCAL</span>
        <span class="workspace-pill" id="workspace-pill">100% Local</span>
      </div>
      <div class="header-actions">
        <button type="button" class="btn-ghost btn-license" id="license-btn" data-action="activate-license" title="Activate ShipSafe Pro License Key">Activate Key</button>
        <button type="button" class="btn-ghost btn-rescan" id="scan-btn" aria-busy="false">
          <svg class="rescan-icon" id="scan-icon" viewBox="0 0 16 16" width="12" height="12" fill="none" aria-hidden="true">
            <path
              d="M13.5 8a5.5 5.5 0 1 1-1.35-3.6M13.5 2.5v2.75h-2.75"
              stroke="currentColor"
              stroke-width="1.5"
              stroke-linecap="round"
              stroke-linejoin="round"
            />
          </svg>
          <span id="scan-btn-label">Rescan</span>
        </button>
      </div>
    </header>

    <section class="hero-card tone-neutral" id="hero-card" aria-label="Launch Readiness Score">
      <div class="gauge-wrap">
        <svg class="gauge-svg" id="gauge-svg" viewBox="0 0 76 76" width="76" height="76" role="img" aria-label="Launch Readiness Score">
          <circle
            class="gauge-track"
            cx="38"
            cy="38"
            r="30"
            stroke-dasharray="125.664 188.496"
          />
          <circle
            class="gauge-progress"
            id="gauge-progress"
            cx="38"
            cy="38"
            r="30"
            stroke-dasharray="125.664 188.496"
            stroke-dashoffset="125.664"
            stroke-opacity="0"
          />
        </svg>
        <div class="gauge-center" aria-hidden="true">
          <span class="gauge-score" id="gauge-score">--</span>
          <span class="gauge-denom">/100</span>
        </div>
      </div>

      <div class="hero-status">
        <span class="verdict-pill" id="verdict-pill">
          <span class="verdict-dot" aria-hidden="true"></span>
          <span id="verdict-label">READY TO SCAN</span>
        </span>
        <div class="severity-bar" id="severity-bar" aria-hidden="true">
          <span class="sev-seg sev-seg-crit" id="seg-crit" hidden></span>
          <span class="sev-seg sev-seg-high" id="seg-high" hidden></span>
          <span class="sev-seg sev-seg-med" id="seg-med" hidden></span>
          <span class="sev-seg sev-seg-safe" id="seg-safe" hidden></span>
          <span class="sev-seg sev-seg-idle" id="seg-idle"></span>
        </div>
        <p class="hero-meta" id="hero-meta">Run a local scan · 0 bytes sent</p>
      </div>
    </section>

    <div class="quick-actions" id="quick-actions" hidden>
      <button type="button" class="btn-cta-mono" id="copy-all-btn">✦ Copy All AI Fixes</button>
      <button type="button" class="btn-ghost btn-export" id="export-report-btn">Export .md</button>
      <button type="button" class="btn-ghost btn-precommit" id="precommit-btn">Git Guard</button>
    </div>

    <section class="error-banner" id="error-banner" role="alert" hidden>
      <div class="error-title">Scan failed</div>
      <p class="error-message" id="error-message"></p>
    </section>

    <div class="scanning-strip" id="scanning-strip" hidden>
      <span class="scanning-dot" aria-hidden="true"></span>
      <span>Scanning workspace locally... 0 bytes leave your machine.</span>
    </div>

    <section class="sticky-controls" id="controls-section" aria-label="Filter and view controls" hidden>
      <div class="filter-bar" id="filter-bar" role="group" aria-label="Filter findings by severity">
        <button type="button" class="filter-pill is-active" data-filter="all" aria-pressed="true">
          <span class="filter-label">All 0</span>
        </button>
        <button type="button" class="filter-pill sev-critical" data-filter="critical" aria-pressed="false">
          <span class="sev-dot" aria-hidden="true"></span>
          <span class="filter-label">Crit 0</span>
        </button>
        <button type="button" class="filter-pill sev-high" data-filter="high" aria-pressed="false">
          <span class="sev-dot" aria-hidden="true"></span>
          <span class="filter-label">High 0</span>
        </button>
        <button type="button" class="filter-pill sev-medium" data-filter="medium" aria-pressed="false">
          <span class="sev-dot" aria-hidden="true"></span>
          <span class="filter-label">Med 0</span>
        </button>
      </div>

      <div class="view-toggle" id="view-toggle" role="group" aria-label="Group findings view">
        <button type="button" class="view-pill is-active" data-view="list" aria-pressed="true">List</button>
        <button type="button" class="view-pill" data-view="by-file" aria-pressed="false">By File</button>
      </div>
    </section>

    <section class="findings-section" id="findings-section" aria-label="Security findings" hidden>
      <div class="findings-list" id="findings-list"></div>
    </section>

    <section class="empty-card" id="filter-empty-state" hidden>
      <p class="empty-title" id="filter-empty-title">No matching findings</p>
      <p class="empty-copy">Adjust the severity filter to view remaining findings.</p>
      <button type="button" class="btn-ghost btn-reset-filter" id="reset-filter-btn">Show all findings</button>
    </section>

    <section class="empty-card state-idle" id="empty-idle" aria-label="Ready to scan">
      <div class="empty-icon-wrap" aria-hidden="true">
        <svg viewBox="0 0 24 24" width="24" height="24" fill="none">
          <path
            d="M12 2.5L4.75 5.5V11.25C4.75 15.95 7.82 20.15 12 21.5C16.18 20.15 19.25 15.95 19.25 11.25V5.5L12 2.5Z"
            stroke="currentColor"
            stroke-width="1.6"
            stroke-linecap="round"
            stroke-linejoin="round"
          />
          <path d="M12 8.2V12.5" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" />
          <circle cx="12" cy="15.5" r="0.95" fill="currentColor" />
        </svg>
      </div>
      <h2 class="empty-title">Local Launch Audit</h2>
      <p class="empty-copy">Click Rescan to compute your Launch Readiness Score locally.</p>
    </section>

    <section class="empty-card state-scanning" id="empty-scanning" aria-label="Scanning workspace" hidden>
      <div class="empty-icon-wrap shield-pulse" aria-hidden="true">
        <svg viewBox="0 0 24 24" width="26" height="26" fill="none">
          <path
            d="M12 2.5L4.75 5.5V11.25C4.75 15.95 7.82 20.15 12 21.5C16.18 20.15 19.25 15.95 19.25 11.25V5.5L12 2.5Z"
            stroke="currentColor"
            stroke-width="1.65"
            stroke-linecap="round"
            stroke-linejoin="round"
          />
          <path
            d="M8.85 12.1L11 14.25L15.35 9.75"
            stroke="currentColor"
            stroke-width="1.8"
            stroke-linecap="round"
            stroke-linejoin="round"
          />
        </svg>
      </div>
      <h2 class="empty-title">Scanning workspace</h2>
      <p class="empty-copy">Auditing locally... 0 bytes leave your machine.</p>
    </section>

    <section class="empty-card state-safe" id="empty-safe" aria-label="All clear" hidden>
      <div class="empty-icon-wrap safe-shield-wrap" aria-hidden="true">
        <svg viewBox="0 0 24 24" width="28" height="28" fill="none">
          <path
            d="M12 2.5L4.75 5.5V11.25C4.75 15.95 7.82 20.15 12 21.5C16.18 20.15 19.25 15.95 19.25 11.25V5.5L12 2.5Z"
            fill="currentColor"
            fill-opacity="0.14"
            stroke="currentColor"
            stroke-width="1.75"
            stroke-linecap="round"
            stroke-linejoin="round"
          />
          <path
            d="M8.85 12.1L11 14.25L15.35 9.75"
            stroke="currentColor"
            stroke-width="1.9"
            stroke-linecap="round"
            stroke-linejoin="round"
          />
        </svg>
      </div>
      <h2 class="empty-title" id="empty-safe-title">All clear — Ready to ship</h2>
      <p class="empty-copy" id="empty-safe-copy">100% local scan · 0 issues detected</p>
    </section>
  </main>
`;

const SIDEBAR_SCRIPT = /* @shipsafe-js */ String.raw`
    (function () {
      'use strict';

      var GAUGE_ARC_LEN = 125.664;
      var COPIED_RESET_MS = 2000;
      var VALID_FILTERS = { all: true, critical: true, high: true, medium: true };
      var VALID_VIEWS = { list: true, 'by-file': true };
      var SVG_NS = 'http://www.w3.org/2000/svg';
      var REDACTED_TOKENS = ['***REDACTED_DISCORD_TOKEN***', '***REDACTED***', '[REDACTED_PRIVATE_KEY]'];

      var vscode = typeof acquireVsCodeApi === 'function' ? acquireVsCodeApi() : null;
      function byId(id) { return document.getElementById(id); }

      var liveStatusEl = byId('live-status');
      var workspacePillEl = byId('workspace-pill');
      var heroCardEl = byId('hero-card');
      var gaugeSvgEl = byId('gauge-svg');
      var gaugeProgressEl = byId('gauge-progress');
      var gaugeScoreEl = byId('gauge-score');
      var verdictLabelEl = byId('verdict-label');
      var segCritEl = byId('seg-crit');
      var segHighEl = byId('seg-high');
      var segMedEl = byId('seg-med');
      var segSafeEl = byId('seg-safe');
      var segIdleEl = byId('seg-idle');
      var heroMetaEl = byId('hero-meta');
      var licenseBtnEl = byId('license-btn');
      var scanBtnEl = byId('scan-btn');
      var scanIconEl = byId('scan-icon');
      var scanBtnLabelEl = byId('scan-btn-label');
      var errorBannerEl = byId('error-banner');
      var errorMessageEl = byId('error-message');
      var scanningStripEl = byId('scanning-strip');
      var controlsSectionEl = byId('controls-section');
      var filterBarEl = byId('filter-bar');
      var viewToggleEl = byId('view-toggle');
      var quickActionsEl = byId('quick-actions');
      var copyAllBtnEl = byId('copy-all-btn');
      var exportReportBtnEl = byId('export-report-btn');
      var precommitBtnEl = byId('precommit-btn');
      var findingsSectionEl = byId('findings-section');
      var findingsListEl = byId('findings-list');
      var filterEmptyStateEl = byId('filter-empty-state');
      var filterEmptyTitleEl = byId('filter-empty-title');
      var resetFilterBtnEl = byId('reset-filter-btn');
      var emptyIdleEl = byId('empty-idle');
      var emptyScanningEl = byId('empty-scanning');
      var emptySafeEl = byId('empty-safe');
      var emptySafeTitleEl = byId('empty-safe-title');
      var emptySafeCopyEl = byId('empty-safe-copy');

      var restoredUi = restoreUiState();
      var activeFilter = restoredUi.activeFilter;
      var activeView = restoredUi.viewMode;
      var currentState = createDefaultState();
      var findingsById = new Map();
      var fixButtonsByFindingId = new Map();
      var expandedFindingIds = new Set();
      var collapsedGroupKeys = new Set();
      var singleCopiedTimers = new Map();
      var singleCopiedUntil = new Map();
      var copyAllTimer = null;
      var copyAllUntil = 0;

      function createDefaultState() {
        return {
          status: 'idle',
          plan: 'free',
          licenseKeyMasked: undefined,
          filesScanned: 0,
          filesSkipped: 0,
          skipReasons: {},
          durationMs: 0,
          score: {
            score: 100,
            criticalCount: 0,
            highCount: 0,
            mediumCount: 0,
            totalFindings: 0,
            penaltyPoints: 0,
          },
          findings: [],
        };
      }

      function isValidFilter(value) {
        return typeof value === 'string' && Object.prototype.hasOwnProperty.call(VALID_FILTERS, value);
      }

      function isValidView(value) {
        return typeof value === 'string' && Object.prototype.hasOwnProperty.call(VALID_VIEWS, value);
      }

      function restoreUiState() {
        var result = { activeFilter: 'all', viewMode: 'list' };
        if (!vscode || typeof vscode.getState !== 'function') {
          return result;
        }
        try {
          var saved = vscode.getState();
          if (saved && typeof saved === 'object') {
            if (isValidFilter(saved.activeFilter)) {
              result.activeFilter = saved.activeFilter;
            }
            if (isValidView(saved.viewMode)) {
              result.viewMode = saved.viewMode;
            }
          }
        } catch (_err) {
          // Ignore malformed persisted state.
        }
        return result;
      }

      function persistUiState() {
        if (!vscode || typeof vscode.setState !== 'function') {
          return;
        }
        try {
          var nextState = { activeFilter: activeFilter };
          if (activeView !== 'list') {
            nextState.viewMode = activeView;
          }
          vscode.setState(nextState);
        } catch (_err) {
          // Ignore persistence failures inside restricted sandboxes.
        }
      }

      function announceStatus(message) {
        if (!liveStatusEl || !message) {
          return;
        }
        liveStatusEl.textContent = '';
        liveStatusEl.textContent = message;
      }

      function getVerdict(score, filesScanned) {
        if (typeof filesScanned === 'number' && filesScanned <= 0) {
          return { label: 'NOT ASSESSED', tone: 'neutral' };
        }
        var clamped = Number.isFinite(score) ? Math.max(0, Math.min(100, score)) : 0;
        if (clamped >= 100) {
          return { label: 'READY TO SHIP', tone: 'safe' };
        }
        if (clamped >= 80) {
          return { label: 'ALMOST READY', tone: 'medium' };
        }
        if (clamped >= 50) {
          return { label: 'FIX BEFORE LAUNCH', tone: 'high' };
        }
        return { label: 'DO NOT SHIP', tone: 'critical' };
      }

      function getIncompleteCoverageNote(state) {
        var reasons = state && state.skipReasons && typeof state.skipReasons === 'object'
          ? state.skipReasons
          : null;
        if (!reasons) {
          return '';
        }
        var tooLarge = typeof reasons['too-large'] === 'number' && reasons['too-large'] > 0
          ? Math.floor(reasons['too-large'])
          : 0;
        var unreadable = typeof reasons['not-found'] === 'number' && reasons['not-found'] > 0
          ? Math.floor(reasons['not-found'])
          : 0;
        var total = tooLarge + unreadable;
        if (total <= 0) {
          return '';
        }
        var noun = total === 1 ? 'file' : 'files';
        if (tooLarge > 0 && unreadable === 0) {
          return tooLarge + ' ' + (tooLarge === 1 ? 'file' : 'files') + ' skipped (>500 KB)';
        }
        if (tooLarge > 0) {
          return total + ' ' + noun + ' skipped (' + tooLarge + ' >500 KB)';
        }
        return total + ' ' + noun + ' skipped (unreadable)';
      }

      function setToneClass(el, tone) {
        if (!el) {
          return;
        }
        el.classList.remove('tone-critical', 'tone-high', 'tone-medium', 'tone-safe', 'tone-neutral');
        el.classList.add('tone-' + tone);
      }

      function appendText(parent, text) {
        if (!text) {
          return;
        }
        if (typeof document.createTextNode === 'function') {
          parent.appendChild(document.createTextNode(text));
        } else {
          var span = document.createElement('span');
          span.textContent = text;
          parent.appendChild(span);
        }
      }

      function renderSnippetWithRedactedPills(container, text) {
        var cursor = 0;
        while (cursor < text.length) {
          var bestIdx = -1;
          var bestToken = '';
          for (var i = 0; i < REDACTED_TOKENS.length; i++) {
            var idx = text.indexOf(REDACTED_TOKENS[i], cursor);
            if (idx !== -1 && (bestIdx === -1 || idx < bestIdx)) {
              bestIdx = idx;
              bestToken = REDACTED_TOKENS[i];
            }
          }
          if (bestIdx === -1) {
            appendText(container, text.slice(cursor));
            break;
          }
          if (bestIdx > cursor) {
            appendText(container, text.slice(cursor, bestIdx));
          }
          var pill = document.createElement('span');
          pill.className = 'redacted-pill';
          pill.textContent = 'REDACTED';
          pill.title = bestToken;
          container.appendChild(pill);
          cursor = bestIdx + bestToken.length;
        }
      }

      function renderTextWithInlineCode(container, text) {
        var backtick = String.fromCharCode(96);
        var cursor = 0;
        while (cursor < text.length) {
          var openIdx = text.indexOf(backtick, cursor);
          if (openIdx === -1) {
            appendText(container, text.slice(cursor));
            break;
          }
          var closeIdx = text.indexOf(backtick, openIdx + 1);
          if (closeIdx === -1) {
            appendText(container, text.slice(cursor));
            break;
          }
          if (openIdx > cursor) {
            appendText(container, text.slice(cursor, openIdx));
          }
          var codeText = text.slice(openIdx + 1, closeIdx);
          if (codeText.length > 0) {
            var codeEl = document.createElement('code');
            codeEl.className = 'inline-code';
            codeEl.textContent = codeText;
            container.appendChild(codeEl);
          } else {
            appendText(container, backtick + backtick);
          }
          cursor = closeIdx + 1;
        }
      }

      function splitRelativePath(relativePath) {
        var text = typeof relativePath === 'string' && relativePath.length > 0 ? relativePath : 'unknown';
        var sepIndex = Math.max(text.lastIndexOf('/'), text.lastIndexOf('\\'));
        if (sepIndex > 0) {
          return {
            dir: text.slice(0, sepIndex),
            name: text.slice(sepIndex),
          };
        }
        return {
          dir: '',
          name: text,
        };
      }

      function createFileIconSvg() {
        var svg = document.createElementNS(SVG_NS, 'svg');
        svg.setAttribute('class', 'file-icon');
        svg.setAttribute('viewBox', '0 0 16 16');
        svg.setAttribute('width', '12');
        svg.setAttribute('height', '12');
        svg.setAttribute('fill', 'none');
        svg.setAttribute('aria-hidden', 'true');

        var path = document.createElementNS(SVG_NS, 'path');
        path.setAttribute('d', 'M4 2.5h5.2L12.5 5.8V13.5H4V2.5Z');
        path.setAttribute('stroke', 'currentColor');
        path.setAttribute('stroke-width', '1.3');
        path.setAttribute('stroke-linejoin', 'round');

        var fold = document.createElementNS(SVG_NS, 'path');
        fold.setAttribute('d', 'M9 2.5V6h3.5');
        fold.setAttribute('stroke', 'currentColor');
        fold.setAttribute('stroke-width', '1.3');
        fold.setAttribute('stroke-linejoin', 'round');

        svg.appendChild(path);
        svg.appendChild(fold);
        return svg;
      }

      function setSegmentFlex(el, count) {
        if (!el) {
          return;
        }
        if (count > 0) {
          el.hidden = false;
          if (el.style) {
            el.style.flexGrow = String(count);
          }
        } else {
          el.hidden = true;
          if (el.style) {
            el.style.flexGrow = '0';
          }
        }
      }

      function renderSeverityBar(mode, counts) {
        if (mode === 'findings') {
          setSegmentFlex(segCritEl, counts.critical);
          setSegmentFlex(segHighEl, counts.high);
          setSegmentFlex(segMedEl, counts.medium);
          setSegmentFlex(segSafeEl, 0);
          setSegmentFlex(segIdleEl, 0);
          return;
        }
        if (mode === 'safe') {
          setSegmentFlex(segCritEl, 0);
          setSegmentFlex(segHighEl, 0);
          setSegmentFlex(segMedEl, 0);
          setSegmentFlex(segSafeEl, 1);
          setSegmentFlex(segIdleEl, 0);
          return;
        }
        setSegmentFlex(segCritEl, 0);
        setSegmentFlex(segHighEl, 0);
        setSegmentFlex(segMedEl, 0);
        setSegmentFlex(segSafeEl, 0);
        setSegmentFlex(segIdleEl, 1);
      }

      function computeSeverityCounts(findings) {
        var counts = { all: findings.length, critical: 0, high: 0, medium: 0 };
        for (var i = 0; i < findings.length; i++) {
          var sev = findings[i].severity;
          if (sev === 'critical') {
            counts.critical += 1;
          } else if (sev === 'high') {
            counts.high += 1;
          } else if (sev === 'medium') {
            counts.medium += 1;
          }
        }
        return counts;
      }

      function renderHero(state) {
        var isScanning = state.status === 'scanning';
        var hasCompletedScan = typeof state.scannedAt === 'string' && state.scannedAt.length > 0;
        var hasFindings = state.findings.length > 0;

        if (workspacePillEl) {
          workspacePillEl.textContent = state.workspaceName ? state.workspaceName : '100% Local';
          workspacePillEl.title = state.workspaceName ? state.workspaceName + ' (100% local)' : '100% Local';
        }

        if (scanBtnEl && scanBtnLabelEl) {
          scanBtnEl.disabled = isScanning;
          scanBtnEl.setAttribute('aria-busy', isScanning ? 'true' : 'false');
          if (scanIconEl) {
            scanIconEl.classList.toggle('is-spinning', isScanning);
          }
          scanBtnLabelEl.textContent = isScanning ? 'Scanning...' : 'Rescan';
        }

        if (state.status === 'ready' || (isScanning && (hasCompletedScan || hasFindings))) {
          var count = Number.isFinite(state.filesScanned) ? state.filesScanned : 0;
          var duration = Number.isFinite(state.durationMs) ? Math.max(0, Math.round(state.durationMs)) : 0;
          var fileNoun = count === 1 ? 'file' : 'files';
          var incompleteNote = getIncompleteCoverageNote(state);

          if (count <= 0 && !hasFindings) {
            setToneClass(heroCardEl, 'neutral');
            if (gaugeProgressEl) {
              gaugeProgressEl.setAttribute('stroke-dashoffset', GAUGE_ARC_LEN.toFixed(3));
              gaugeProgressEl.setAttribute('stroke-opacity', '0');
            }
            if (gaugeScoreEl) {
              gaugeScoreEl.textContent = '--';
            }
            if (verdictLabelEl) {
              verdictLabelEl.textContent = 'NOT ASSESSED';
            }
            if (gaugeSvgEl) {
              gaugeSvgEl.setAttribute('aria-label', 'Workspace not assessed: 0 eligible files scanned');
            }
            renderSeverityBar('idle', { all: 0, critical: 0, high: 0, medium: 0 });
            if (heroMetaEl) {
              var skippedCount = Number.isFinite(state.filesSkipped) ? Math.max(0, Math.floor(state.filesSkipped)) : 0;
              var metaParts = ['0 eligible files scanned'];
              if (incompleteNote) {
                metaParts = ['0 files', incompleteNote];
              } else if (skippedCount > 0) {
                metaParts = ['0 files', skippedCount + ' excluded'];
              }
              metaParts.push(duration + 'ms', '0 bytes sent');
              heroMetaEl.textContent = metaParts.join(' \u00b7 ');
            }
            return;
          }

          var rawScore = state.score && typeof state.score.score === 'number' ? state.score.score : 0;
          var score = Math.max(0, Math.min(100, Math.round(rawScore)));
          var verdict = getVerdict(score, count);
          var arcFraction = Math.max(0.08, score / 100);
          var dashOffset = GAUGE_ARC_LEN * (1 - arcFraction);

          setToneClass(heroCardEl, verdict.tone);
          if (gaugeProgressEl) {
            gaugeProgressEl.setAttribute('stroke-dasharray', GAUGE_ARC_LEN.toFixed(3) + ' 188.496');
            gaugeProgressEl.setAttribute('stroke-dashoffset', dashOffset.toFixed(3));
            gaugeProgressEl.setAttribute('stroke-opacity', '1');
          }
          if (gaugeScoreEl) {
            gaugeScoreEl.textContent = String(score);
          }
          if (verdictLabelEl) {
            verdictLabelEl.textContent = verdict.label;
          }
          if (gaugeSvgEl) {
            gaugeSvgEl.setAttribute('aria-label', 'Launch Readiness Score ' + score + ' out of 100: ' + verdict.label);
          }

          var counts = computeSeverityCounts(state.findings);
          if (counts.all > 0) {
            renderSeverityBar('findings', counts);
          } else {
            renderSeverityBar('safe', counts);
          }

          if (heroMetaEl) {
            heroMetaEl.textContent = incompleteNote
              ? count + ' ' + fileNoun + ' \u00b7 ' + incompleteNote + ' \u00b7 ' + duration + 'ms \u00b7 0 bytes sent'
              : count + ' ' + fileNoun + ' \u00b7 ' + duration + 'ms \u00b7 0 bytes sent';
          }
          return;
        }

        renderSeverityBar('idle', { all: 0, critical: 0, high: 0, medium: 0 });

        if (state.status === 'error') {
          setToneClass(heroCardEl, 'critical');
          if (gaugeProgressEl) {
            gaugeProgressEl.setAttribute('stroke-dashoffset', GAUGE_ARC_LEN.toFixed(3));
            gaugeProgressEl.setAttribute('stroke-opacity', '0');
          }
          if (gaugeScoreEl) {
            gaugeScoreEl.textContent = '!';
          }
          if (verdictLabelEl) {
            verdictLabelEl.textContent = 'SCAN ERROR';
          }
          if (gaugeSvgEl) {
            gaugeSvgEl.setAttribute('aria-label', 'Workspace scan failed');
          }
          if (heroMetaEl) {
            heroMetaEl.textContent = 'Fix the issue below and rescan.';
          }
          return;
        }

        setToneClass(heroCardEl, 'neutral');
        if (gaugeProgressEl) {
          gaugeProgressEl.setAttribute('stroke-dashoffset', GAUGE_ARC_LEN.toFixed(3));
          gaugeProgressEl.setAttribute('stroke-opacity', '0');
        }
        if (gaugeScoreEl) {
          gaugeScoreEl.textContent = '--';
        }
        if (verdictLabelEl) {
          verdictLabelEl.textContent = isScanning ? 'SCANNING' : 'READY TO SCAN';
        }
        if (gaugeSvgEl) {
          gaugeSvgEl.setAttribute(
            'aria-label',
            isScanning ? 'Scanning workspace locally' : 'Launch Readiness Score not scanned yet'
          );
        }
        if (heroMetaEl) {
          heroMetaEl.textContent = isScanning
            ? 'Scanning locally \u00b7 0 bytes sent'
            : 'Run a local scan \u00b7 0 bytes sent';
        }
      }

      function renderQuickActionButton(btn, labelText, showProBadge, useLockIcon) {
        if (!btn) {
          return;
        }
        btn.replaceChildren();
        appendText(btn, labelText);
        if (showProBadge) {
          var badge = document.createElement('span');
          badge.className = 'pro-inline-lock';
          badge.textContent = useLockIcon ? '\ud83d\udd12 PRO' : 'PRO';
          btn.appendChild(badge);
        }
      }

      function renderHeaderPlan(state) {
        if (!licenseBtnEl) {
          return;
        }
        var isPro = state.plan === 'pro';
        licenseBtnEl.classList.toggle('is-pro', isPro);
        if (isPro) {
          licenseBtnEl.textContent = 'PRO';
          licenseBtnEl.setAttribute('data-action', 'manage-license');
          licenseBtnEl.title = state.licenseKeyMasked
            ? 'ShipSafe Pro (' + state.licenseKeyMasked + ') \u2014 Click to manage'
            : 'ShipSafe Pro Active \u2014 Click to manage';
        } else {
          licenseBtnEl.textContent = 'Activate Key';
          licenseBtnEl.setAttribute('data-action', 'activate-license');
          licenseBtnEl.title = 'Activate ShipSafe Pro License Key';
        }
      }

      function renderControls(state) {
        var hasFindings = state.findings.length > 0;
        var isReady = state.status === 'ready';
        var isPro = state.plan === 'pro';

        if (quickActionsEl) {
          quickActionsEl.hidden = !(hasFindings || isReady);
        }
        if (copyAllBtnEl) {
          copyAllBtnEl.hidden = !hasFindings;
          if (copyAllUntil > Date.now() && isPro) {
            copyAllBtnEl.textContent = '\u2713 Copied Prompt';
            copyAllBtnEl.classList.add('is-copied');
          } else {
            copyAllBtnEl.classList.remove('is-copied');
            renderQuickActionButton(copyAllBtnEl, '\u2726 Copy All AI Fixes', !isPro, true);
          }
        }
        if (exportReportBtnEl) {
          exportReportBtnEl.hidden = !hasFindings;
          renderQuickActionButton(exportReportBtnEl, 'Export .md', !isPro, true);
        }
        if (precommitBtnEl) {
          precommitBtnEl.hidden = !(hasFindings || isReady);
          renderQuickActionButton(precommitBtnEl, 'Git Guard', !isPro, false);
        }
        if (controlsSectionEl) {
          controlsSectionEl.hidden = !hasFindings;
        }
        if (!hasFindings) {
          return;
        }

        if (filterBarEl) {
          var counts = computeSeverityCounts(state.findings);
          var labels = {
            all: 'All ' + counts.all,
            critical: 'Crit ' + counts.critical,
            high: 'High ' + counts.high,
            medium: 'Med ' + counts.medium,
          };

          var filterBtns = filterBarEl.querySelectorAll('button[data-filter]');
          for (var i = 0; i < filterBtns.length; i++) {
            var btn = filterBtns[i];
            var filterKey = btn.getAttribute('data-filter');
            var isSelected = filterKey === activeFilter;
            btn.setAttribute('aria-pressed', isSelected ? 'true' : 'false');
            btn.classList.toggle('is-active', isSelected);
            var labelEl = btn.querySelector('.filter-label');
            if (labelEl && filterKey && Object.prototype.hasOwnProperty.call(labels, filterKey)) {
              labelEl.textContent = labels[filterKey];
            }
          }
        }

        if (viewToggleEl) {
          var viewBtns = viewToggleEl.querySelectorAll('button[data-view]');
          for (var j = 0; j < viewBtns.length; j++) {
            var vBtn = viewBtns[j];
            var viewKey = vBtn.getAttribute('data-view');
            var isViewActive = viewKey === activeView;
            vBtn.setAttribute('aria-pressed', isViewActive ? 'true' : 'false');
            vBtn.classList.toggle('is-active', isViewActive);
          }
        }
      }

      function shortSeverityLabel(sev) {
        if (sev === 'critical') {
          return 'CRIT';
        }
        if (sev === 'high') {
          return 'HIGH';
        }
        return 'MED';
      }

      function createFindingCard(item) {
        var sev = item.severity === 'critical' || item.severity === 'high' ? item.severity : 'medium';
        var findingId = typeof item.id === 'string' ? item.id : String(item.id || '');
        var isLocked = item.locked === true;

        if (isLocked) {
          var lockedCard = document.createElement('article');
          lockedCard.className = 'finding-card sev-' + sev + ' is-locked';
          lockedCard.setAttribute('data-finding-id', findingId);
          lockedCard.setAttribute('data-action', 'upgrade-pro');

          var lockedMetaRow = document.createElement('div');
          lockedMetaRow.className = 'card-meta-locked';

          var lockedMetaLeft = document.createElement('span');
          lockedMetaLeft.className = 'finding-meta-left';

          var lockedSevTag = document.createElement('span');
          lockedSevTag.className = 'severity-tag sev-' + sev;

          var lockedSevDot = document.createElement('span');
          lockedSevDot.className = 'sev-dot';
          lockedSevDot.setAttribute('aria-hidden', 'true');

          var lockedSevText = document.createElement('span');
          lockedSevText.textContent = shortSeverityLabel(sev);

          lockedSevTag.appendChild(lockedSevDot);
          lockedSevTag.appendChild(lockedSevText);

          var lockedRuleIdEl = document.createElement('span');
          lockedRuleIdEl.className = 'rule-id';
          lockedRuleIdEl.textContent = item.ruleId || 'RULE';

          var lockedProBadge = document.createElement('span');
          lockedProBadge.className = 'tier-pro';
          lockedProBadge.textContent = 'PRO';

          lockedMetaLeft.appendChild(lockedSevTag);
          lockedMetaLeft.appendChild(lockedRuleIdEl);
          lockedMetaLeft.appendChild(lockedProBadge);
          lockedMetaRow.appendChild(lockedMetaLeft);
          lockedCard.appendChild(lockedMetaRow);

          var lockedTitleRow = document.createElement('div');
          lockedTitleRow.className = 'finding-title-row';

          var lockedTitleEl = document.createElement('h3');
          lockedTitleEl.className = 'finding-title';
          lockedTitleEl.textContent = item.title || 'Pro security finding';

          lockedTitleRow.appendChild(lockedTitleEl);
          lockedCard.appendChild(lockedTitleRow);

          var lockedBar = document.createElement('div');
          lockedBar.className = 'locked-bar';

          var lockedCopy = document.createElement('span');
          lockedCopy.className = 'locked-copy';
          lockedCopy.textContent = '\ud83d\udd12 Pro rule \u2014 Unlock to inspect location & copy AI fix prompt';

          var unlockBtn = document.createElement('button');
          unlockBtn.type = 'button';
          unlockBtn.className = 'btn-ghost btn-unlock-pro';
          unlockBtn.setAttribute('data-action', 'upgrade-pro');
          unlockBtn.setAttribute('data-finding-id', findingId);
          unlockBtn.textContent = 'Unlock Pro';

          lockedBar.appendChild(lockedCopy);
          lockedBar.appendChild(unlockBtn);
          lockedCard.appendChild(lockedBar);

          return lockedCard;
        }

        var isExpanded = expandedFindingIds.has(findingId);

        var card = document.createElement('article');
        card.className = 'finding-card sev-' + sev + (isExpanded ? ' is-expanded' : '');
        card.setAttribute('data-finding-id', findingId);

        /* Row 1: Meta row (toggle) */
        var metaBtn = document.createElement('button');
        metaBtn.type = 'button';
        metaBtn.className = 'card-meta-toggle';
        metaBtn.setAttribute('data-action', 'toggle-finding');
        metaBtn.setAttribute('data-finding-id', findingId);
        metaBtn.setAttribute('aria-expanded', isExpanded ? 'true' : 'false');

        var metaLeft = document.createElement('span');
        metaLeft.className = 'finding-meta-left';

        var sevTag = document.createElement('span');
        sevTag.className = 'severity-tag sev-' + sev;

        var sevDot = document.createElement('span');
        sevDot.className = 'sev-dot';
        sevDot.setAttribute('aria-hidden', 'true');

        var sevText = document.createElement('span');
        sevText.textContent = shortSeverityLabel(sev);

        sevTag.appendChild(sevDot);
        sevTag.appendChild(sevText);

        var ruleIdEl = document.createElement('span');
        ruleIdEl.className = 'rule-id';
        ruleIdEl.textContent = item.ruleId || 'RULE';

        metaLeft.appendChild(sevTag);
        metaLeft.appendChild(ruleIdEl);

        if (item.tier === 'pro') {
          var proBadge = document.createElement('span');
          proBadge.className = 'tier-pro';
          proBadge.textContent = 'PRO';
          metaLeft.appendChild(proBadge);
        }

        var chevronEl = document.createElement('span');
        chevronEl.className = 'expand-chevron';
        chevronEl.setAttribute('aria-hidden', 'true');
        chevronEl.textContent = '\u25b8';

        metaBtn.appendChild(metaLeft);
        metaBtn.appendChild(chevronEl);
        card.appendChild(metaBtn);

        /* Row 2: Title + Inline Copy Fix */
        var titleRow = document.createElement('div');
        titleRow.className = 'finding-title-row';

        var titleBtn = document.createElement('button');
        titleBtn.type = 'button';
        titleBtn.className = 'finding-title-btn';
        titleBtn.setAttribute('data-action', 'toggle-finding');
        titleBtn.setAttribute('data-finding-id', findingId);
        titleBtn.setAttribute('aria-expanded', isExpanded ? 'true' : 'false');

        var titleEl = document.createElement('h3');
        titleEl.className = 'finding-title';
        titleEl.textContent = item.title || 'Security finding';
        titleBtn.appendChild(titleEl);

        var fixBtn = document.createElement('button');
        fixBtn.type = 'button';
        fixBtn.className = 'btn-ghost btn-copy-fix';
        fixBtn.setAttribute('data-action', 'copy-fix');
        fixBtn.setAttribute('data-finding-id', findingId);

        var isCopied = (singleCopiedUntil.get(findingId) || 0) > Date.now();
        fixBtn.classList.toggle('is-copied', isCopied);
        fixBtn.textContent = isCopied ? '\u2713 Copied' : '\u2726 Copy Fix';

        fixButtonsByFindingId.set(findingId, fixBtn);
        titleRow.appendChild(titleBtn);
        titleRow.appendChild(fixBtn);
        card.appendChild(titleRow);

        /* Row 3: File Path + Single-Line Code Strip */
        var locRow = document.createElement('div');
        locRow.className = 'finding-loc-row';

        var lineNumber = Number.isFinite(item.line) ? Math.max(1, Math.floor(item.line)) : 1;
        var pathParts = splitRelativePath(item.relativePath || item.filePath);
        var fullLocation = (item.relativePath || item.filePath || 'file') + ':' + lineNumber;

        var fileBtn = document.createElement('button');
        fileBtn.type = 'button';
        fileBtn.className = 'file-link';
        fileBtn.setAttribute('data-action', 'open-finding');
        fileBtn.setAttribute('data-finding-id', findingId);
        fileBtn.title = fullLocation;
        fileBtn.setAttribute('aria-label', 'Open ' + (item.relativePath || item.filePath || 'file') + ' at line ' + lineNumber);

        fileBtn.appendChild(createFileIconSvg());

        if (pathParts.dir) {
          var dirSpan = document.createElement('span');
          dirSpan.className = 'file-path-dir';
          dirSpan.textContent = pathParts.dir;
          fileBtn.appendChild(dirSpan);
        }

        var nameSpan = document.createElement('span');
        nameSpan.className = 'file-path-name';
        nameSpan.textContent = pathParts.name;
        fileBtn.appendChild(nameSpan);

        var lineSpan = document.createElement('span');
        lineSpan.className = 'file-path-line';
        lineSpan.textContent = ':' + lineNumber;
        fileBtn.appendChild(lineSpan);

        locRow.appendChild(fileBtn);

        var rawSnippet = typeof item.snippet === 'string' ? item.snippet : '';
        var trimmedSnippet = rawSnippet.trim();
        var stripEl = document.createElement('pre');
        stripEl.className = trimmedSnippet.length > 0 ? 'code-strip' : 'code-strip is-empty';
        var stripCodeEl = document.createElement('code');
        if (trimmedSnippet.length > 0) {
          renderSnippetWithRedactedPills(stripCodeEl, trimmedSnippet.replace(/\s+/g, ' '));
        } else {
          stripCodeEl.textContent = '(empty line)';
        }
        stripEl.appendChild(stripCodeEl);
        locRow.appendChild(stripEl);
        card.appendChild(locRow);

        /* Expanded Drawer */
        var drawerEl = document.createElement('div');
        drawerEl.className = 'finding-drawer';
        drawerEl.hidden = !isExpanded;

        if (item.message && item.message !== item.title) {
          var messageEl = document.createElement('p');
          messageEl.className = 'finding-message';
          renderTextWithInlineCode(messageEl, item.message);
          drawerEl.appendChild(messageEl);
        }

        if (item.explanation) {
          var explanationEl = document.createElement('p');
          explanationEl.className = 'finding-explanation';
          renderTextWithInlineCode(explanationEl, item.explanation);
          drawerEl.appendChild(explanationEl);
        }

        var fullPreEl = document.createElement('pre');
        fullPreEl.className = trimmedSnippet.length > 0 ? 'code-full' : 'code-full is-empty';
        var fullCodeEl = document.createElement('code');
        if (trimmedSnippet.length > 0) {
          renderSnippetWithRedactedPills(fullCodeEl, rawSnippet);
        } else {
          fullCodeEl.textContent = '(empty line)';
        }
        fullPreEl.appendChild(fullCodeEl);
        drawerEl.appendChild(fullPreEl);

        var drawerActionsEl = document.createElement('div');
        drawerActionsEl.className = 'drawer-actions';
        var openEditorBtn = document.createElement('button');
        openEditorBtn.type = 'button';
        openEditorBtn.className = 'btn-ghost btn-open-editor';
        openEditorBtn.setAttribute('data-action', 'open-finding');
        openEditorBtn.setAttribute('data-finding-id', findingId);
        openEditorBtn.textContent = 'Open in Editor';
        drawerActionsEl.appendChild(openEditorBtn);
        drawerEl.appendChild(drawerActionsEl);

        card.appendChild(drawerEl);
        return card;
      }

      function renderGroupedFindings(filtered) {
        var fragment = document.createDocumentFragment();
        var groupOrder = [];
        var groupsByKey = new Map();

        for (var i = 0; i < filtered.length; i++) {
          var item = filtered[i];
          var groupKey = item.locked === true
            ? 'Pro Rules (Locked)'
            : (item.relativePath || item.filePath || 'unknown');
          if (!groupsByKey.has(groupKey)) {
            groupsByKey.set(groupKey, []);
            groupOrder.push(groupKey);
          }
          groupsByKey.get(groupKey).push(item);
        }

        for (var g = 0; g < groupOrder.length; g++) {
          var key = groupOrder[g];
          var groupItems = groupsByKey.get(key);
          var isGroupCollapsed = collapsedGroupKeys.has(key);

          var groupSection = document.createElement('div');
          groupSection.className = 'file-group' + (isGroupCollapsed ? '' : ' is-expanded');

          var headerBtn = document.createElement('button');
          headerBtn.type = 'button';
          headerBtn.className = 'file-group-header';
          headerBtn.setAttribute('data-action', 'toggle-group');
          headerBtn.setAttribute('data-group-key', key);
          headerBtn.setAttribute('aria-expanded', isGroupCollapsed ? 'false' : 'true');

          var chevron = document.createElement('span');
          chevron.className = 'expand-chevron';
          chevron.setAttribute('aria-hidden', 'true');
          chevron.textContent = '\u25b8';

          var pathSpan = document.createElement('span');
          pathSpan.className = 'file-group-path';
          pathSpan.textContent = key;

          var countSpan = document.createElement('span');
          countSpan.className = 'file-group-count';
          countSpan.textContent = '(' + groupItems.length + ')';

          headerBtn.appendChild(chevron);
          headerBtn.appendChild(createFileIconSvg());
          headerBtn.appendChild(pathSpan);
          headerBtn.appendChild(countSpan);
          groupSection.appendChild(headerBtn);

          var itemsWrap = document.createElement('div');
          itemsWrap.className = 'file-group-items';
          itemsWrap.hidden = isGroupCollapsed;

          for (var k = 0; k < groupItems.length; k++) {
            itemsWrap.appendChild(createFindingCard(groupItems[k]));
          }

          groupSection.appendChild(itemsWrap);
          fragment.appendChild(groupSection);
        }

        return fragment;
      }

      function renderBody(state) {
        var status = state.status;
        var findings = state.findings;
        var hasFindings = findings.length > 0;
        var isScanning = status === 'scanning';

        if (errorBannerEl && errorMessageEl) {
          var isError = status === 'error';
          errorBannerEl.hidden = !isError;
          errorMessageEl.textContent = isError
            ? state.errorMessage || 'Unable to scan workspace locally.'
            : '';
        }

        if (scanningStripEl) {
          scanningStripEl.hidden = !(isScanning && hasFindings);
        }

        if (emptyIdleEl) {
          emptyIdleEl.hidden = !(status === 'idle');
        }

        if (emptyScanningEl) {
          emptyScanningEl.hidden = !(isScanning && !hasFindings);
        }

        if (emptySafeEl) {
          emptySafeEl.hidden = !(status === 'ready' && !hasFindings);
          if (status === 'ready' && !hasFindings) {
            var scannedCount = Number.isFinite(state.filesScanned) ? state.filesScanned : 0;
            var incompleteCopyNote = getIncompleteCoverageNote(state);
            if (scannedCount <= 0) {
              if (emptySafeTitleEl) {
                emptySafeTitleEl.textContent = 'Not assessed \u2014 0 eligible files scanned';
              }
              if (emptySafeCopyEl) {
                emptySafeCopyEl.textContent = incompleteCopyNote
                  ? incompleteCopyNote + ' \u00b7 review >500 KB limit or .gitignore'
                  : 'No eligible source or config files found in scanned scope';
              }
            } else if (incompleteCopyNote) {
              if (emptySafeTitleEl) {
                emptySafeTitleEl.textContent = '0 issues found (incomplete coverage)';
              }
              if (emptySafeCopyEl) {
                emptySafeCopyEl.textContent = incompleteCopyNote + ' \u00b7 0 bytes sent';
              }
            } else {
              if (emptySafeTitleEl) {
                emptySafeTitleEl.textContent = 'All clear \u2014 Ready to ship';
              }
              if (emptySafeCopyEl) {
                emptySafeCopyEl.textContent = '100% local scan \u00b7 0 issues detected';
              }
            }
          }
        }

        if (!hasFindings) {
          if (findingsSectionEl) {
            findingsSectionEl.hidden = true;
          }
          if (filterEmptyStateEl) {
            filterEmptyStateEl.hidden = true;
          }
          if (findingsListEl) {
            findingsListEl.replaceChildren();
          }
          fixButtonsByFindingId.clear();
          return;
        }

        var filtered = [];
        for (var i = 0; i < findings.length; i++) {
          if (activeFilter === 'all' || findings[i].severity === activeFilter) {
            filtered.push(findings[i]);
          }
        }

        if (filtered.length === 0) {
          if (findingsSectionEl) {
            findingsSectionEl.hidden = true;
          }
          if (findingsListEl) {
            findingsListEl.replaceChildren();
          }
          fixButtonsByFindingId.clear();
          if (filterEmptyStateEl && filterEmptyTitleEl) {
            filterEmptyTitleEl.textContent = 'No ' + activeFilter + ' findings';
            filterEmptyStateEl.hidden = false;
          }
          return;
        }

        if (filterEmptyStateEl) {
          filterEmptyStateEl.hidden = true;
        }

        if (findingsListEl) {
          fixButtonsByFindingId.clear();
          if (activeView === 'by-file') {
            findingsListEl.replaceChildren(renderGroupedFindings(filtered));
          } else {
            var fragment = document.createDocumentFragment();
            for (var j = 0; j < filtered.length; j++) {
              fragment.appendChild(createFindingCard(filtered[j]));
            }
            findingsListEl.replaceChildren(fragment);
          }
        }

        if (findingsSectionEl) {
          findingsSectionEl.hidden = false;
        }
      }

      function renderAll() {
        renderHeaderPlan(currentState);
        renderHero(currentState);
        renderControls(currentState);
        renderBody(currentState);
      }

      function markSingleCopied(findingId) {
        if (!findingId) {
          return;
        }
        singleCopiedUntil.set(findingId, Date.now() + COPIED_RESET_MS);
        var existingTimer = singleCopiedTimers.get(findingId);
        if (existingTimer) {
          clearTimeout(existingTimer);
        }

        var btn = fixButtonsByFindingId.get(findingId);
        if (btn) {
          btn.textContent = '\u2713 Copied';
          btn.classList.add('is-copied');
        }

        var timer = setTimeout(function () {
          singleCopiedTimers.delete(findingId);
          singleCopiedUntil.delete(findingId);
          var targetBtn = fixButtonsByFindingId.get(findingId);
          if (targetBtn) {
            targetBtn.textContent = '\u2726 Copy Fix';
            targetBtn.classList.remove('is-copied');
          }
        }, COPIED_RESET_MS);

        singleCopiedTimers.set(findingId, timer);
        announceStatus('Copied AI fix prompt to clipboard.');
      }

      function markAllCopied() {
        copyAllUntil = Date.now() + COPIED_RESET_MS;
        if (copyAllTimer) {
          clearTimeout(copyAllTimer);
        }

        if (copyAllBtnEl) {
          copyAllBtnEl.textContent = '\u2713 Copied Prompt';
          copyAllBtnEl.classList.add('is-copied');
        }

        copyAllTimer = setTimeout(function () {
          copyAllTimer = null;
          copyAllUntil = 0;
          if (copyAllBtnEl) {
            copyAllBtnEl.classList.remove('is-copied');
            renderQuickActionButton(copyAllBtnEl, '\u2726 Copy All AI Fixes', currentState.plan !== 'pro', true);
          }
        }, COPIED_RESET_MS);

        announceStatus('Copied all AI fix prompts to clipboard.');
      }

      function normalizeState(payload) {
        var rawFindings = Array.isArray(payload.findings)
          ? payload.findings.filter(function (entry) {
              return Boolean(entry && typeof entry === 'object');
            })
          : [];
        var rawScore = payload.score && typeof payload.score === 'object' ? payload.score : {};
        return {
          status:
            payload.status === 'scanning' ||
            payload.status === 'ready' ||
            payload.status === 'error'
              ? payload.status
              : 'idle',
          plan: payload.plan === 'pro' ? 'pro' : 'free',
          licenseKeyMasked: typeof payload.licenseKeyMasked === 'string' ? payload.licenseKeyMasked : undefined,
          errorMessage: typeof payload.errorMessage === 'string' ? payload.errorMessage : undefined,
          workspaceName: typeof payload.workspaceName === 'string' ? payload.workspaceName : undefined,
          filesScanned: typeof payload.filesScanned === 'number' ? payload.filesScanned : 0,
          filesSkipped: typeof payload.filesSkipped === 'number' ? payload.filesSkipped : 0,
          skipReasons:
            payload.skipReasons && typeof payload.skipReasons === 'object'
              ? payload.skipReasons
              : {},
          durationMs: typeof payload.durationMs === 'number' ? payload.durationMs : 0,
          scannedAt: typeof payload.scannedAt === 'string' ? payload.scannedAt : undefined,
          score: {
            score: typeof rawScore.score === 'number' ? rawScore.score : 100,
            criticalCount: typeof rawScore.criticalCount === 'number' ? rawScore.criticalCount : 0,
            highCount: typeof rawScore.highCount === 'number' ? rawScore.highCount : 0,
            mediumCount: typeof rawScore.mediumCount === 'number' ? rawScore.mediumCount : 0,
            totalFindings: typeof rawScore.totalFindings === 'number' ? rawScore.totalFindings : rawFindings.length,
            penaltyPoints: typeof rawScore.penaltyPoints === 'number' ? rawScore.penaltyPoints : 0,
          },
          findings: rawFindings,
        };
      }

      function applyFilter(nextFilter) {
        if (!isValidFilter(nextFilter) || nextFilter === activeFilter) {
          return;
        }
        activeFilter = nextFilter;
        persistUiState();
        renderControls(currentState);
        renderBody(currentState);
        announceStatus('Showing ' + (activeFilter === 'all' ? 'all' : activeFilter) + ' findings.');
      }

      function applyView(nextView) {
        if (!isValidView(nextView) || nextView === activeView) {
          return;
        }
        activeView = nextView;
        persistUiState();
        renderControls(currentState);
        renderBody(currentState);
        announceStatus(activeView === 'by-file' ? 'Grouped findings by file.' : 'Showing flat findings list.');
      }

      function toggleFindingExpanded(findingId, buttonEl) {
        var card = buttonEl ? buttonEl.closest('.finding-card') : null;
        var nextExpanded = !expandedFindingIds.has(findingId);
        if (nextExpanded) {
          expandedFindingIds.add(findingId);
        } else {
          expandedFindingIds.delete(findingId);
        }

        if (card) {
          card.classList.toggle('is-expanded', nextExpanded);
          var toggleBtns = card.querySelectorAll('button[data-action="toggle-finding"]');
          for (var i = 0; i < toggleBtns.length; i++) {
            toggleBtns[i].setAttribute('aria-expanded', nextExpanded ? 'true' : 'false');
          }
          var drawer = card.querySelector('.finding-drawer');
          if (drawer) {
            drawer.hidden = !nextExpanded;
          }
        }
      }

      function toggleGroupExpanded(groupKey, headerBtn) {
        var groupEl = headerBtn ? headerBtn.closest('.file-group') : null;
        var nextCollapsed = !collapsedGroupKeys.has(groupKey);
        if (nextCollapsed) {
          collapsedGroupKeys.add(groupKey);
        } else {
          collapsedGroupKeys.delete(groupKey);
        }

        if (headerBtn) {
          headerBtn.setAttribute('aria-expanded', nextCollapsed ? 'false' : 'true');
        }
        if (groupEl) {
          groupEl.classList.toggle('is-expanded', !nextCollapsed);
          var itemsWrap = groupEl.querySelector('.file-group-items');
          if (itemsWrap) {
            itemsWrap.hidden = nextCollapsed;
          }
        }
      }

      function closestButton(eventTarget, selector) {
        var el = eventTarget && typeof eventTarget.closest === 'function'
          ? eventTarget
          : eventTarget && eventTarget.parentElement && typeof eventTarget.parentElement.closest === 'function'
            ? eventTarget.parentElement
            : null;
        return el ? el.closest(selector) : null;
      }

      if (licenseBtnEl) {
        licenseBtnEl.addEventListener('click', function () {
          if (vscode) {
            vscode.postMessage({
              type: currentState.plan === 'pro' ? 'deactivateLicense' : 'activateLicense',
            });
          }
        });
      }

      if (scanBtnEl) {
        scanBtnEl.addEventListener('click', function () {
          if (scanBtnEl.disabled) {
            return;
          }
          if (vscode) {
            vscode.postMessage({ type: 'scanWorkspace' });
          }
          announceStatus('Starting local workspace scan.');
        });
      }

      if (filterBarEl) {
        filterBarEl.addEventListener('click', function (event) {
          var button = closestButton(event.target, 'button[data-filter]');
          if (!button) {
            return;
          }
          var nextFilter = button.getAttribute('data-filter');
          if (nextFilter) {
            applyFilter(nextFilter);
          }
        });
      }

      if (viewToggleEl) {
        viewToggleEl.addEventListener('click', function (event) {
          var button = closestButton(event.target, 'button[data-view]');
          if (!button) {
            return;
          }
          var nextView = button.getAttribute('data-view');
          if (nextView) {
            applyView(nextView);
          }
        });
      }

      if (resetFilterBtnEl) {
        resetFilterBtnEl.addEventListener('click', function () {
          applyFilter('all');
        });
      }

      if (copyAllBtnEl) {
        copyAllBtnEl.addEventListener('click', function () {
          if (vscode) {
            vscode.postMessage({ type: 'copyAllFixPrompts' });
          }
        });
      }

      if (exportReportBtnEl) {
        exportReportBtnEl.addEventListener('click', function () {
          if (vscode) {
            vscode.postMessage({ type: 'exportReport' });
          }
          announceStatus('Exporting ShipSafe security report.');
        });
      }

      if (precommitBtnEl) {
        precommitBtnEl.addEventListener('click', function () {
          if (vscode) {
            vscode.postMessage({ type: 'installPreCommitHook' });
          }
        });
      }

      if (findingsListEl) {
        findingsListEl.addEventListener('click', function (event) {
          var button = closestButton(event.target, 'button[data-action]');
          if (!button) {
            var lockedCard = closestButton(event.target, '.finding-card.is-locked');
            if (lockedCard && vscode) {
              vscode.postMessage({ type: 'upgradeToPro' });
            }
            return;
          }
          var action = button.getAttribute('data-action');

          if (action === 'toggle-group') {
            var groupKey = button.getAttribute('data-group-key');
            if (groupKey) {
              toggleGroupExpanded(groupKey, button);
            }
            return;
          }

          if (action === 'upgrade-pro') {
            if (event && typeof event.stopPropagation === 'function') {
              event.stopPropagation();
            }
            if (vscode) {
              vscode.postMessage({ type: 'upgradeToPro' });
            }
            return;
          }

          var findingId = button.getAttribute('data-finding-id');
          if (!findingId) {
            return;
          }

          if (action === 'toggle-finding') {
            toggleFindingExpanded(findingId, button);
            return;
          }

          if (event && typeof event.stopPropagation === 'function') {
            event.stopPropagation();
          }

          var item = findingsById.get(findingId);
          if (!item || item.locked === true) {
            return;
          }

          if (action === 'open-finding') {
            if (vscode) {
              vscode.postMessage({
                type: 'openFinding',
                findingId: item.id,
                filePath: item.filePath,
                line: item.line,
                column: item.column,
                endLine: item.endLine,
                endColumn: item.endColumn,
              });
            }
            return;
          }

          if (action === 'copy-fix') {
            if (vscode) {
              vscode.postMessage({
                type: 'copyFixPrompt',
                findingId: item.id,
              });
            }
            markSingleCopied(item.id);
          }
        });
      }

      window.addEventListener('message', function (event) {
        var msg = event.data;
        if (!msg || typeof msg !== 'object') {
          return;
        }

        if (msg.type === 'state' && msg.payload && typeof msg.payload === 'object') {
          var prevStatus = currentState.status;
          currentState = normalizeState(msg.payload);
          findingsById.clear();
          for (var i = 0; i < currentState.findings.length; i++) {
            var itemEntry = currentState.findings[i];
            var itemKey = typeof itemEntry.id === 'string' ? itemEntry.id : String(itemEntry.id || '');
            findingsById.set(itemKey, itemEntry);
          }
          renderAll();

          if (currentState.status === 'ready' && prevStatus !== 'ready') {
            var count = currentState.findings.length;
            announceStatus(
              'Scan complete. Launch Readiness Score ' +
                currentState.score.score +
                ' out of 100. ' +
                count +
                (count === 1 ? ' finding.' : ' findings.')
            );
          } else if (currentState.status === 'error' && prevStatus !== 'error') {
            announceStatus('Scan failed: ' + (currentState.errorMessage || 'Unknown error.'));
          }
          return;
        }

        if (msg.type === 'copied') {
          if (msg.scope === 'all') {
            markAllCopied();
          } else if (msg.scope === 'single' && typeof msg.findingId === 'string') {
            markSingleCopied(msg.findingId);
          }
        }
      });

      function boot() {
        renderAll();
        if (vscode) {
          vscode.postMessage({ type: 'ready' });
        }
      }

      if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', boot);
      } else {
        boot();
      }
    })();
`;

/**
 * Build the complete, CSP-locked HTML document for the ShipSafe sidebar Webview.
 */
export function buildSidebarWebviewHtml(
  webview: Pick<vscode.Webview, 'cspSource'>,
  nonce: string
): string {
  const safeNonce = escapeHtml(nonce);
  const csp = buildSidebarCsp(webview.cspSource, nonce);

  return `<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8" /><meta name="viewport" content="width=device-width, initial-scale=1.0" /><meta http-equiv="Content-Security-Policy" content="${csp}" /><title>ShipSafe Security Scanner</title><style nonce="${safeNonce}">${SIDEBAR_STYLE}</style></head><body>${SIDEBAR_BODY}<script nonce="${safeNonce}">${SIDEBAR_SCRIPT}</script></body></html>`;
}
