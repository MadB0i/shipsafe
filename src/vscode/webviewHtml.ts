import * as crypto from 'node:crypto';
import type * as vscode from 'vscode';
import type { LaunchVerdict } from './sidebarTypes';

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
 * Map a 0–100 Launch Readiness Score to its Launch Verdict label and semantic tone.
 */
export function getScoreVerdict(score: number): LaunchVerdict {
  const normalized = Number.isFinite(score) ? Math.max(0, Math.min(100, score)) : 0;

  if (normalized >= 100) {
    return { label: 'READY TO SHIP', tone: 'safe' };
  }
  if (normalized >= 80) {
    return { label: 'ALMOST READY', tone: 'medium' };
  }
  if (normalized >= 50) {
    return { label: 'FIX BEFORE LAUNCH', tone: 'high' };
  }
  return { label: 'DO NOT SHIP', tone: 'critical' };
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
      /* Theme Integration */
      --bg-sidebar: var(--vscode-sideBar-background, #14161a);
      --bg-surface: var(--vscode-editor-background, #191c22);
      --bg-elevated: color-mix(in srgb, var(--bg-surface) 88%, var(--vscode-editor-foreground, #e6edf3) 12%);
      --bg-code: color-mix(in srgb, var(--bg-surface) 90%, #000000 10%);
      --ink-primary: var(--vscode-editor-foreground, #e6edf3);
      --ink-muted: var(--vscode-descriptionForeground, #8b949e);
      --border-subtle: var(--vscode-panel-border, rgba(255, 255, 255, 0.12));
      --focus-ring: var(--vscode-focusBorder, #3b82f6);
      --link-fg: var(--vscode-textLink-foreground, #60a5fa);

      /* VS Code Controls */
      --btn-primary-bg: var(--vscode-button-background, #2563eb);
      --btn-primary-fg: var(--vscode-button-foreground, #ffffff);
      --btn-primary-hover: var(--vscode-button-hoverBackground, #1d4ed8);
      --btn-secondary-bg: var(--vscode-button-secondaryBackground, rgba(255, 255, 255, 0.08));
      --btn-secondary-fg: var(--vscode-button-secondaryForeground, #e6edf3);
      --btn-secondary-hover: var(--vscode-button-secondaryHoverBackground, rgba(255, 255, 255, 0.14));

      /* Semantic Accents */
      --accent-critical: #ef4444;
      --accent-high: #f59e0b;
      --accent-medium: #3b82f6;
      --accent-safe: #22c55e;

      /* Active Tone */
      --tone-color: var(--ink-muted);
      --tone-ink: var(--ink-primary);
      --tone-tint: color-mix(in srgb, var(--tone-color) 14%, transparent);
      --tone-border: color-mix(in srgb, var(--tone-color) 38%, transparent);

      /* Typography */
      --font-ui: var(--vscode-font-family, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif);
      --font-mono: var(--vscode-editor-font-family, ui-monospace, SFMono-Regular, Menlo, Consolas, monospace);
      --text-xs: 11px;
      --text-sm: 12px;
      --text-base: 13px;
      --text-lg: 14px;
      --text-score: 24px;

      /* Spacing Scale */
      --space-1: 4px;
      --space-2: 8px;
      --space-3: 12px;
      --space-4: 16px;
      --space-5: 20px;

      /* Radius & Elevation */
      --radius-card: 6px;
      --radius-pill: 999px;

      /* Motion */
      --dur-fast: 140ms;
      --dur-gauge: 420ms;
      --ease-out: cubic-bezier(0.16, 1, 0.3, 1);
    }

    body.vscode-light {
      --bg-code: color-mix(in srgb, var(--bg-surface) 94%, #000000 6%);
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
      line-height: 1.45;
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
      padding: var(--space-3);
      display: flex;
      flex-direction: column;
      gap: var(--space-3);
    }

    /* Focus rings across all interactive controls */
    button:focus-visible {
      outline: 2px solid var(--focus-ring);
      outline-offset: 2px;
    }

    button:focus:not(:focus-visible) {
      outline: none;
    }

    /* Brand Header */
    .brand-header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: var(--space-2);
      min-width: 0;
    }

    .brand-mark {
      display: inline-flex;
      align-items: center;
      gap: var(--space-2);
      min-width: 0;
    }

    .brand-icon {
      flex-shrink: 0;
      color: var(--ink-primary);
    }

    .brand-name {
      font-size: var(--text-sm);
      font-weight: 600;
      letter-spacing: 0.02em;
      color: var(--ink-primary);
    }

    .local-pill {
      font-size: var(--text-xs);
      color: var(--ink-muted);
      background: var(--bg-surface);
      border: 1px solid var(--border-subtle);
      border-radius: var(--radius-pill);
      padding: 2px var(--space-2);
      max-width: 150px;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }

    /* Semantic Tones */
    .tone-critical,
    .sev-critical {
      --tone-color: var(--accent-critical);
      --tone-ink: color-mix(in srgb, var(--accent-critical) 82%, #ffffff);
      --tone-tint: color-mix(in srgb, var(--accent-critical) 14%, transparent);
      --tone-border: color-mix(in srgb, var(--accent-critical) 38%, transparent);
    }

    .tone-high,
    .sev-high {
      --tone-color: var(--accent-high);
      --tone-ink: color-mix(in srgb, var(--accent-high) 85%, #ffffff);
      --tone-tint: color-mix(in srgb, var(--accent-high) 14%, transparent);
      --tone-border: color-mix(in srgb, var(--accent-high) 38%, transparent);
    }

    .tone-medium,
    .sev-medium {
      --tone-color: var(--accent-medium);
      --tone-ink: color-mix(in srgb, var(--accent-medium) 84%, #ffffff);
      --tone-tint: color-mix(in srgb, var(--accent-medium) 14%, transparent);
      --tone-border: color-mix(in srgb, var(--accent-medium) 38%, transparent);
    }

    .tone-safe,
    .sev-safe {
      --tone-color: var(--accent-safe);
      --tone-ink: color-mix(in srgb, var(--accent-safe) 84%, #ffffff);
      --tone-tint: color-mix(in srgb, var(--accent-safe) 14%, transparent);
      --tone-border: color-mix(in srgb, var(--accent-safe) 38%, transparent);
    }

    .tone-neutral {
      --tone-color: var(--ink-muted);
      --tone-ink: var(--ink-muted);
      --tone-tint: color-mix(in srgb, var(--ink-muted) 12%, transparent);
      --tone-border: var(--border-subtle);
    }

    body.vscode-light .tone-critical,
    body.vscode-light .sev-critical {
      --tone-ink: color-mix(in srgb, var(--accent-critical) 78%, #000000);
    }

    body.vscode-light .tone-high,
    body.vscode-light .sev-high {
      --tone-ink: color-mix(in srgb, var(--accent-high) 70%, #000000);
    }

    body.vscode-light .tone-medium,
    body.vscode-light .sev-medium {
      --tone-ink: color-mix(in srgb, var(--accent-medium) 78%, #000000);
    }

    body.vscode-light .tone-safe,
    body.vscode-light .sev-safe {
      --tone-ink: color-mix(in srgb, var(--accent-safe) 68%, #000000);
    }

    /* 1. Top Hero: Launch Readiness Gauge */
    .hero-card {
      background: var(--bg-surface);
      border: 1px solid var(--border-subtle);
      border-radius: var(--radius-card);
      padding: var(--space-4) var(--space-3);
      display: flex;
      flex-direction: column;
      align-items: center;
      text-align: center;
      gap: var(--space-3);
      min-width: 0;
    }

    .gauge-wrap {
      position: relative;
      width: 96px;
      height: 96px;
      display: flex;
      align-items: center;
      justify-content: center;
      flex-shrink: 0;
    }

    .gauge-svg {
      width: 96px;
      height: 96px;
      transform: rotate(-90deg);
    }

    .gauge-track {
      fill: none;
      stroke: var(--border-subtle);
      stroke-width: 7;
    }

    .gauge-progress {
      fill: none;
      stroke: var(--tone-color);
      stroke-width: 7;
      stroke-linecap: round;
      transition: stroke-dashoffset var(--dur-gauge) var(--ease-out), stroke var(--dur-fast) var(--ease-out);
    }

    .gauge-center {
      position: absolute;
      inset: 0;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      line-height: 1.05;
    }

    .gauge-score {
      font-family: var(--font-ui);
      font-variant-numeric: tabular-nums;
      font-size: var(--text-score);
      font-weight: 700;
      letter-spacing: -0.03em;
      color: var(--ink-primary);
    }

    .gauge-denom {
      font-family: var(--font-mono);
      font-size: var(--text-xs);
      color: var(--ink-muted);
      margin-top: 2px;
    }

    .hero-status {
      display: flex;
      flex-direction: column;
      align-items: center;
      gap: var(--space-1);
      min-width: 0;
      width: 100%;
    }

    .verdict-pill {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      padding: 3px var(--space-2);
      border-radius: var(--radius-pill);
      background: var(--tone-tint);
      border: 1px solid var(--tone-border);
      color: var(--tone-ink);
      font-family: var(--font-mono);
      font-size: var(--text-xs);
      font-weight: 700;
      letter-spacing: 0.05em;
      max-width: 100%;
    }

    .hero-meta {
      margin: 0;
      font-size: var(--text-xs);
      color: var(--ink-muted);
      font-variant-numeric: tabular-nums;
      overflow-wrap: anywhere;
    }

    /* Buttons */
    .btn {
      appearance: none;
      border: 1px solid transparent;
      border-radius: var(--radius-card);
      font-family: var(--font-ui);
      font-size: var(--text-sm);
      font-weight: 600;
      line-height: 1.2;
      min-height: 32px;
      padding: var(--space-1) var(--space-3);
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: var(--space-2);
      transition: background-color var(--dur-fast) var(--ease-out), border-color var(--dur-fast) var(--ease-out), transform var(--dur-fast) var(--ease-out), opacity var(--dur-fast) var(--ease-out);
      min-width: 0;
    }

    .btn:active:not(:disabled) {
      transform: translateY(1px);
    }

    .btn:disabled {
      opacity: 0.72;
      cursor: not-allowed;
    }

    .btn-primary {
      background: var(--btn-primary-bg);
      color: var(--btn-primary-fg);
    }

    .btn-primary:hover:not(:disabled) {
      background: var(--btn-primary-hover);
    }

    .btn-secondary {
      background: var(--btn-secondary-bg);
      color: var(--btn-secondary-fg);
      border-color: var(--border-subtle);
    }

    .btn-secondary:hover:not(:disabled) {
      background: var(--btn-secondary-hover);
    }

    .btn-scan {
      width: 100%;
    }

    .btn-spinner {
      width: 13px;
      height: 13px;
      border-radius: var(--radius-pill);
      border: 2px solid color-mix(in srgb, var(--btn-primary-fg) 30%, transparent);
      border-top-color: var(--btn-primary-fg);
      animation: shipsafe-spin 0.8s linear infinite;
      flex-shrink: 0;
    }

    .btn.is-copied {
      background: color-mix(in srgb, var(--accent-safe) 20%, var(--bg-surface));
      color: var(--ink-primary);
      border-color: var(--accent-safe);
    }

    /* Error & Scanning Banners */
    .error-banner {
      background: color-mix(in srgb, var(--accent-critical) 12%, var(--bg-surface));
      border: 1px solid color-mix(in srgb, var(--accent-critical) 42%, transparent);
      border-radius: var(--radius-card);
      padding: var(--space-3);
      display: flex;
      flex-direction: column;
      gap: var(--space-1);
    }

    .error-title {
      font-size: var(--text-sm);
      font-weight: 700;
      color: var(--accent-critical);
    }

    .error-message {
      margin: 0;
      font-size: var(--text-sm);
      color: var(--ink-primary);
      overflow-wrap: anywhere;
    }

    .scanning-strip {
      display: flex;
      align-items: center;
      gap: var(--space-2);
      padding: var(--space-2) var(--space-3);
      background: var(--bg-surface);
      border: 1px solid var(--border-subtle);
      border-radius: var(--radius-card);
      font-size: var(--text-xs);
      color: var(--ink-muted);
    }

    .scanning-dot {
      width: 8px;
      height: 8px;
      border-radius: var(--radius-pill);
      background: var(--accent-medium);
      flex-shrink: 0;
      animation: shipsafe-pulse 1.4s ease-in-out infinite;
    }

    /* 2. Severity Filter Pills & 3. Quick Action Bar */
    .controls-section {
      display: flex;
      flex-direction: column;
      gap: var(--space-2);
      min-width: 0;
    }

    .filter-bar {
      display: flex;
      flex-wrap: wrap;
      gap: var(--space-1);
      min-width: 0;
    }

    .filter-pill {
      appearance: none;
      display: inline-flex;
      align-items: center;
      gap: 5px;
      min-height: 26px;
      padding: 3px var(--space-2);
      border-radius: var(--radius-pill);
      border: 1px solid var(--border-subtle);
      background: var(--bg-surface);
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
      border-color: color-mix(in srgb, var(--ink-muted) 45%, transparent);
    }

    .filter-pill.is-active {
      background: var(--bg-elevated);
      color: var(--ink-primary);
      border-color: color-mix(in srgb, var(--ink-primary) 42%, transparent);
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
      width: 7px;
      height: 7px;
      border-radius: var(--radius-pill);
      background: var(--tone-color);
      flex-shrink: 0;
    }

    .quick-actions {
      display: flex;
      flex-wrap: wrap;
      gap: var(--space-2);
      min-width: 0;
    }

    .btn-action {
      flex: 1 1 112px;
      min-height: 30px;
      font-size: var(--text-xs);
      padding: var(--space-1) var(--space-2);
      white-space: nowrap;
    }

    /* 4. Finding Cards */
    .findings-section {
      min-width: 0;
    }

    .findings-list {
      display: flex;
      flex-direction: column;
      gap: var(--space-2);
      min-width: 0;
    }

    .finding-card {
      background: var(--bg-surface);
      border: 1px solid var(--border-subtle);
      border-left: 3px solid var(--tone-color);
      border-radius: var(--radius-card);
      padding: var(--space-3);
      display: flex;
      flex-direction: column;
      gap: var(--space-2);
      min-width: 0;
      overflow: hidden;
    }

    .finding-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: var(--space-2);
      min-width: 0;
    }

    .finding-meta-left {
      display: inline-flex;
      align-items: center;
      gap: var(--space-2);
      min-width: 0;
      flex-wrap: wrap;
    }

    .severity-badge {
      display: inline-flex;
      align-items: center;
      gap: 5px;
      padding: 2px 7px;
      border-radius: var(--radius-pill);
      background: var(--tone-tint);
      border: 1px solid var(--tone-border);
      color: var(--tone-ink);
      font-family: var(--font-mono);
      font-size: 10px;
      font-weight: 700;
      letter-spacing: 0.04em;
      text-transform: uppercase;
      flex-shrink: 0;
    }

    .rule-id {
      font-family: var(--font-mono);
      font-size: var(--text-xs);
      font-weight: 600;
      color: var(--ink-muted);
    }

    .tier-badge {
      font-family: var(--font-mono);
      font-size: 10px;
      font-weight: 700;
      letter-spacing: 0.05em;
      padding: 2px 6px;
      border-radius: var(--radius-pill);
      border: 1px solid var(--border-subtle);
      text-transform: uppercase;
      flex-shrink: 0;
    }

    .tier-badge.tier-pro {
      color: var(--accent-high);
      background: color-mix(in srgb, var(--accent-high) 12%, transparent);
      border-color: color-mix(in srgb, var(--accent-high) 34%, transparent);
    }

    .tier-badge.tier-free {
      color: var(--ink-muted);
      background: transparent;
    }

    .finding-title {
      margin: 0;
      font-size: var(--text-base);
      font-weight: 600;
      line-height: 1.35;
      color: var(--ink-primary);
      overflow-wrap: anywhere;
    }

    .finding-message {
      margin: 0;
      font-size: var(--text-xs);
      line-height: 1.4;
      color: var(--ink-muted);
      overflow-wrap: anywhere;
    }

    .file-link {
      appearance: none;
      background: transparent;
      border: 1px solid transparent;
      border-radius: var(--radius-card);
      padding: 3px 4px;
      margin: 0 -4px;
      max-width: calc(100% + 8px);
      min-width: 0;
      min-height: 26px;
      display: inline-flex;
      align-items: center;
      color: var(--link-fg);
      font-family: var(--font-mono);
      font-size: var(--text-xs);
      text-align: left;
      cursor: pointer;
      transition: background-color var(--dur-fast) var(--ease-out);
    }

    .file-link:hover {
      background: color-mix(in srgb, var(--link-fg) 10%, transparent);
      text-decoration: underline;
    }

    .file-icon {
      flex-shrink: 0;
      margin-right: 5px;
      opacity: 0.85;
    }

    .file-path-dir {
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
      flex: 0 100 auto;
      min-width: 0;
    }

    .file-path-name {
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
      flex: 0 1 auto;
      min-width: 64px;
      font-weight: 600;
    }

    .file-path-line {
      flex: 0 0 auto;
      font-weight: 600;
      opacity: 0.9;
    }

    .code-preview {
      margin: 0;
      padding: var(--space-2);
      background: var(--bg-code);
      border: 1px solid var(--border-subtle);
      border-radius: var(--radius-card);
      font-family: var(--font-mono);
      font-size: var(--text-xs);
      line-height: 1.45;
      color: var(--ink-primary);
      overflow-x: auto;
      max-width: 100%;
      white-space: pre;
    }

    .code-preview.is-empty {
      color: var(--ink-muted);
      font-style: italic;
    }

    .finding-actions {
      display: flex;
      align-items: center;
    }

    .btn-fix {
      width: 100%;
      min-height: 30px;
      font-size: var(--text-xs);
    }

    /* 5. Clean Empty States */
    .empty-card {
      background: var(--bg-surface);
      border: 1px solid var(--border-subtle);
      border-radius: var(--radius-card);
      padding: var(--space-5) var(--space-4);
      display: flex;
      flex-direction: column;
      align-items: center;
      text-align: center;
      gap: var(--space-2);
    }

    .empty-icon-wrap {
      display: flex;
      align-items: center;
      justify-content: center;
      width: 48px;
      height: 48px;
      border-radius: var(--radius-pill);
      background: color-mix(in srgb, var(--ink-muted) 10%, transparent);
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
      font-size: var(--text-lg);
      font-weight: 600;
      color: var(--ink-primary);
    }

    .empty-copy {
      margin: 0;
      font-size: var(--text-sm);
      color: var(--ink-muted);
      max-width: 28ch;
      overflow-wrap: anywhere;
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
        <svg class="brand-icon" viewBox="0 0 24 24" width="16" height="16" fill="none" aria-hidden="true">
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
      </div>
      <span class="local-pill" id="workspace-pill">100% Local</span>
    </header>

    <section class="hero-card tone-neutral" id="hero-card" aria-label="Launch Readiness Score">
      <div class="gauge-wrap">
        <svg class="gauge-svg" id="gauge-svg" viewBox="0 0 96 96" width="96" height="96" role="img" aria-label="Launch Readiness Score">
          <circle class="gauge-track" cx="48" cy="48" r="40" />
          <circle
            class="gauge-progress"
            id="gauge-progress"
            cx="48"
            cy="48"
            r="40"
            stroke-dasharray="251.33"
            stroke-dashoffset="251.33"
          />
        </svg>
        <div class="gauge-center" aria-hidden="true">
          <span class="gauge-score" id="gauge-score">--</span>
          <span class="gauge-denom">/100</span>
        </div>
      </div>

      <div class="hero-status">
        <span class="verdict-pill" id="verdict-pill">READY TO SCAN</span>
        <p class="hero-meta" id="hero-meta">Run a local scan to compute your Launch Readiness Score.</p>
      </div>

      <button type="button" class="btn btn-primary btn-scan" id="scan-btn" aria-busy="false">
        <span class="btn-spinner" id="scan-spinner" aria-hidden="true" hidden></span>
        <span id="scan-btn-label">Scan Workspace</span>
      </button>
    </section>

    <section class="error-banner" id="error-banner" role="alert" hidden>
      <div class="error-title">Scan failed</div>
      <p class="error-message" id="error-message"></p>
    </section>

    <div class="scanning-strip" id="scanning-strip" hidden>
      <span class="scanning-dot" aria-hidden="true"></span>
      <span>Scanning workspace locally... Zero files leave your machine.</span>
    </div>

    <section class="controls-section" id="controls-section" aria-label="Filter and batch actions" hidden>
      <div class="filter-bar" id="filter-bar" role="group" aria-label="Filter findings by severity">
        <button type="button" class="filter-pill is-active" data-filter="all" aria-pressed="true">
          <span class="filter-label">All (0)</span>
        </button>
        <button type="button" class="filter-pill sev-critical" data-filter="critical" aria-pressed="false">
          <span class="sev-dot" aria-hidden="true"></span>
          <span class="filter-label">Critical (0)</span>
        </button>
        <button type="button" class="filter-pill sev-high" data-filter="high" aria-pressed="false">
          <span class="sev-dot" aria-hidden="true"></span>
          <span class="filter-label">High (0)</span>
        </button>
        <button type="button" class="filter-pill sev-medium" data-filter="medium" aria-pressed="false">
          <span class="sev-dot" aria-hidden="true"></span>
          <span class="filter-label">Medium (0)</span>
        </button>
      </div>

      <div class="quick-actions" id="quick-actions">
        <button type="button" class="btn btn-secondary btn-action" id="copy-all-btn">Copy All AI Fixes</button>
        <button type="button" class="btn btn-secondary btn-action" id="export-report-btn">Export Report</button>
      </div>
    </section>

    <section class="findings-section" id="findings-section" aria-label="Security findings" hidden>
      <div class="findings-list" id="findings-list"></div>
    </section>

    <section class="empty-card" id="filter-empty-state" hidden>
      <p class="empty-title" id="filter-empty-title">No matching findings</p>
      <p class="empty-copy">Adjust the severity filter to view remaining findings.</p>
      <button type="button" class="btn btn-secondary" id="reset-filter-btn">Show all findings</button>
    </section>

    <section class="empty-card state-idle" id="empty-idle" aria-label="Ready to scan">
      <div class="empty-icon-wrap" aria-hidden="true">
        <svg viewBox="0 0 24 24" width="28" height="28" fill="none">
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
      <p class="empty-copy">Run a local scan to compute your Launch Readiness Score.</p>
    </section>

    <section class="empty-card state-scanning" id="empty-scanning" aria-label="Scanning workspace" hidden>
      <div class="empty-icon-wrap shield-pulse" aria-hidden="true">
        <svg viewBox="0 0 24 24" width="30" height="30" fill="none">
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
      <p class="empty-copy">Scanning workspace locally... Zero files leave your machine.</p>
    </section>

    <section class="empty-card state-safe" id="empty-safe" aria-label="All clear" hidden>
      <div class="empty-icon-wrap safe-shield-wrap" aria-hidden="true">
        <svg viewBox="0 0 24 24" width="32" height="32" fill="none">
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
      <h2 class="empty-title">All clear — Ready to ship</h2>
      <p class="empty-copy">100% local scan • 0 issues found</p>
    </section>
  </main>
`;

const SIDEBAR_SCRIPT = /* @shipsafe-js */ String.raw`
    (function () {
      'use strict';

      var GAUGE_CIRCUMFERENCE = 2 * Math.PI * 40;
      var COPIED_RESET_MS = 2000;
      var VALID_FILTERS = { all: true, critical: true, high: true, medium: true };
      var SVG_NS = 'http://www.w3.org/2000/svg';

      var vscode = typeof acquireVsCodeApi === 'function' ? acquireVsCodeApi() : null;
      function byId(id) { return document.getElementById(id); }

      var liveStatusEl = byId('live-status');
      var workspacePillEl = byId('workspace-pill');
      var heroCardEl = byId('hero-card');
      var gaugeSvgEl = byId('gauge-svg');
      var gaugeProgressEl = byId('gauge-progress');
      var gaugeScoreEl = byId('gauge-score');
      var verdictPillEl = byId('verdict-pill');
      var heroMetaEl = byId('hero-meta');
      var scanBtnEl = byId('scan-btn');
      var scanSpinnerEl = byId('scan-spinner');
      var scanBtnLabelEl = byId('scan-btn-label');
      var errorBannerEl = byId('error-banner');
      var errorMessageEl = byId('error-message');
      var scanningStripEl = byId('scanning-strip');
      var controlsSectionEl = byId('controls-section');
      var filterBarEl = byId('filter-bar');
      var quickActionsEl = byId('quick-actions');
      var copyAllBtnEl = byId('copy-all-btn');
      var exportReportBtnEl = byId('export-report-btn');
      var findingsSectionEl = byId('findings-section');
      var findingsListEl = byId('findings-list');
      var filterEmptyStateEl = byId('filter-empty-state');
      var filterEmptyTitleEl = byId('filter-empty-title');
      var resetFilterBtnEl = byId('reset-filter-btn');
      var emptyIdleEl = byId('empty-idle');
      var emptyScanningEl = byId('empty-scanning');
      var emptySafeEl = byId('empty-safe');

      var activeFilter = restoreFilterState();
      var currentState = createDefaultState();
      var findingsById = new Map();
      var fixButtonsByFindingId = new Map();
      var singleCopiedTimers = new Map();
      var singleCopiedUntil = new Map();
      var copyAllTimer = null;
      var copyAllUntil = 0;

      function createDefaultState() {
        return {
          status: 'idle',
          filesScanned: 0,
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

      function restoreFilterState() {
        if (!vscode || typeof vscode.getState !== 'function') {
          return 'all';
        }
        try {
          var saved = vscode.getState();
          if (saved && typeof saved === 'object' && isValidFilter(saved.activeFilter)) {
            return saved.activeFilter;
          }
        } catch (_err) {
          // Ignore malformed persisted state.
        }
        return 'all';
      }

      function persistFilterState(nextFilter) {
        if (!vscode || typeof vscode.setState !== 'function') {
          return;
        }
        try {
          vscode.setState({ activeFilter: nextFilter });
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

      function getVerdict(score) {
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

      function setToneClass(el, tone) {
        if (!el) {
          return;
        }
        el.classList.remove('tone-critical', 'tone-high', 'tone-medium', 'tone-safe', 'tone-neutral');
        el.classList.add('tone-' + tone);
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
        svg.setAttribute('width', '13');
        svg.setAttribute('height', '13');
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

      function renderHero(state) {
        var isScanning = state.status === 'scanning';
        var hasCompletedScan = typeof state.scannedAt === 'string' && state.scannedAt.length > 0;
        var hasFindings = state.findings.length > 0;

        if (workspacePillEl) {
          workspacePillEl.textContent = state.workspaceName ? state.workspaceName + ' • Local' : '100% Local';
          workspacePillEl.title = state.workspaceName ? state.workspaceName + ' (100% local)' : '100% Local';
        }

        if (scanBtnEl && scanSpinnerEl && scanBtnLabelEl) {
          scanBtnEl.disabled = isScanning;
          scanBtnEl.setAttribute('aria-busy', isScanning ? 'true' : 'false');
          scanSpinnerEl.hidden = !isScanning;
          scanBtnLabelEl.textContent = isScanning ? 'Scanning...' : 'Scan Workspace';
        }

        if (state.status === 'ready' || (isScanning && (hasCompletedScan || hasFindings))) {
          var rawScore = state.score && typeof state.score.score === 'number' ? state.score.score : 0;
          var score = Math.max(0, Math.min(100, Math.round(rawScore)));
          var verdict = getVerdict(score);
          var dashOffset = GAUGE_CIRCUMFERENCE * (1 - score / 100);

          setToneClass(heroCardEl, verdict.tone);
          if (gaugeProgressEl) {
            gaugeProgressEl.setAttribute('stroke-dasharray', GAUGE_CIRCUMFERENCE.toFixed(2));
            gaugeProgressEl.setAttribute('stroke-dashoffset', dashOffset.toFixed(2));
          }
          if (gaugeScoreEl) {
            gaugeScoreEl.textContent = String(score);
          }
          if (verdictPillEl) {
            verdictPillEl.textContent = verdict.label;
          }
          if (gaugeSvgEl) {
            gaugeSvgEl.setAttribute('aria-label', 'Launch Readiness Score ' + score + ' out of 100: ' + verdict.label);
          }
          if (heroMetaEl) {
            var count = Number.isFinite(state.filesScanned) ? state.filesScanned : 0;
            var duration = Number.isFinite(state.durationMs) ? Math.max(0, Math.round(state.durationMs)) : 0;
            var fileNoun = count === 1 ? 'file' : 'files';
            heroMetaEl.textContent = count + ' ' + fileNoun + ' scanned • ' + duration + 'ms';
          }
          return;
        }

        if (state.status === 'error') {
          setToneClass(heroCardEl, 'critical');
          if (gaugeProgressEl) {
            gaugeProgressEl.setAttribute('stroke-dashoffset', GAUGE_CIRCUMFERENCE.toFixed(2));
          }
          if (gaugeScoreEl) {
            gaugeScoreEl.textContent = '!';
          }
          if (verdictPillEl) {
            verdictPillEl.textContent = 'SCAN ERROR';
          }
          if (gaugeSvgEl) {
            gaugeSvgEl.setAttribute('aria-label', 'Workspace scan failed');
          }
          if (heroMetaEl) {
            heroMetaEl.textContent = 'Fix the issue below and scan again.';
          }
          return;
        }

        setToneClass(heroCardEl, 'neutral');
        if (gaugeProgressEl) {
          gaugeProgressEl.setAttribute('stroke-dashoffset', GAUGE_CIRCUMFERENCE.toFixed(2));
        }
        if (gaugeScoreEl) {
          gaugeScoreEl.textContent = '--';
        }
        if (verdictPillEl) {
          verdictPillEl.textContent = isScanning ? 'SCANNING' : 'READY TO SCAN';
        }
        if (gaugeSvgEl) {
          gaugeSvgEl.setAttribute(
            'aria-label',
            isScanning ? 'Scanning workspace locally' : 'Launch Readiness Score not scanned yet'
          );
        }
        if (heroMetaEl) {
          heroMetaEl.textContent = isScanning
            ? 'Scanning workspace locally...'
            : 'Run a local scan to compute your Launch Readiness Score.';
        }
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

      function renderControls(state) {
        var hasFindings = state.findings.length > 0;
        if (controlsSectionEl) {
          controlsSectionEl.hidden = !hasFindings;
        }
        if (quickActionsEl) {
          quickActionsEl.hidden = !hasFindings;
        }
        if (!hasFindings || !filterBarEl) {
          return;
        }

        var counts = computeSeverityCounts(state.findings);
        var labels = {
          all: 'All (' + counts.all + ')',
          critical: 'Critical (' + counts.critical + ')',
          high: 'High (' + counts.high + ')',
          medium: 'Medium (' + counts.medium + ')',
        };

        var buttons = filterBarEl.querySelectorAll('button[data-filter]');
        for (var i = 0; i < buttons.length; i++) {
          var btn = buttons[i];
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

      function createFindingCard(item) {
        var sev = item.severity === 'critical' || item.severity === 'high' ? item.severity : 'medium';
        var findingId = typeof item.id === 'string' ? item.id : String(item.id || '');
        var card = document.createElement('article');
        card.className = 'finding-card sev-' + sev;
        card.setAttribute('data-finding-id', findingId);

        var head = document.createElement('div');
        head.className = 'finding-head';

        var metaLeft = document.createElement('div');
        metaLeft.className = 'finding-meta-left';

        var sevBadge = document.createElement('span');
        sevBadge.className = 'severity-badge sev-' + sev;

        var sevDot = document.createElement('span');
        sevDot.className = 'sev-dot';
        sevDot.setAttribute('aria-hidden', 'true');

        var sevText = document.createElement('span');
        sevText.textContent = sev.toUpperCase();

        sevBadge.appendChild(sevDot);
        sevBadge.appendChild(sevText);

        var ruleIdEl = document.createElement('span');
        ruleIdEl.className = 'rule-id';
        ruleIdEl.textContent = item.ruleId || 'RULE';

        metaLeft.appendChild(sevBadge);
        metaLeft.appendChild(ruleIdEl);

        var tierBadge = document.createElement('span');
        var isPro = item.tier === 'pro';
        tierBadge.className = 'tier-badge ' + (isPro ? 'tier-pro' : 'tier-free');
        tierBadge.textContent = isPro ? 'PRO' : 'FREE';

        head.appendChild(metaLeft);
        head.appendChild(tierBadge);
        card.appendChild(head);

        var titleEl = document.createElement('h3');
        titleEl.className = 'finding-title';
        titleEl.textContent = item.title || 'Security finding';
        card.appendChild(titleEl);

        if (item.message && item.message !== item.title) {
          var messageEl = document.createElement('p');
          messageEl.className = 'finding-message';
          messageEl.textContent = item.message;
          card.appendChild(messageEl);
        }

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

        card.appendChild(fileBtn);

        var preEl = document.createElement('pre');
        var snippetText = typeof item.snippet === 'string' ? item.snippet : '';
        preEl.className = snippetText.trim().length > 0 ? 'code-preview' : 'code-preview is-empty';
        var codeEl = document.createElement('code');
        codeEl.textContent = snippetText.trim().length > 0 ? snippetText : '(empty line)';
        preEl.appendChild(codeEl);
        card.appendChild(preEl);

        var actionsEl = document.createElement('div');
        actionsEl.className = 'finding-actions';

        var fixBtn = document.createElement('button');
        fixBtn.type = 'button';
        fixBtn.className = 'btn btn-primary btn-fix';
        fixBtn.setAttribute('data-action', 'copy-fix');
        fixBtn.setAttribute('data-finding-id', findingId);

        var isCopied = (singleCopiedUntil.get(findingId) || 0) > Date.now();
        fixBtn.classList.toggle('is-copied', isCopied);
        fixBtn.textContent = isCopied ? 'Copied \u2713' : 'Copy AI Fix Prompt';

        fixButtonsByFindingId.set(findingId, fixBtn);
        actionsEl.appendChild(fixBtn);
        card.appendChild(actionsEl);

        return card;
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
          var fragment = document.createDocumentFragment();
          for (var j = 0; j < filtered.length; j++) {
            fragment.appendChild(createFindingCard(filtered[j]));
          }
          findingsListEl.replaceChildren(fragment);
        }

        if (findingsSectionEl) {
          findingsSectionEl.hidden = false;
        }
      }

      function renderAll() {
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
          btn.textContent = 'Copied \u2713';
          btn.classList.add('is-copied');
        }

        var timer = setTimeout(function () {
          singleCopiedTimers.delete(findingId);
          singleCopiedUntil.delete(findingId);
          var targetBtn = fixButtonsByFindingId.get(findingId);
          if (targetBtn) {
            targetBtn.textContent = 'Copy AI Fix Prompt';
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
          copyAllBtnEl.textContent = 'Copied \u2713';
          copyAllBtnEl.classList.add('is-copied');
        }

        copyAllTimer = setTimeout(function () {
          copyAllTimer = null;
          copyAllUntil = 0;
          if (copyAllBtnEl) {
            copyAllBtnEl.textContent = 'Copy All AI Fixes';
            copyAllBtnEl.classList.remove('is-copied');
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
          errorMessage: typeof payload.errorMessage === 'string' ? payload.errorMessage : undefined,
          workspaceName: typeof payload.workspaceName === 'string' ? payload.workspaceName : undefined,
          filesScanned: typeof payload.filesScanned === 'number' ? payload.filesScanned : 0,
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
        persistFilterState(activeFilter);
        renderControls(currentState);
        renderBody(currentState);
        announceStatus('Showing ' + (activeFilter === 'all' ? 'all' : activeFilter) + ' findings.');
      }

      function closestButton(eventTarget, selector) {
        var el = eventTarget && typeof eventTarget.closest === 'function'
          ? eventTarget
          : eventTarget && eventTarget.parentElement && typeof eventTarget.parentElement.closest === 'function'
            ? eventTarget.parentElement
            : null;
        return el ? el.closest(selector) : null;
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
          markAllCopied();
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

      if (findingsListEl) {
        findingsListEl.addEventListener('click', function (event) {
          var button = closestButton(event.target, 'button[data-action]');
          if (!button) {
            return;
          }
          var action = button.getAttribute('data-action');
          var findingId = button.getAttribute('data-finding-id');
          if (!findingId) {
            return;
          }
          var item = findingsById.get(findingId);
          if (!item) {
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

          if (copyAllUntil > Date.now() && copyAllBtnEl) {
            copyAllBtnEl.textContent = 'Copied \u2713';
            copyAllBtnEl.classList.add('is-copied');
          }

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
