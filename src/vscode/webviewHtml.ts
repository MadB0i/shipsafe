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

/** Generate a cryptographically random 128-bit URL-safe nonce for Webview CSP tags. */
export function generateNonce(): string {
  return crypto.randomBytes(16).toString('base64url');
}

/** Escape special HTML characters (`&`, `<`, `>`, `"`, `'`) to prevent markup breakout. */
export function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (char) => HTML_ESCAPE_MAP[char]);
}

/** Build the strict Content-Security-Policy directive string for a given Webview and nonce. */
export function buildSidebarCsp(cspSource: string, nonce: string): string {
  const safeCspSource = escapeHtml(cspSource);
  const safeNonce = escapeHtml(nonce);
  return `default-src 'none'; style-src ${safeCspSource} 'nonce-${safeNonce}'; script-src 'nonce-${safeNonce}'; img-src ${safeCspSource} data:;`;
}

const SIDEBAR_STYLE = /* @shipsafe-css */ `
  *, *::before, *::after { box-sizing: border-box; }
  [hidden] { display: none !important; }

  html, body {
    margin: 0;
    padding: 0;
    background: var(--vscode-sideBar-background);
    color: var(--vscode-foreground);
    font-family: var(--vscode-font-family);
    font-size: var(--vscode-font-size);
    line-height: 1.4;
    overflow-x: hidden;
  }

  .sr-only {
    position: absolute;
    width: 1px;
    height: 1px;
    overflow: hidden;
    clip-path: inset(50%);
    white-space: nowrap;
  }

  button {
    font-family: var(--vscode-font-family);
    font-size: inherit;
    color: inherit;
    cursor: pointer;
  }

  button:focus-visible {
    outline: 1px solid var(--vscode-focusBorder);
    outline-offset: -1px;
  }

  /* Summary Header */
  .summary {
    padding: 8px 10px;
    border-bottom: 1px solid var(--vscode-panel-border);
    background: var(--vscode-sideBar-background);
  }

  .summary-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    min-width: 0;
  }

  .score-group {
    display: flex;
    align-items: baseline;
    flex-wrap: wrap;
    gap: 6px;
    min-width: 0;
  }

  .score-value {
    font-weight: 600;
    font-variant-numeric: tabular-nums;
    white-space: nowrap;
  }

  .score-value.tone-critical { color: var(--vscode-editorError-foreground); }
  .score-value.tone-high { color: var(--vscode-editorWarning-foreground); }
  .score-value.tone-medium { color: var(--vscode-editorInfo-foreground); }
  .score-value.tone-safe { color: var(--vscode-testing-iconPassed); }
  .score-value.tone-neutral { color: var(--vscode-descriptionForeground); }

  .score-counts {
    font-size: 0.92em;
    color: var(--vscode-descriptionForeground);
    font-variant-numeric: tabular-nums;
    overflow-wrap: anywhere;
  }

  .plan-btn {
    border: 1px solid var(--vscode-panel-border);
    background: var(--vscode-button-secondaryBackground);
    color: var(--vscode-button-secondaryForeground);
    padding: 1px 6px;
    font-size: 0.85em;
    font-weight: 600;
    border-radius: 2px;
    white-space: nowrap;
    flex-shrink: 0;
  }

  .plan-btn:hover {
    background: var(--vscode-button-secondaryHoverBackground);
  }

  .plan-btn.is-pro {
    background: var(--vscode-badge-background);
    color: var(--vscode-badge-foreground);
  }

  .coverage-line {
    margin: 3px 0 0;
    font-size: 0.9em;
    color: var(--vscode-descriptionForeground);
    font-variant-numeric: tabular-nums;
    overflow-wrap: anywhere;
  }

  /* Filter & View Bar */
  .controls {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 4px;
    padding: 0 8px;
    border-bottom: 1px solid var(--vscode-panel-border);
    background: var(--vscode-sideBarSectionHeader-background);
    color: var(--vscode-sideBarSectionHeader-foreground);
    flex-wrap: wrap;
  }

  .filters, .view-switch {
    display: flex;
    align-items: center;
    gap: 2px;
    flex-wrap: wrap;
  }

  .tab-btn {
    appearance: none;
    background: transparent;
    border: none;
    border-bottom: 2px solid transparent;
    padding: 4px 6px;
    font-size: 0.9em;
    color: var(--vscode-descriptionForeground);
    font-variant-numeric: tabular-nums;
    white-space: nowrap;
  }

  .tab-btn:hover {
    color: var(--vscode-foreground);
  }

  .tab-btn.is-active {
    color: var(--vscode-foreground);
    border-bottom-color: var(--vscode-focusBorder);
    font-weight: 600;
  }

  /* Error Banner & Scanning Note */
  .notice {
    padding: 8px 10px;
    border-bottom: 1px solid var(--vscode-panel-border);
    font-size: 0.95em;
    overflow-wrap: anywhere;
  }

  .notice-error {
    color: var(--vscode-editorError-foreground);
  }

  .notice-muted {
    color: var(--vscode-descriptionForeground);
  }

  /* Empty / Clean States */
  .state-message {
    padding: 16px 12px;
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .state-title {
    margin: 0;
    font-weight: 600;
    font-size: 1em;
    color: var(--vscode-foreground);
  }

  .state-copy {
    margin: 0;
    font-size: 0.92em;
    color: var(--vscode-descriptionForeground);
    overflow-wrap: anywhere;
  }

  .btn-secondary {
    appearance: none;
    align-self: flex-start;
    margin-top: 6px;
    padding: 3px 8px;
    border: 1px solid var(--vscode-panel-border);
    border-radius: 2px;
    background: var(--vscode-button-secondaryBackground);
    color: var(--vscode-button-secondaryForeground);
    font-size: 0.92em;
  }

  .btn-secondary:hover {
    background: var(--vscode-button-secondaryHoverBackground);
  }

  .btn-primary {
    appearance: none;
    align-self: flex-start;
    margin-top: 6px;
    padding: 3px 10px;
    border: 1px solid transparent;
    border-radius: 2px;
    background: var(--vscode-button-background);
    color: var(--vscode-button-foreground);
    font-size: 0.92em;
  }

  .btn-primary:hover {
    background: var(--vscode-button-hoverBackground);
  }

  /* File Groups */
  .findings-list {
    display: flex;
    flex-direction: column;
  }

  .group-header {
    width: 100%;
    appearance: none;
    border: none;
    border-bottom: 1px solid var(--vscode-panel-border);
    background: var(--vscode-sideBarSectionHeader-background);
    color: var(--vscode-sideBarSectionHeader-foreground);
    padding: 4px 8px;
    display: flex;
    align-items: center;
    gap: 5px;
    text-align: left;
    font-size: 0.92em;
    font-weight: 600;
    min-width: 0;
  }

  .group-header:hover {
    background: var(--vscode-list-hoverBackground);
  }

  .group-path {
    flex: 1 1 auto;
    min-width: 0;
    font-family: var(--vscode-editor-font-family);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .group-count {
    flex-shrink: 0;
    font-size: 0.85em;
    padding: 0 5px;
    border-radius: 2px;
    background: var(--vscode-badge-background);
    color: var(--vscode-badge-foreground);
    font-variant-numeric: tabular-nums;
  }

  /* High-Density Finding Row */
  .finding-row {
    padding: 6px 10px;
    border-bottom: 1px solid var(--vscode-panel-border);
    display: flex;
    flex-direction: column;
    gap: 3px;
    min-width: 0;
  }

  .finding-row:hover {
    background: var(--vscode-list-hoverBackground);
  }

  .finding-row.is-locked {
    color: var(--vscode-descriptionForeground);
  }

  .row-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    min-width: 0;
  }

  .row-meta {
    display: flex;
    align-items: center;
    gap: 5px;
    min-width: 0;
    flex: 1 1 auto;
    appearance: none;
    background: transparent;
    border: none;
    padding: 0;
    text-align: left;
  }

  .codicon-svg {
    width: 14px;
    height: 14px;
    flex-shrink: 0;
    display: inline-block;
    vertical-align: middle;
  }

  .sev-critical { color: var(--vscode-editorError-foreground); }
  .sev-high { color: var(--vscode-editorWarning-foreground); }
  .sev-medium { color: var(--vscode-editorInfo-foreground); }
  .sev-info { color: var(--vscode-descriptionForeground); }

  .rule-id {
    font-family: var(--vscode-editor-font-family);
    font-size: 0.88em;
    color: var(--vscode-descriptionForeground);
    white-space: nowrap;
  }

  .tier-tag {
    font-size: 0.78em;
    font-weight: 600;
    padding: 0 4px;
    border: 1px solid var(--vscode-panel-border);
    border-radius: 2px;
    color: var(--vscode-descriptionForeground);
    white-space: nowrap;
  }

  .row-actions {
    display: inline-flex;
    align-items: center;
    gap: 2px;
    flex-shrink: 0;
  }

  .icon-btn {
    appearance: none;
    border: 1px solid transparent;
    background: transparent;
    color: var(--vscode-descriptionForeground);
    width: 22px;
    height: 22px;
    padding: 0;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    border-radius: 2px;
  }

  .icon-btn:hover {
    background: var(--vscode-list-activeSelectionBackground);
    color: var(--vscode-foreground);
  }

  .icon-btn.is-copied {
    color: var(--vscode-testing-iconPassed);
  }

  .finding-title-btn {
    appearance: none;
    background: transparent;
    border: none;
    padding: 0;
    margin: 0;
    text-align: left;
    width: 100%;
    min-width: 0;
  }

  .finding-title {
    margin: 0;
    font-size: 1em;
    font-weight: 500;
    line-height: 1.35;
    color: var(--vscode-foreground);
    white-space: normal;
    overflow-wrap: anywhere;
  }

  .finding-row.is-locked .finding-title {
    color: var(--vscode-descriptionForeground);
  }

  .file-link {
    appearance: none;
    background: transparent;
    border: none;
    padding: 0;
    text-align: left;
    color: var(--vscode-textLink-foreground);
    font-family: var(--vscode-editor-font-family);
    font-size: 0.9em;
    overflow-wrap: anywhere;
    align-self: flex-start;
  }

  .file-link:hover {
    text-decoration: underline;
  }

  .snippet {
    margin: 2px 0 0;
    padding: 3px 6px;
    background: var(--vscode-textCodeBlock-background);
    border: 1px solid var(--vscode-panel-border);
    border-radius: 2px;
    font-family: var(--vscode-editor-font-family);
    font-size: 0.88em;
    line-height: 1.35;
    color: var(--vscode-foreground);
    white-space: pre-wrap;
    word-break: break-word;
    overflow-wrap: anywhere;
  }

  .snippet.is-empty {
    color: var(--vscode-descriptionForeground);
    font-style: italic;
  }

  .redacted-tag {
    display: inline-block;
    padding: 0 3px;
    border: 1px solid var(--vscode-panel-border);
    border-radius: 2px;
    background: var(--vscode-badge-background);
    color: var(--vscode-badge-foreground);
    font-family: var(--vscode-editor-font-family);
    font-size: 0.82em;
    font-weight: 600;
  }

  .drawer {
    margin-top: 4px;
    padding-top: 6px;
    border-top: 1px solid var(--vscode-panel-border);
    display: flex;
    flex-direction: column;
    gap: 5px;
  }

  .drawer-text {
    margin: 0;
    font-size: 0.92em;
    color: var(--vscode-descriptionForeground);
    line-height: 1.45;
    overflow-wrap: anywhere;
  }

  .inline-code {
    font-family: var(--vscode-editor-font-family);
    font-size: 0.92em;
    padding: 0 3px;
    background: var(--vscode-textCodeBlock-background);
    border-radius: 2px;
    color: var(--vscode-foreground);
  }

  .locked-row-footer {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
    margin-top: 2px;
  }

  .locked-note {
    font-size: 0.88em;
    color: var(--vscode-descriptionForeground);
  }

  .locked-unlock-btn {
    margin-top: 0;
    padding: 2px 7px;
    font-size: 0.85em;
  }

  /* High Contrast Parity */
  body.vscode-high-contrast .summary,
  body.vscode-high-contrast-light .summary,
  body.vscode-high-contrast .controls,
  body.vscode-high-contrast-light .controls,
  body.vscode-high-contrast .finding-row,
  body.vscode-high-contrast-light .finding-row,
  body.vscode-high-contrast .group-header,
  body.vscode-high-contrast-light .group-header,
  body.vscode-high-contrast .snippet,
  body.vscode-high-contrast-light .snippet,
  body.vscode-high-contrast .plan-btn,
  body.vscode-high-contrast-light .plan-btn,
  body.vscode-high-contrast .btn-secondary,
  body.vscode-high-contrast-light .btn-secondary,
  body.vscode-high-contrast .btn-primary,
  body.vscode-high-contrast-light .btn-primary,
  body.vscode-high-contrast .tier-tag,
  body.vscode-high-contrast-light .tier-tag,
  body.vscode-high-contrast .redacted-tag,
  body.vscode-high-contrast-light .redacted-tag {
    border-color: var(--vscode-contrastBorder);
  }

  body.vscode-high-contrast .finding-row:hover,
  body.vscode-high-contrast-light .finding-row:hover,
  body.vscode-high-contrast .group-header:hover,
  body.vscode-high-contrast-light .group-header:hover,
  body.vscode-high-contrast .icon-btn:hover,
  body.vscode-high-contrast-light .icon-btn:hover {
    outline: 1px dashed var(--vscode-contrastActiveBorder);
    outline-offset: -1px;
  }
`;

const SIDEBAR_BODY = /* @shipsafe-html */ `
  <main id="app">
    <div class="sr-only" aria-live="polite" aria-atomic="true" id="live-status"></div>

    <header class="summary" id="summary-header">
      <div class="summary-row">
        <div class="score-group">
          <span class="score-value tone-neutral" id="score-label">Ready</span>
          <span class="score-counts" id="score-counts"></span>
        </div>
        <button type="button" class="plan-btn" id="plan-btn" title="Activate Pro License Key">Free</button>
      </div>
      <p class="coverage-line" id="coverage-line">Run a workspace scan to inspect files.</p>
    </header>

    <div class="notice notice-error" id="error-banner" role="alert" hidden></div>
    <div class="notice notice-muted" id="scanning-note" hidden>Scanning workspace files...</div>

    <nav class="controls" id="controls-bar" aria-label="Filter and view controls" hidden>
      <div class="filters" id="filter-bar" role="group" aria-label="Filter by severity">
        <button type="button" class="tab-btn is-active" data-filter="all" aria-pressed="true">All</button>
        <button type="button" class="tab-btn" data-filter="critical" aria-pressed="false">Crit</button>
        <button type="button" class="tab-btn" data-filter="high" aria-pressed="false">High</button>
        <button type="button" class="tab-btn" data-filter="medium" aria-pressed="false">Med</button>
        <button type="button" class="tab-btn" data-filter="info" aria-pressed="false" hidden>Info</button>
      </div>
      <div class="view-switch" id="view-toggle" role="group" aria-label="Grouping">
        <button type="button" class="tab-btn is-active" data-view="list" aria-pressed="true">List</button>
        <button type="button" class="tab-btn" data-view="by-file" aria-pressed="false">File</button>
      </div>
    </nav>

    <section id="findings-list" class="findings-list" aria-label="Findings" hidden></section>

    <section id="filter-empty" class="state-message" hidden>
      <p class="state-title" id="filter-empty-title">No matching findings</p>
      <button type="button" class="btn-secondary" id="reset-filter-btn">Show all</button>
    </section>

    <section id="empty-state" class="state-message">
      <p class="state-title" id="empty-title">No scan completed</p>
      <p class="state-copy" id="empty-copy">Use the refresh action in the view toolbar to scan this workspace.</p>
      <button type="button" class="btn-primary" id="idle-scan-btn">Scan Workspace</button>
    </section>
  </main>
`;

const SIDEBAR_SCRIPT = /* @shipsafe-js */ String.raw`
  (function () {
    'use strict';

    var SVG_NS = 'http://www.w3.org/2000/svg';
    var COPIED_RESET_MS = 1800;
    var VALID_FILTERS = { all: true, critical: true, high: true, medium: true, info: true };
    var VALID_VIEWS = { list: true, 'by-file': true };
    var REDACTED_TOKENS = ['***REDACTED_DISCORD_TOKEN***', '***REDACTED***', '[REDACTED_PRIVATE_KEY]'];

    // Minimal monochrome 16x16 Codicon-matched SVG paths (fill="currentColor")
    var ICON_PATHS = {
      error: 'M8 1a7 7 0 1 0 0 14A7 7 0 0 0 8 1zm0 13a6 6 0 1 1 0-12 6 6 0 0 1 0 12zm2.8-8.1L8.7 8l2.1 2.1-.7.7L8 8.7l-2.1 2.1-.7-.7L7.3 8 5.2 5.9l.7-.7L8 7.3l2.1-2.1.7.7z',
      warning: 'M7.56 1h.88l6.54 12.26-.44.74H1.44L1 13.26 7.56 1zM8 2.28L2.28 13H13.7L8 2.28zM8.625 12v-1h-1.25v1h1.25zm-1.25-2V6h1.25v4h-1.25z',
      info: 'M8 1a7 7 0 1 0 0 14A7 7 0 0 0 8 1zm0 13a6 6 0 1 1 0-12 6 6 0 0 1 0 12zm.5-7v5h-1V7h1zm0-2v1h-1V5h1z',
      copy: 'M4 4l1-1h5.414L14 6.586V14l-1 1H5l-1-1V4zm9 3l-3-3H5v10h8V7zM3 1L2 2v10h1V2h6V1H3z',
      check: 'M14.431 3.323l-8.47 10-.79-.036-3.35-4.77.818-.574 2.978 4.24 8.051-9.506.763.646z',
      ignore: 'M1.5 1.5l13 13-.7.7-2.2-2.2A7.8 7.8 0 0 1 8 14c-3.7 0-6.6-2.8-7.6-6 .5-1.5 1.4-2.8 2.5-3.8L.8 2.2l.7-.7zM4 5.3C3 6 2.1 7 1.6 8c.9 2.7 3.4 5 6.4 5 1 0 2-.2 2.8-.7L8.9 10.4A2.5 2.5 0 0 1 5.6 7.1L4 5.3zM8 2c3.7 0 6.6 2.8 7.6 6-.5 1.5-1.3 2.7-2.4 3.7l-.7-.7c.9-.8 1.6-1.8 2-3-.9-2.7-3.4-5-6.5-5-.8 0-1.6.2-2.4.5l-.8-.8C5.8 2.2 6.9 2 8 2z',
      lock: 'M12 7V5a4 4 0 0 0-8 0v2H3v8h10V7h-1zM5 5a3 3 0 1 1 6 0v2H5V5zm7 9H4V8h8v6z',
      chevRight: 'M6 4l4 4-4 4-.7-.7L8.6 8 5.3 4.7 6 4z',
      chevDown: 'M4 6l4 4 4-4 .7.7-4.7 4.7L3.3 6.7 4 6z',
    };

    var vscode = typeof acquireVsCodeApi === 'function' ? acquireVsCodeApi() : null;
    function byId(id) { return document.getElementById(id); }

    var liveStatusEl = byId('live-status');
    var scoreLabelEl = byId('score-label');
    var scoreCountsEl = byId('score-counts');
    var planBtnEl = byId('plan-btn');
    var coverageLineEl = byId('coverage-line');
    var errorBannerEl = byId('error-banner');
    var scanningNoteEl = byId('scanning-note');
    var controlsBarEl = byId('controls-bar');
    var filterBarEl = byId('filter-bar');
    var viewToggleEl = byId('view-toggle');
    var findingsListEl = byId('findings-list');
    var filterEmptyEl = byId('filter-empty');
    var filterEmptyTitleEl = byId('filter-empty-title');
    var resetFilterBtnEl = byId('reset-filter-btn');
    var emptyStateEl = byId('empty-state');
    var emptyTitleEl = byId('empty-title');
    var emptyCopyEl = byId('empty-copy');
    var idleScanBtnEl = byId('idle-scan-btn');

    var restored = restoreUiState();
    var activeFilter = restored.activeFilter;
    var activeView = restored.viewMode;
    var currentState = defaultState();
    var findingsById = new Map();
    var copyBtnsById = new Map();
    var expandedIds = new Set();
    var collapsedGroups = new Set();
    var copyTimers = new Map();
    var copyUntil = new Map();

    function defaultState() {
      return {
        status: 'idle',
        plan: 'free',
        filesScanned: 0,
        filesSkipped: 0,
        skipReasons: {},
        ignoredCount: 0,
        durationMs: 0,
        score: { score: 100, criticalCount: 0, highCount: 0, mediumCount: 0, infoCount: 0, totalFindings: 0, penaltyPoints: 0 },
        findings: [],
      };
    }

    function restoreUiState() {
      var out = { activeFilter: 'all', viewMode: 'list' };
      if (!vscode || typeof vscode.getState !== 'function') return out;
      try {
        var s = vscode.getState();
        if (s && typeof s === 'object') {
          if (typeof s.activeFilter === 'string' && VALID_FILTERS[s.activeFilter]) out.activeFilter = s.activeFilter;
          if (typeof s.viewMode === 'string' && VALID_VIEWS[s.viewMode]) out.viewMode = s.viewMode;
        }
      } catch (_e) {}
      return out;
    }

    function persistUiState() {
      if (!vscode || typeof vscode.setState !== 'function') return;
      try {
        var next = { activeFilter: activeFilter };
        if (activeView !== 'list') next.viewMode = activeView;
        vscode.setState(next);
      } catch (_e) {}
    }

    function makeIcon(name, extraClass) {
      var svg = document.createElementNS(SVG_NS, 'svg');
      svg.setAttribute('viewBox', '0 0 16 16');
      svg.setAttribute('width', '14');
      svg.setAttribute('height', '14');
      svg.setAttribute('fill', 'currentColor');
      svg.setAttribute('aria-hidden', 'true');
      svg.setAttribute('class', extraClass ? 'codicon-svg ' + extraClass : 'codicon-svg');
      var path = document.createElementNS(SVG_NS, 'path');
      path.setAttribute('d', ICON_PATHS[name] || ICON_PATHS.info);
      svg.appendChild(path);
      return svg;
    }

    function appendText(parent, text) {
      if (!text) return;
      if (typeof document.createTextNode === 'function') {
        parent.appendChild(document.createTextNode(text));
      } else {
        var s = document.createElement('span');
        s.textContent = text;
        parent.appendChild(s);
      }
    }

    function renderSnippet(container, text) {
      var cursor = 0;
      while (cursor < text.length) {
        var bestIdx = -1;
        var bestTok = '';
        for (var i = 0; i < REDACTED_TOKENS.length; i++) {
          var idx = text.indexOf(REDACTED_TOKENS[i], cursor);
          if (idx !== -1 && (bestIdx === -1 || idx < bestIdx)) {
            bestIdx = idx;
            bestTok = REDACTED_TOKENS[i];
          }
        }
        if (bestIdx === -1) {
          appendText(container, text.slice(cursor));
          break;
        }
        if (bestIdx > cursor) appendText(container, text.slice(cursor, bestIdx));
        var tag = document.createElement('span');
        tag.className = 'redacted-tag';
        tag.textContent = 'REDACTED';
        tag.title = bestTok;
        container.appendChild(tag);
        cursor = bestIdx + bestTok.length;
      }
    }

    function renderInlineCodeText(container, text) {
      var bt = String.fromCharCode(96);
      var cursor = 0;
      while (cursor < text.length) {
        var open = text.indexOf(bt, cursor);
        if (open === -1) { appendText(container, text.slice(cursor)); break; }
        var close = text.indexOf(bt, open + 1);
        if (close === -1) { appendText(container, text.slice(cursor)); break; }
        if (open > cursor) appendText(container, text.slice(cursor, open));
        var inner = text.slice(open + 1, close);
        if (inner.length > 0) {
          var code = document.createElement('code');
          code.className = 'inline-code';
          code.textContent = inner;
          container.appendChild(code);
        } else {
          appendText(container, bt + bt);
        }
        cursor = close + 1;
      }
    }

    function getTone(score, filesScanned) {
      if (filesScanned <= 0) return 'neutral';
      if (score >= 100) return 'safe';
      if (score >= 80) return 'medium';
      if (score >= 50) return 'high';
      return 'critical';
    }

    function formatCounts(findings) {
      var c = { all: findings.length, critical: 0, high: 0, medium: 0, info: 0 };
      for (var i = 0; i < findings.length; i++) {
        var sev = findings[i].severity;
        if (sev === 'critical') c.critical++;
        else if (sev === 'high') c.high++;
        else if (sev === 'medium') c.medium++;
        else if (sev === 'info') c.info++;
      }
      return c;
    }

    function getIncompleteNote(state) {
      var r = state.skipReasons;
      if (!r || typeof r !== 'object') return '';
      var tooLarge = typeof r['too-large'] === 'number' && r['too-large'] > 0 ? Math.floor(r['too-large']) : 0;
      var unread = typeof r['not-found'] === 'number' && r['not-found'] > 0 ? Math.floor(r['not-found']) : 0;
      var total = tooLarge + unread;
      if (total <= 0) return '';
      if (tooLarge > 0 && unread === 0) return tooLarge + ' skipped (>500 KB)';
      if (tooLarge > 0) return total + ' skipped (' + tooLarge + ' >500 KB)';
      return total + ' skipped (unreadable)';
    }

    function formatCoverageLine(state) {
      var scanned = Number.isFinite(state.filesScanned) ? state.filesScanned : 0;
      var ms = Number.isFinite(state.durationMs) ? Math.max(0, Math.round(state.durationMs)) : 0;
      var parts = [scanned + (scanned === 1 ? ' file' : ' files')];
      var incomplete = getIncompleteNote(state);
      if (incomplete) parts.push(incomplete);
      var ignored = typeof state.ignoredCount === 'number' && state.ignoredCount > 0 ? Math.floor(state.ignoredCount) : 0;
      if (ignored > 0) parts.push(ignored + ' ignored');
      parts.push(ms + 'ms');
      return parts.join(' \u00b7 ');
    }

    function setToneClass(el, tone) {
      el.classList.remove('tone-critical', 'tone-high', 'tone-medium', 'tone-safe', 'tone-neutral');
      el.classList.add('tone-' + tone);
    }

    function announce(msg) {
      if (!liveStatusEl || !msg) return;
      liveStatusEl.textContent = '';
      liveStatusEl.textContent = msg;
    }

    function renderHeader(state) {
      var isPro = state.plan === 'pro';
      if (planBtnEl) {
        planBtnEl.textContent = isPro ? 'Pro' : 'Free';
        planBtnEl.classList.toggle('is-pro', isPro);
        planBtnEl.title = isPro
          ? (state.licenseKeyMasked ? 'ShipSafe Pro (' + state.licenseKeyMasked + ')' : 'ShipSafe Pro active')
          : 'Activate ShipSafe Pro license key';
      }

      if (!scoreLabelEl || !scoreCountsEl || !coverageLineEl) return;

      if (state.status === 'idle') {
        scoreLabelEl.textContent = 'Ready';
        setToneClass(scoreLabelEl, 'neutral');
        scoreCountsEl.textContent = '';
        coverageLineEl.textContent = 'Run a workspace scan to inspect files.';
        return;
      }

      if (state.status === 'error') {
        scoreLabelEl.textContent = 'Scan Error';
        setToneClass(scoreLabelEl, 'critical');
        scoreCountsEl.textContent = '';
        coverageLineEl.textContent = 'See ShipSafe Output channel for details.';
        return;
      }

      if (state.status === 'scanning' && !state.scannedAt && state.findings.length === 0) {
        scoreLabelEl.textContent = 'Scanning...';
        setToneClass(scoreLabelEl, 'neutral');
        scoreCountsEl.textContent = '';
        coverageLineEl.textContent = 'Inspecting workspace files...';
        return;
      }

      var scanned = Number.isFinite(state.filesScanned) ? state.filesScanned : 0;
      if (scanned <= 0 && state.findings.length === 0) {
        scoreLabelEl.textContent = 'Not Assessed';
        setToneClass(scoreLabelEl, 'neutral');
        scoreCountsEl.textContent = '';
        coverageLineEl.textContent = formatCoverageLine(state);
        return;
      }

      var scoreVal = Math.max(0, Math.min(100, Math.round(state.score.score || 0)));
      setToneClass(scoreLabelEl, getTone(scoreVal, scanned));
      scoreLabelEl.textContent = 'Score: ' + scoreVal + '/100';

      var c = formatCounts(state.findings);
      var countParts = [];
      if (c.critical > 0) countParts.push(c.critical + ' Crit');
      if (c.high > 0) countParts.push(c.high + ' High');
      if (c.medium > 0) countParts.push(c.medium + ' Med');
      if (c.info > 0) countParts.push(c.info + ' Info');
      scoreCountsEl.textContent = countParts.join(' \u00b7 ');
      coverageLineEl.textContent = formatCoverageLine(state);
    }

    function renderControls(state) {
      var hasFindings = state.findings.length > 0;
      if (controlsBarEl) controlsBarEl.hidden = !hasFindings;
      if (!hasFindings) return;

      var c = formatCounts(state.findings);
      var labels = {
        all: 'All ' + c.all,
        critical: 'Crit ' + c.critical,
        high: 'High ' + c.high,
        medium: 'Med ' + c.medium,
        info: 'Info ' + c.info,
      };
      var fBtns = filterBarEl.querySelectorAll('button[data-filter]');
      for (var i = 0; i < fBtns.length; i++) {
        var b = fBtns[i];
        var key = b.getAttribute('data-filter');
        if (key === 'info') b.hidden = c.info === 0 && activeFilter !== 'info';
        var active = key === activeFilter;
        b.classList.toggle('is-active', active);
        b.setAttribute('aria-pressed', active ? 'true' : 'false');
        if (key && labels[key]) b.textContent = labels[key];
      }

      var vBtns = viewToggleEl.querySelectorAll('button[data-view]');
      for (var j = 0; j < vBtns.length; j++) {
        var vb = vBtns[j];
        var vActive = vb.getAttribute('data-view') === activeView;
        vb.classList.toggle('is-active', vActive);
        vb.setAttribute('aria-pressed', vActive ? 'true' : 'false');
      }
    }

    function sevIconName(sev) {
      if (sev === 'critical') return 'error';
      if (sev === 'high' || sev === 'medium') return 'warning';
      return 'info';
    }

    function createFindingRow(item) {
      var sev = VALID_FILTERS[item.severity] && item.severity !== 'all' ? item.severity : 'medium';
      var id = typeof item.id === 'string' ? item.id : String(item.id || '');
      var isLocked = item.locked === true;

      var row = document.createElement('article');
      row.className = 'finding-row' + (isLocked ? ' is-locked' : '');
      row.setAttribute('data-finding-id', id);

      if (isLocked) {
        var lTop = document.createElement('div');
        lTop.className = 'row-top';
        var lMeta = document.createElement('div');
        lMeta.className = 'row-meta';
        lMeta.appendChild(makeIcon('lock', 'sev-info'));
        var lRule = document.createElement('span');
        lRule.className = 'rule-id';
        lRule.textContent = item.ruleId || 'RULE';
        lMeta.appendChild(lRule);
        var lTag = document.createElement('span');
        lTag.className = 'tier-tag';
        lTag.textContent = 'PRO';
        lMeta.appendChild(lTag);
        lTop.appendChild(lMeta);
        row.appendChild(lTop);

        var lTitle = document.createElement('h3');
        lTitle.className = 'finding-title';
        lTitle.textContent = item.title || 'Pro security finding';
        row.appendChild(lTitle);

        var lFoot = document.createElement('div');
        lFoot.className = 'locked-row-footer';
        var lNote = document.createElement('span');
        lNote.className = 'locked-note';
        lNote.textContent = 'Pro rule';
        var unlockBtn = document.createElement('button');
        unlockBtn.type = 'button';
        unlockBtn.className = 'btn-secondary locked-unlock-btn';
        unlockBtn.setAttribute('data-action', 'upgrade-pro');
        unlockBtn.textContent = 'Unlock Pro';
        lFoot.appendChild(lNote);
        lFoot.appendChild(unlockBtn);
        row.appendChild(lFoot);
        return row;
      }

      var isExpanded = expandedIds.has(id);

      var top = document.createElement('div');
      top.className = 'row-top';

      var metaBtn = document.createElement('button');
      metaBtn.type = 'button';
      metaBtn.className = 'row-meta';
      metaBtn.setAttribute('data-action', 'toggle-finding');
      metaBtn.setAttribute('data-finding-id', id);
      metaBtn.setAttribute('aria-expanded', isExpanded ? 'true' : 'false');
      metaBtn.appendChild(makeIcon(sevIconName(sev), 'sev-' + sev));
      var ruleSpan = document.createElement('span');
      ruleSpan.className = 'rule-id';
      ruleSpan.textContent = item.ruleId || 'RULE';
      metaBtn.appendChild(ruleSpan);
      if (item.tier === 'pro') {
        var tierTag = document.createElement('span');
        tierTag.className = 'tier-tag';
        tierTag.textContent = 'PRO';
        metaBtn.appendChild(tierTag);
      }

      var actions = document.createElement('div');
      actions.className = 'row-actions';

      var isCopied = (copyUntil.get(id) || 0) > Date.now();
      var copyBtn = document.createElement('button');
      copyBtn.type = 'button';
      copyBtn.className = isCopied ? 'icon-btn is-copied' : 'icon-btn';
      copyBtn.setAttribute('data-action', 'copy-fix');
      copyBtn.setAttribute('data-finding-id', id);
      copyBtn.title = isCopied ? 'Copied redacted fix prompt' : 'Copy redacted fix prompt';
      copyBtn.setAttribute('aria-label', copyBtn.title);
      copyBtn.appendChild(makeIcon(isCopied ? 'check' : 'copy'));
      copyBtnsById.set(id, copyBtn);

      var ignoreBtn = document.createElement('button');
      ignoreBtn.type = 'button';
      ignoreBtn.className = 'icon-btn';
      ignoreBtn.setAttribute('data-action', 'ignore-finding');
      ignoreBtn.setAttribute('data-finding-id', id);
      ignoreBtn.title = 'Ignore finding on this line';
      ignoreBtn.setAttribute('aria-label', ignoreBtn.title);
      ignoreBtn.appendChild(makeIcon('ignore'));

      actions.appendChild(copyBtn);
      actions.appendChild(ignoreBtn);
      top.appendChild(metaBtn);
      top.appendChild(actions);
      row.appendChild(top);

      var titleBtn = document.createElement('button');
      titleBtn.type = 'button';
      titleBtn.className = 'finding-title-btn';
      titleBtn.setAttribute('data-action', 'toggle-finding');
      titleBtn.setAttribute('data-finding-id', id);
      titleBtn.setAttribute('aria-expanded', isExpanded ? 'true' : 'false');
      var titleEl = document.createElement('h3');
      titleEl.className = 'finding-title';
      titleEl.textContent = item.title || 'Security finding';
      titleBtn.appendChild(titleEl);
      row.appendChild(titleBtn);

      var lineNo = Number.isFinite(item.line) ? Math.max(1, Math.floor(item.line)) : 1;
      var locText = (item.relativePath || item.filePath || 'file') + ':' + lineNo;
      var fileBtn = document.createElement('button');
      fileBtn.type = 'button';
      fileBtn.className = 'file-link';
      fileBtn.setAttribute('data-action', 'open-finding');
      fileBtn.setAttribute('data-finding-id', id);
      fileBtn.title = locText;
      fileBtn.textContent = locText;
      row.appendChild(fileBtn);

      var rawSnippet = typeof item.snippet === 'string' ? item.snippet : '';
      var trimmed = rawSnippet.trim();
      var snipPre = document.createElement('pre');
      snipPre.className = trimmed ? 'snippet' : 'snippet is-empty';
      var snipCode = document.createElement('code');
      if (trimmed) renderSnippet(snipCode, trimmed);
      else snipCode.textContent = '(empty line)';
      snipPre.appendChild(snipCode);
      row.appendChild(snipPre);

      var drawer = document.createElement('div');
      drawer.className = 'drawer';
      drawer.hidden = !isExpanded;
      if (item.message && item.message !== item.title) {
        var msgEl = document.createElement('p');
        msgEl.className = 'drawer-text';
        renderInlineCodeText(msgEl, item.message);
        drawer.appendChild(msgEl);
      }
      if (item.explanation && item.explanation !== item.message) {
        var expEl = document.createElement('p');
        expEl.className = 'drawer-text';
        renderInlineCodeText(expEl, item.explanation);
        drawer.appendChild(expEl);
      }
      var openBtn = document.createElement('button');
      openBtn.type = 'button';
      openBtn.className = 'btn-secondary';
      openBtn.setAttribute('data-action', 'open-finding');
      openBtn.setAttribute('data-finding-id', id);
      openBtn.textContent = 'Open in Editor';
      drawer.appendChild(openBtn);
      row.appendChild(drawer);

      return row;
    }

    function renderGrouped(filtered) {
      var frag = document.createDocumentFragment();
      var order = [];
      var groups = new Map();
      for (var i = 0; i < filtered.length; i++) {
        var item = filtered[i];
        var key = item.locked === true ? 'Pro Rules (Locked)' : (item.relativePath || item.filePath || 'unknown');
        if (!groups.has(key)) { groups.set(key, []); order.push(key); }
        groups.get(key).push(item);
      }

      for (var g = 0; g < order.length; g++) {
        var gk = order[g];
        var list = groups.get(gk);
        var collapsed = collapsedGroups.has(gk);

        var wrap = document.createElement('div');
        var hdr = document.createElement('button');
        hdr.type = 'button';
        hdr.className = 'group-header';
        hdr.setAttribute('data-action', 'toggle-group');
        hdr.setAttribute('data-group-key', gk);
        hdr.setAttribute('aria-expanded', collapsed ? 'false' : 'true');
        hdr.appendChild(makeIcon(collapsed ? 'chevRight' : 'chevDown'));
        var pSpan = document.createElement('span');
        pSpan.className = 'group-path';
        pSpan.textContent = gk;
        var cSpan = document.createElement('span');
        cSpan.className = 'group-count';
        cSpan.textContent = String(list.length);
        hdr.appendChild(pSpan);
        hdr.appendChild(cSpan);
        wrap.appendChild(hdr);

        var body = document.createElement('div');
        body.hidden = collapsed;
        for (var k = 0; k < list.length; k++) {
          body.appendChild(createFindingRow(list[k]));
        }
        wrap.appendChild(body);
        frag.appendChild(wrap);
      }
      return frag;
    }

    function renderBody(state) {
      var hasFindings = state.findings.length > 0;
      if (errorBannerEl) {
        var isErr = state.status === 'error';
        errorBannerEl.hidden = !isErr;
        errorBannerEl.textContent = isErr ? (state.errorMessage || 'Scan failed.') : '';
      }
      if (scanningNoteEl) {
        scanningNoteEl.hidden = !(state.status === 'scanning' && hasFindings);
      }

      if (!hasFindings) {
        if (findingsListEl) { findingsListEl.hidden = true; findingsListEl.replaceChildren(); }
        if (filterEmptyEl) filterEmptyEl.hidden = true;
        copyBtnsById.clear();

        if (emptyStateEl && emptyTitleEl && emptyCopyEl && idleScanBtnEl) {
          emptyStateEl.hidden = false;
          if (state.status === 'scanning') {
            emptyTitleEl.textContent = 'Scanning workspace...';
            emptyCopyEl.textContent = 'Inspecting eligible local files.';
            idleScanBtnEl.hidden = true;
          } else if (state.status === 'ready') {
            var scanned = Number.isFinite(state.filesScanned) ? state.filesScanned : 0;
            if (scanned <= 0) {
              emptyTitleEl.textContent = 'Not assessed';
              emptyCopyEl.textContent = formatCoverageLine(state) + ' \u2014 no eligible files scanned.';
            } else {
              emptyTitleEl.textContent = 'No issues found across ' + scanned + (scanned === 1 ? ' scanned file' : ' scanned files');
              var incompleteClean = getIncompleteNote(state);
              emptyCopyEl.textContent = incompleteClean
                ? 'Incomplete coverage: ' + incompleteClean + '.'
                : 'Workspace is clear across all active local checks.';
            }
            idleScanBtnEl.hidden = true;
          } else {
            emptyTitleEl.textContent = 'No scan completed';
            emptyCopyEl.textContent = 'Run a scan to check for hardcoded secrets and misconfigurations.';
            idleScanBtnEl.hidden = false;
          }
        }
        return;
      }

      if (emptyStateEl) emptyStateEl.hidden = true;

      var filtered = [];
      for (var i = 0; i < state.findings.length; i++) {
        if (activeFilter === 'all' || state.findings[i].severity === activeFilter) {
          filtered.push(state.findings[i]);
        }
      }

      if (filtered.length === 0) {
        if (findingsListEl) { findingsListEl.hidden = true; findingsListEl.replaceChildren(); }
        copyBtnsById.clear();
        if (filterEmptyEl && filterEmptyTitleEl) {
          filterEmptyTitleEl.textContent = 'No ' + activeFilter + ' findings';
          filterEmptyEl.hidden = false;
        }
        return;
      }

      if (filterEmptyEl) filterEmptyEl.hidden = true;
      if (findingsListEl) {
        copyBtnsById.clear();
        if (activeView === 'by-file') {
          findingsListEl.replaceChildren(renderGrouped(filtered));
        } else {
          var frag = document.createDocumentFragment();
          for (var j = 0; j < filtered.length; j++) {
            frag.appendChild(createFindingRow(filtered[j]));
          }
          findingsListEl.replaceChildren(frag);
        }
        findingsListEl.hidden = false;
      }
    }

    function renderAll() {
      renderHeader(currentState);
      renderControls(currentState);
      renderBody(currentState);
    }

    function markCopied(id) {
      if (!id) return;
      copyUntil.set(id, Date.now() + COPIED_RESET_MS);
      var prev = copyTimers.get(id);
      if (prev) clearTimeout(prev);
      var btn = copyBtnsById.get(id);
      if (btn) {
        btn.classList.add('is-copied');
        btn.title = 'Copied redacted fix prompt';
        btn.replaceChildren(makeIcon('check'));
      }
      var timer = setTimeout(function () {
        copyTimers.delete(id);
        copyUntil.delete(id);
        var b = copyBtnsById.get(id);
        if (b) {
          b.classList.remove('is-copied');
          b.title = 'Copy redacted fix prompt';
          b.replaceChildren(makeIcon('copy'));
        }
      }, COPIED_RESET_MS);
      copyTimers.set(id, timer);
      announce('Copied redacted fix prompt to clipboard.');
    }

    function normalizeState(payload) {
      var list = Array.isArray(payload.findings)
        ? payload.findings.filter(function (e) { return Boolean(e && typeof e === 'object'); })
        : [];
      var s = payload.score && typeof payload.score === 'object' ? payload.score : {};
      return {
        status: payload.status === 'scanning' || payload.status === 'ready' || payload.status === 'error' ? payload.status : 'idle',
        plan: payload.plan === 'pro' ? 'pro' : 'free',
        licenseKeyMasked: typeof payload.licenseKeyMasked === 'string' ? payload.licenseKeyMasked : undefined,
        errorMessage: typeof payload.errorMessage === 'string' ? payload.errorMessage : undefined,
        workspaceName: typeof payload.workspaceName === 'string' ? payload.workspaceName : undefined,
        filesScanned: typeof payload.filesScanned === 'number' ? payload.filesScanned : 0,
        filesSkipped: typeof payload.filesSkipped === 'number' ? payload.filesSkipped : 0,
        skipReasons: payload.skipReasons && typeof payload.skipReasons === 'object' ? payload.skipReasons : {},
        ignoredCount: typeof payload.ignoredCount === 'number' ? payload.ignoredCount : 0,
        durationMs: typeof payload.durationMs === 'number' ? payload.durationMs : 0,
        scannedAt: typeof payload.scannedAt === 'string' ? payload.scannedAt : undefined,
        score: {
          score: typeof s.score === 'number' ? s.score : 100,
          criticalCount: typeof s.criticalCount === 'number' ? s.criticalCount : 0,
          highCount: typeof s.highCount === 'number' ? s.highCount : 0,
          mediumCount: typeof s.mediumCount === 'number' ? s.mediumCount : 0,
          infoCount: typeof s.infoCount === 'number' ? s.infoCount : 0,
          totalFindings: typeof s.totalFindings === 'number' ? s.totalFindings : list.length,
          penaltyPoints: typeof s.penaltyPoints === 'number' ? s.penaltyPoints : 0,
        },
        findings: list,
      };
    }

    function closest(target, sel) {
      var el = target && typeof target.closest === 'function'
        ? target
        : (target && target.parentElement && typeof target.parentElement.closest === 'function' ? target.parentElement : null);
      return el ? el.closest(sel) : null;
    }

    if (planBtnEl) {
      planBtnEl.addEventListener('click', function () {
        if (vscode) vscode.postMessage({ type: currentState.plan === 'pro' ? 'deactivateLicense' : 'activateLicense' });
      });
    }

    if (idleScanBtnEl) {
      idleScanBtnEl.addEventListener('click', function () {
        if (vscode) vscode.postMessage({ type: 'scanWorkspace' });
      });
    }

    if (filterBarEl) {
      filterBarEl.addEventListener('click', function (ev) {
        var btn = closest(ev.target, 'button[data-filter]');
        if (!btn) return;
        var next = btn.getAttribute('data-filter');
        if (next && VALID_FILTERS[next] && next !== activeFilter) {
          activeFilter = next;
          persistUiState();
          renderControls(currentState);
          renderBody(currentState);
        }
      });
    }

    if (viewToggleEl) {
      viewToggleEl.addEventListener('click', function (ev) {
        var btn = closest(ev.target, 'button[data-view]');
        if (!btn) return;
        var next = btn.getAttribute('data-view');
        if (next && VALID_VIEWS[next] && next !== activeView) {
          activeView = next;
          persistUiState();
          renderControls(currentState);
          renderBody(currentState);
        }
      });
    }

    if (resetFilterBtnEl) {
      resetFilterBtnEl.addEventListener('click', function () {
        activeFilter = 'all';
        persistUiState();
        renderControls(currentState);
        renderBody(currentState);
      });
    }

    if (findingsListEl) {
      findingsListEl.addEventListener('click', function (ev) {
        var btn = closest(ev.target, 'button[data-action]');
        if (!btn) return;
        var action = btn.getAttribute('data-action');

        if (action === 'toggle-group') {
          var gk = btn.getAttribute('data-group-key');
          if (!gk) return;
          if (collapsedGroups.has(gk)) collapsedGroups.delete(gk);
          else collapsedGroups.add(gk);
          renderBody(currentState);
          return;
        }

        if (action === 'upgrade-pro') {
          if (ev && typeof ev.stopPropagation === 'function') ev.stopPropagation();
          if (vscode) vscode.postMessage({ type: 'upgradeToPro' });
          return;
        }

        var id = btn.getAttribute('data-finding-id');
        if (!id) return;

        if (action === 'toggle-finding') {
          var open = !expandedIds.has(id);
          if (open) expandedIds.add(id);
          else expandedIds.delete(id);
          var rowEl = closest(btn, '.finding-row');
          if (rowEl) {
            var toggles = rowEl.querySelectorAll('button[data-action="toggle-finding"]');
            for (var i = 0; i < toggles.length; i++) toggles[i].setAttribute('aria-expanded', open ? 'true' : 'false');
            var drawerEl = rowEl.querySelector('.drawer');
            if (drawerEl) drawerEl.hidden = !open;
          }
          return;
        }

        if (ev && typeof ev.stopPropagation === 'function') ev.stopPropagation();
        var item = findingsById.get(id);
        if (!item || item.locked === true) return;

        if (action === 'open-finding' && vscode) {
          vscode.postMessage({
            type: 'openFinding',
            findingId: item.id,
            filePath: item.filePath,
            line: item.line,
            column: item.column,
            endLine: item.endLine,
            endColumn: item.endColumn,
          });
        } else if (action === 'copy-fix') {
          if (vscode) vscode.postMessage({ type: 'copyFixPrompt', findingId: item.id });
          markCopied(item.id);
        } else if (action === 'ignore-finding' && vscode) {
          vscode.postMessage({ type: 'ignoreFinding', findingId: item.id });
        }
      });
    }

    window.addEventListener('message', function (ev) {
      var msg = ev.data;
      if (!msg || typeof msg !== 'object') return;
      if (msg.type === 'state' && msg.payload && typeof msg.payload === 'object') {
        currentState = normalizeState(msg.payload);
        findingsById.clear();
        for (var i = 0; i < currentState.findings.length; i++) {
          var entry = currentState.findings[i];
          findingsById.set(typeof entry.id === 'string' ? entry.id : String(entry.id || ''), entry);
        }
        renderAll();
      } else if (msg.type === 'copied' && msg.scope === 'single' && typeof msg.findingId === 'string') {
        markCopied(msg.findingId);
      }
    });

    function boot() {
      renderAll();
      if (vscode) vscode.postMessage({ type: 'ready' });
    }

    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
    else boot();
  })();
`;

/** Build the complete, CSP-locked HTML document for the ShipSafe sidebar Webview. */
export function buildSidebarWebviewHtml(
  webview: Pick<vscode.Webview, 'cspSource'>,
  nonce: string
): string {
  const safeNonce = escapeHtml(nonce);
  const csp = buildSidebarCsp(webview.cspSource, nonce);
  return `<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8" /><meta name="viewport" content="width=device-width, initial-scale=1.0" /><meta http-equiv="Content-Security-Policy" content="${csp}" /><title>ShipSafe</title><style nonce="${safeNonce}">${SIDEBAR_STYLE}</style></head><body>${SIDEBAR_BODY}<script nonce="${safeNonce}">${SIDEBAR_SCRIPT}</script></body></html>`;
}
