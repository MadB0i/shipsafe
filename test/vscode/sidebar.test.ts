import assert from 'node:assert/strict';
import * as fs from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, beforeEach, describe, it } from 'node:test';
import * as vm from 'node:vm';
import type * as vscode from 'vscode';
import {
  CHECKOUT_URL,
  EXPECTED_PRODUCT_ID,
  LICENSE_DEACTIVATE_URL,
  LICENSE_KEY_SECRET_STORAGE_KEY,
  LICENSE_SECRET_STORAGE_KEY,
  PRO_PRICE_LABEL,
} from '../../src/licensing/config';
import type { Finding, ScanResult } from '../../src/types';
import {
  buildSidebarCsp,
  buildSidebarWebviewHtml,
  escapeHtml,
  generateNonce,
  getScoreVerdict,
} from '../../src/vscode/webviewHtml';
import {
  createMockWebviewView,
  getMockVscodeState,
  installVscodeMock,
  MockPosition,
  MockUri,
  resetMockVscode,
  resolveMockWebviewView,
} from './mockVscode';

installVscodeMock();

const { activate, deactivate } = require('../../src/extension') as typeof import('../../src/extension');
const {
  SHIPSAFE_SIDEBAR_VIEW_ID,
  ShipSafeSidebarProvider,
  toSidebarFindingItem,
} = require('../../src/vscode/sidebarProvider') as typeof import('../../src/vscode/sidebarProvider');

const REPO_ROOT = path.resolve(__dirname, '../../..');

class MockClassList {
  private readonly tokens = new Set<string>();

  setFromString(className: string): void {
    this.tokens.clear();
    for (const part of className.trim().split(/\s+/)) {
      if (part) {
        this.tokens.add(part);
      }
    }
  }

  add(...names: string[]): void {
    for (const name of names) {
      if (name) {
        this.tokens.add(name);
      }
    }
  }

  remove(...names: string[]): void {
    for (const name of names) {
      this.tokens.delete(name);
    }
  }

  toggle(name: string, force?: boolean): boolean {
    if (force === true) {
      this.tokens.add(name);
      return true;
    }
    if (force === false) {
      this.tokens.delete(name);
      return false;
    }
    if (this.tokens.has(name)) {
      this.tokens.delete(name);
      return false;
    }
    this.tokens.add(name);
    return true;
  }

  contains(name: string): boolean {
    return this.tokens.has(name);
  }

  toString(): string {
    return Array.from(this.tokens).join(' ');
  }
}

class MockDomNode {
  parentElement: MockDomElement | null = null;
  readonly childNodes: MockDomNode[] = [];
  readonly attributes = new Map<string, string>();
  readonly listeners = new Map<string, Array<(event: unknown) => void>>();
  readonly classList = new MockClassList();
  hidden = false;
  disabled = false;
  type = '';
  title = '';
  private _text = '';

  constructor(
    public readonly tagName: string,
    public readonly namespaceURI = 'http://www.w3.org/1999/xhtml'
  ) {}

  get id(): string {
    return this.attributes.get('id') ?? '';
  }

  set id(value: string) {
    this.attributes.set('id', String(value));
  }

  get className(): string {
    return this.classList.toString();
  }

  set className(value: string) {
    this.classList.setFromString(String(value));
    this.attributes.set('class', this.classList.toString());
  }

  get textContent(): string {
    if (this.childNodes.length === 0) {
      return this._text;
    }
    return this._text + this.childNodes.map((child) => child.textContent).join('');
  }

  set textContent(value: string) {
    // Strictly stores text; never parses HTML markup.
    this.childNodes.length = 0;
    this._text = String(value);
  }

  get children(): MockDomElement[] {
    return this.childNodes.filter((n): n is MockDomElement => n instanceof MockDomElement);
  }

  setAttribute(name: string, value: string): void {
    const key = name.toLowerCase();
    const str = String(value);
    this.attributes.set(key, str);
    if (key === 'class') {
      this.classList.setFromString(str);
    } else if (key === 'hidden') {
      this.hidden = true;
    } else if (key === 'title') {
      this.title = str;
    }
  }

  getAttribute(name: string): string | null {
    return this.attributes.get(name.toLowerCase()) ?? null;
  }

  appendChild<T extends MockDomNode>(child: T): T {
    if (child.tagName === '#fragment') {
      for (const grandChild of [...child.childNodes]) {
        this.appendChild(grandChild);
      }
      child.childNodes.length = 0;
      return child;
    }
    child.parentElement = this as unknown as MockDomElement;
    this.childNodes.push(child);
    return child;
  }

  replaceChildren(...nodes: MockDomNode[]): void {
    this.childNodes.length = 0;
    this._text = '';
    for (const node of nodes) {
      this.appendChild(node);
    }
  }

  addEventListener(type: string, listener: (event: unknown) => void): void {
    const list = this.listeners.get(type) ?? [];
    list.push(listener);
    this.listeners.set(type, list);
  }

  dispatchEvent(event: { type: string; target?: unknown }): { stopPropagationCalled: boolean } {
    const target = event.target ?? this;
    let propagationStopped = false;
    const evt = {
      ...event,
      target,
      stopPropagation() {
        propagationStopped = true;
      },
    };
    let cursor: MockDomNode | null = this;
    while (cursor && !propagationStopped) {
      const list = cursor.listeners.get(event.type) ?? [];
      for (const listener of list) {
        listener(evt);
      }
      cursor = cursor.parentElement;
    }
    return { stopPropagationCalled: propagationStopped };
  }

  matchesSelector(selector: string): boolean {
    const attrMatch = selector.match(/^([a-z0-9-]+)?\[([a-z0-9-]+)(?:="([^"]*)")?\]$/i);
    if (attrMatch) {
      const [, tag, attr, expected] = attrMatch;
      if (tag && this.tagName.toLowerCase() !== tag.toLowerCase()) {
        return false;
      }
      const actual = this.getAttribute(attr);
      if (actual === null) {
        return false;
      }
      return expected === undefined || actual === expected;
    }
    if (selector.startsWith('.')) {
      const requiredClasses = selector.slice(1).split('.').filter(Boolean);
      return (
        requiredClasses.length > 0 &&
        requiredClasses.every((cls) => this.classList.contains(cls))
      );
    }
    if (selector.startsWith('#')) {
      return this.id === selector.slice(1);
    }
    return this.tagName.toLowerCase() === selector.toLowerCase();
  }

  closest(selector: string): MockDomElement | null {
    let cursor: MockDomNode | null = this;
    while (cursor) {
      if (cursor instanceof MockDomElement && cursor.matchesSelector(selector)) {
        return cursor;
      }
      cursor = cursor.parentElement;
    }
    return null;
  }

  querySelectorAll(selector: string): MockDomElement[] {
    const results: MockDomElement[] = [];
    const visit = (node: MockDomNode): void => {
      for (const child of node.childNodes) {
        if (child instanceof MockDomElement) {
          if (child.matchesSelector(selector)) {
            results.push(child);
          }
          visit(child);
        }
      }
    };
    visit(this);
    return results;
  }

  querySelector(selector: string): MockDomElement | null {
    return this.querySelectorAll(selector)[0] ?? null;
  }
}

class MockDomElement extends MockDomNode {}

function parseStaticBodyIntoDom(bodyHtml: string): MockDomElement {
  const root = new MockDomElement('body');
  const stack: MockDomElement[] = [root];
  const tokenRegex = /<(\/?)([a-zA-Z0-9-]+)([^>]*?)(\/?)>|([^<]+)/g;

  for (const match of bodyHtml.matchAll(tokenRegex)) {
    const [, closingSlash, rawTag, rawAttrs, selfClosingSlash, text] = match;
    if (text !== undefined) {
      const trimmed = text.replace(/\s+/g, ' ');
      if (trimmed.trim().length > 0) {
        const current = stack[stack.length - 1];
        current.textContent = (current.textContent ? `${current.textContent} ` : '') + trimmed.trim();
      }
      continue;
    }

    const tag = rawTag.toLowerCase();
    if (closingSlash) {
      while (stack.length > 1) {
        const popped = stack.pop();
        if (popped?.tagName === tag) {
          break;
        }
      }
      continue;
    }

    const el = new MockDomElement(tag);
    for (const attrMatch of rawAttrs.matchAll(/([a-zA-Z0-9-]+)(?:="([^"]*)")?/g)) {
      const [, attrName, attrVal] = attrMatch;
      if (attrName) {
        el.setAttribute(attrName, attrVal ?? '');
      }
    }
    stack[stack.length - 1].appendChild(el);

    if (!selfClosingSlash) {
      stack.push(el);
    }
  }

  return root;
}

function createWebviewDomHarness(html: string) {
  const bodyMatch = html.match(/<body>([\s\S]*?)<script\b[^>]*>([\s\S]*?)<\/script>/);
  assert.ok(bodyMatch, 'Expected <body> and <script> in Webview HTML');
  const [, bodyHtml, scriptBody] = bodyMatch;

  const bodyEl = parseStaticBodyIntoDom(bodyHtml);
  const windowListeners = new Map<string, Array<(event: unknown) => void>>();
  const postedToExtension: unknown[] = [];
  let persistedState: unknown = undefined;

  const documentObj = {
    readyState: 'complete',
    createElement(tag: string) {
      return new MockDomElement(tag.toLowerCase());
    },
    createElementNS(ns: string, tag: string) {
      return new MockDomElement(tag.toLowerCase(), ns);
    },
    createTextNode(text: string) {
      const node = new MockDomNode('#text');
      node.textContent = text;
      return node;
    },
    createDocumentFragment() {
      return new MockDomElement('#fragment');
    },
    getElementById(id: string) {
      return bodyEl.querySelector(`#${id}`);
    },
    addEventListener() {
      // Document is already complete.
    },
  };

  const windowObj = {
    addEventListener(type: string, listener: (event: unknown) => void) {
      const list = windowListeners.get(type) ?? [];
      list.push(listener);
      windowListeners.set(type, list);
    },
  };

  const sandbox = {
    document: documentObj,
    window: windowObj,
    Element: MockDomElement,
    Map,
    Math,
    Number,
    String,
    Boolean,
    Array,
    Object,
    Date,
    setTimeout,
    clearTimeout,
    acquireVsCodeApi() {
      return {
        postMessage(msg: unknown) {
          postedToExtension.push(msg);
        },
        getState() {
          return persistedState;
        },
        setState(next: unknown) {
          persistedState = next;
        },
      };
    },
  };

  vm.runInNewContext(scriptBody, sandbox, { timeout: 2000 });

  return {
    bodyEl,
    documentObj,
    postedToExtension,
    getPersistedState: () => persistedState,
    sendFromExtension(message: unknown) {
      for (const listener of windowListeners.get('message') ?? []) {
        listener({ data: message });
      }
    },
  };
}

function collectAllElements(root: MockDomNode): MockDomElement[] {
  const out: MockDomElement[] = [];
  const visit = (node: MockDomNode): void => {
    for (const child of node.childNodes) {
      if (child instanceof MockDomElement) {
        out.push(child);
        visit(child);
      }
    }
  };
  visit(root);
  return out;
}

function makeFinding(overrides: Partial<Finding> = {}): Finding {
  return {
    id: 'SS-SEC-001:src/client.ts:3:13',
    ruleId: 'SS-SEC-001',
    title: 'Hardcoded OpenAI API Key',
    severity: 'critical',
    category: 'secrets',
    tier: 'free',
    filePath: path.resolve('src/client.ts'),
    relativePath: 'src/client.ts',
    line: 3,
    column: 13,
    endLine: 3,
    endColumn: 40,
    snippet: 'const key = "sk-proj-***REDACTED***";',
    message: 'OpenAI API key detected in source code.',
    explanation: 'API keys should live in server-side environment variables.',
    fixPrompt: 'Replace with process.env.OPENAI_API_KEY.',
    ...overrides,
  };
}

function makeScanResult(
  findings: Finding[],
  overrides: Partial<ScanResult> = {}
): ScanResult {
  const criticalCount = findings.filter((f) => f.severity === 'critical').length;
  const highCount = findings.filter((f) => f.severity === 'high').length;
  const mediumCount = findings.filter((f) => f.severity === 'medium').length;
  const penaltyPoints = criticalCount * 20 + highCount * 10 + mediumCount * 4;
  return {
    workspaceRoot: path.resolve('.'),
    mode: 'workspace',
    scannedAt: '2026-11-29T08:13:33Z',
    durationMs: 18,
    filesScanned: 6,
    filesSkipped: 0,
    ruleCount: 20,
    findings,
    score: {
      score: Math.max(0, 100 - penaltyPoints),
      criticalCount,
      highCount,
      mediumCount,
      totalFindings: findings.length,
      penaltyPoints,
    },
    ...overrides,
  };
}

describe('Manifest and Activity Bar icon verification', () => {
  it('registers shipsafe Activity Bar container, dashboard view, Marketplace metadata, and all 10 commands in package.json', async () => {
    const pkgRaw = await fs.readFile(path.join(REPO_ROOT, 'package.json'), 'utf8');
    const pkg = JSON.parse(pkgRaw) as {
      icon?: string;
      galleryBanner?: { color?: string; theme?: string };
      keywords?: string[];
      repository?: { type?: string; url?: string };
      homepage?: string;
      bugs?: { url?: string };
      contributes: {
        viewsContainers: { activitybar: Array<{ id: string; title: string; icon: string }> };
        views: Record<string, Array<{ type: string; id: string; name: string }>>;
        commands: Array<{ command: string; title: string }>;
      };
    };

    assert.equal(pkg.icon, 'media/icon.png');
    assert.deepEqual(pkg.galleryBanner, { color: '#080C12', theme: 'dark' });
    assert.ok(Array.isArray(pkg.keywords) && pkg.keywords.length >= 5);
    assert.equal(pkg.repository?.type, 'git');
    assert.match(pkg.repository?.url ?? '', /^https:\/\/github\.com\//);
    assert.equal(pkg.homepage, 'https://madb0i.github.io/shipsafe/');
    assert.match(pkg.bugs?.url ?? '', /^https:\/\/github\.com\//);

    const container = pkg.contributes.viewsContainers.activitybar.find(
      (entry) => entry.id === 'shipsafe'
    );
    assert.ok(container, 'Missing shipsafe activitybar container');
    assert.equal(container.icon, 'media/shipsafe-icon.svg');

    const view = pkg.contributes.views.shipsafe?.find(
      (entry) => entry.id === 'shipsafe.dashboard'
    );
    assert.ok(view, 'Missing shipsafe.dashboard view');
    assert.equal(view.type, 'webview');

    const menus = (pkg.contributes as unknown as {
      menus?: {
        'view/title'?: Array<{ command: string; when?: string }>;
        'editor/context'?: Array<{ command: string; when?: string }>;
      };
    }).menus;
    assert.ok(menus?.['view/title']?.length === 4, 'Expected 4 view/title actions');
    assert.ok(menus?.['editor/context']?.length === 3, 'Expected 3 editor/context actions');

    const registeredCommands = new Set(pkg.contributes.commands.map((c) => c.command));
    const expectedCommands = [
      'shipsafe.scanWorkspace',
      'shipsafe.scanCurrentFile',
      'shipsafe.copyFixPrompt',
      'shipsafe.ignoreFinding',
      'shipsafe.openDashboard',
      'shipsafe.copyAllFixPrompts',
      'shipsafe.exportReport',
      'shipsafe.activateLicense',
      'shipsafe.deactivateLicense',
      'shipsafe.upgradeToPro',
      'shipsafe.installPreCommitHook',
    ];
    assert.equal(registeredCommands.size, expectedCommands.length);
    for (const expectedCommand of expectedCommands) {
      assert.equal(
        registeredCommands.has(expectedCommand),
        true,
        `Missing command ${expectedCommand} in package.json`
      );
    }
  });

  it('ships media/icon.png as a valid 256x256 PNG and media/shipsafe-icon.svg with 24x24 viewBox', async () => {
    const pngBuf = await fs.readFile(path.join(REPO_ROOT, 'media', 'icon.png'));
    assert.ok(pngBuf.length > 24);
    assert.deepEqual(
      [...pngBuf.subarray(0, 8)],
      [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a],
      'Expected valid PNG magic bytes in media/icon.png'
    );
    assert.equal(pngBuf.subarray(12, 16).toString('ascii'), 'IHDR');
    assert.equal(pngBuf.readUInt32BE(16), 256, 'Expected media/icon.png width = 256');
    assert.equal(pngBuf.readUInt32BE(20), 256, 'Expected media/icon.png height = 256');

    const iconPath = path.join(REPO_ROOT, 'media', 'shipsafe-icon.svg');
    const svg = await fs.readFile(iconPath, 'utf8');

    assert.match(svg, /viewBox="0 0 24 24"/);
    assert.match(svg, /width="24"/);
    assert.match(svg, /height="24"/);
    assert.match(svg, /currentColor/);
    assert.equal(/linearGradient|radialGradient|feDropShadow/i.test(svg), false);
    assert.equal(/#[0-9a-fA-F]{3,8}\b/.test(svg), false);
    assert.equal(/<script\b/i.test(svg), false);
    assert.equal(/\bon[a-z]+\s*=/i.test(svg), false);
    const urls = svg.match(/https?:\/\/[^\s"'`<>)]+/gi) ?? [];
    assert.deepEqual(
      urls.filter((url) => url !== 'http://www.w3.org/2000/svg'),
      []
    );
    assert.equal(/javascript:/i.test(svg), false);
  });
});

describe('buildSidebarWebviewHtml CSP, XSS & script syntax checks', () => {
  it('enforces exact CSP header, matching nonces, zero unsafe sinks/handlers, and valid JS syntax', async () => {
    const nonce = generateNonce();
    assert.ok(nonce.length >= 16);
    const cspSource = 'vscode-webview://shipsafe-origin';
    const html = buildSidebarWebviewHtml({ cspSource }, nonce);

    const expectedCsp =
      `default-src 'none'; style-src ${cspSource} 'nonce-${nonce}'; script-src 'nonce-${nonce}'; img-src ${cspSource} data:;`;
    assert.equal(buildSidebarCsp(cspSource, nonce), expectedCsp);
    assert.ok(
      html.includes(`<meta http-equiv="Content-Security-Policy" content="${expectedCsp}" />`)
    );
    assert.ok(html.includes(`<style nonce="${nonce}">`));
    assert.ok(html.includes(`<script nonce="${nonce}">`));

    // Verify no inline event handlers, dangerous DOM/eval sinks, or external URLs
    assert.equal(/\bon[a-z]+\s*=/i.test(html), false, 'Found inline event handler attribute');
    assert.equal(/\binnerHTML\b/.test(html), false, 'Found innerHTML');
    assert.equal(/\bouterHTML\b/.test(html), false, 'Found outerHTML');
    assert.equal(/\binsertAdjacentHTML\b/.test(html), false, 'Found insertAdjacentHTML');
    assert.equal(/\bdocument\.write\b/.test(html), false, 'Found document.write');
    assert.equal(/\beval\s*\(/.test(html), false, 'Found eval(');
    assert.equal(/\bnew\s+Function\b/.test(html), false, 'Found new Function');

    const urls = html.match(/https?:\/\/[^\s"'`<>)]+/gi) ?? [];
    assert.deepEqual(
      urls.filter((url) => url !== 'http://www.w3.org/2000/svg'),
      [],
      `Unexpected external URL(s) in Webview HTML: ${urls.join(', ')}`
    );

    // Verify embedded client JS parses cleanly
    const scriptMatch = html.match(/<script\b[^>]*>([\s\S]*?)<\/script>/);
    assert.ok(scriptMatch);
    assert.doesNotThrow(() => new Function(scriptMatch[1]));

    // Verify helper functions
    assert.equal(escapeHtml(`&<>"'`), '&amp;&lt;&gt;&quot;&#39;');
    assert.equal(getScoreVerdict(100).label, 'READY TO SHIP');
    assert.equal(getScoreVerdict(80).label, 'ALMOST READY');
    assert.equal(getScoreVerdict(50).label, 'FIX BEFORE LAUNCH');
    assert.equal(getScoreVerdict(49).label, 'DO NOT SHIP');
    assert.equal(getScoreVerdict(Number.NaN).label, 'DO NOT SHIP');

    // Verify source file itself contains zero dangerous sinks or AI-slop styling
    const sourceTs = await fs.readFile(
      path.join(REPO_ROOT, 'src', 'vscode', 'webviewHtml.ts'),
      'utf8'
    );
    assert.equal(/\binnerHTML\b|\bouterHTML\b|\binsertAdjacentHTML\b|\bdocument\.write\b/.test(sourceTs), false);
    assert.equal(/#[0-9a-fA-F]{3,8}\b/.test(sourceTs), false, 'Hardcoded hex color found in webviewHtml.ts');
    assert.equal(/\brgba?\(/.test(sourceTs), false, 'Hardcoded rgb/rgba color found in webviewHtml.ts');
    assert.equal(/radial-gradient|linear-gradient/.test(sourceTs), false, 'Gradient found in webviewHtml.ts');
    assert.equal(/box-shadow|drop-shadow|backdrop-filter/.test(sourceTs), false, 'Shadow/blur found in webviewHtml.ts');
    assert.equal(/@keyframes/.test(sourceTs), false, 'Keyframes animation found in webviewHtml.ts');
    assert.equal(/[✦🔒🛡🚀✅⚠]|\\ud83d|\\u2726/.test(sourceTs), false, 'Emoji/sparkle glyph found in webviewHtml.ts');
    assert.ok(sourceTs.includes('body.vscode-high-contrast'), 'Missing High Contrast theme support');
    assert.ok(sourceTs.includes('body.vscode-high-contrast-light'), 'Missing High Contrast Light theme support');
  });
});

describe('ShipSafeSidebarProvider unit and message round-trip suite', () => {
  beforeEach(() => {
    resetMockVscode();
  });

  it('configures secure Webview options, handles all typed messages, ignores malformed messages, and redacts errors', async () => {
    const calls: Array<{ action: string; arg?: unknown }> = [];
    const extensionUri = MockUri.file(REPO_ROOT) as unknown as vscode.Uri;

    const provider = new ShipSafeSidebarProvider(extensionUri, {
      onScanWorkspace() {
        calls.push({ action: 'scanWorkspace' });
      },
      onOpenFinding(payload) {
        calls.push({ action: 'openFinding', arg: payload });
      },
      onCopyFixPrompt(findingId) {
        calls.push({ action: 'copyFixPrompt', arg: findingId });
      },
      onCopyAllFixPrompts() {
        calls.push({ action: 'copyAllFixPrompts' });
      },
      onExportReport() {
        calls.push({ action: 'exportReport' });
      },
      onHandlerError(action, err) {
        calls.push({ action: `error:${action}`, arg: String(err) });
      },
    });

    const view = createMockWebviewView(SHIPSAFE_SIDEBAR_VIEW_ID, 'vscode-webview://custom-origin');
    provider.resolveWebviewView(
      view as unknown as vscode.WebviewView,
      {} as vscode.WebviewViewResolveContext,
      {} as vscode.CancellationToken
    );

    assert.equal(view.webview.options.enableScripts, true);
    assert.equal(
      view.webview.options.localResourceRoots?.[0]?.fsPath,
      path.join(REPO_ROOT, 'media')
    );
    assert.ok(view.webview.html.includes('vscode-webview://custom-origin'));
    assert.equal(view.webview.postedMessages.length, 1);
    assert.deepEqual((view.webview.postedMessages[0] as { type: string }).type, 'state');

    // Valid round-trips
    view.webview.fireMessage({ type: 'ready' });
    assert.equal(view.webview.postedMessages.length, 2);

    view.webview.fireMessage({ type: 'scanWorkspace' });
    view.webview.fireMessage({ type: 'copyFixPrompt', findingId: 'f-1' });
    view.webview.fireMessage({ type: 'copyAllFixPrompts' });
    view.webview.fireMessage({ type: 'exportReport' });
    view.webview.fireMessage({
      type: 'openFinding',
      findingId: 'f-1',
      filePath: path.join(REPO_ROOT, 'src', 'a.ts'),
      line: 10,
      column: 4,
      endLine: 10,
      endColumn: 20,
    });

    assert.deepEqual(
      calls.map((c) => c.action),
      ['scanWorkspace', 'copyFixPrompt', 'copyAllFixPrompts', 'exportReport', 'openFinding']
    );

    // Malformed / invalid messages must be silently ignored
    const countBefore = calls.length;
    for (const badMessage of [
      null,
      undefined,
      'scanWorkspace',
      123,
      {},
      { type: 'unknownAction' },
      { type: 'copyFixPrompt', findingId: '' },
      { type: 'copyFixPrompt', findingId: 42 },
      { type: 'openFinding', findingId: '', filePath: 'a.ts', line: 1, column: 1 },
      { type: 'openFinding', findingId: 'f-1', filePath: '', line: 1, column: 1 },
      { type: 'openFinding', findingId: 'f-1', filePath: 'a.ts', line: Number.NaN, column: 1 },
      { type: 'openFinding', findingId: 'f-1', filePath: 'a.ts', line: 1, column: Number.POSITIVE_INFINITY },
      { type: 'openFinding', findingId: 'f-1', filePath: 'a.ts', line: 1, column: 1, endLine: Number.NaN },
    ]) {
      view.webview.fireMessage(badMessage);
    }
    assert.equal(calls.length, countBefore);

    // State helpers & secret redaction
    const rawSecret = ['sk', 'proj', 'SidebarErrorSecret1234567890abcd'].join('-');
    provider.setError(`Scan failed near ${rawSecret}`, 'demo-app');
    const errorState = provider.getLatestState();
    assert.equal(errorState.status, 'error');
    assert.equal(errorState.errorMessage?.includes(rawSecret), false);
    assert.ok(errorState.errorMessage?.includes('sk-proj-***REDACTED***'));

    const finding = makeFinding({
      snippet: `const k = "${rawSecret}";`,
      message: `Leaked ${rawSecret}`,
      explanation: `Rotate ${rawSecret} immediately.`,
    });
    provider.updateFromScan(makeScanResult([finding]), 'demo-app');
    const readyState = provider.getLatestState();
    assert.equal(readyState.status, 'ready');
    assert.equal(readyState.findings.length, 1);
    assert.equal(readyState.findings[0].locked, false);
    assert.equal((readyState.findings[0].snippet ?? '').includes(rawSecret), false);
    assert.equal((readyState.findings[0].message ?? '').includes(rawSecret), false);
    assert.equal((readyState.findings[0].explanation ?? '').includes(rawSecret), false);
    assert.equal('fixPrompt' in readyState.findings[0], false);

    provider.notifyCopied('single', finding.id);
    assert.deepEqual(view.webview.postedMessages.at(-1), {
      type: 'copied',
      scope: 'single',
      findingId: finding.id,
    });

    assert.equal(provider.reveal(true), true);
    assert.deepEqual(view.showCalls, [{ preserveFocus: true }]);

    view.fireDispose();
    assert.equal(provider.reveal(false), false);

    provider.dispose();
  });
});

describe('Webview XSS & Injection Red-Team Verification (live client JS in vm DOM)', () => {
  it('renders XSS payloads purely as inert textContent with zero injected HTML/SVG/script/event attributes', () => {
    const nonce = generateNonce();
    const html = buildSidebarWebviewHtml({ cspSource: 'vscode-webview://redteam' }, nonce);
    const harness = createWebviewDomHarness(html);

    assert.deepEqual(JSON.parse(JSON.stringify(harness.postedToExtension)), [{ type: 'ready' }]);

    const xssRelPath = '<script>alert(1)</script>.ts';
    const xssFilePath = `/repo/${xssRelPath}`;
    const xssSnippet = '"><img src=x onerror=alert(1)>***REDACTED_DISCORD_TOKEN***';
    const xssTitle = '"><svg onload=alert(1)>';
    const xssMessage = '<iframe src="javascript:alert(1)">';
    const xssBacktickPayload = '<img src=x onerror=alert(1)>';
    const xssExplanation = `XSS explanation \`${xssBacktickPayload}\` and <script>alert(2)</script> \`unclosed`;

    const maliciousFinding = {
      id: 'SS-CFG-006:xss:1:1',
      ruleId: 'SS-CFG-006',
      title: xssTitle,
      severity: 'critical' as const,
      category: 'misconfig' as const,
      tier: 'pro' as const,
      filePath: xssFilePath,
      relativePath: xssRelPath,
      line: 7,
      column: 3,
      endLine: 7,
      endColumn: 25,
      snippet: xssSnippet,
      message: xssMessage,
      explanation: xssExplanation,
    };

    harness.sendFromExtension({
      type: 'state',
      payload: {
        status: 'ready',
        plan: 'pro',
        workspaceName: '<script>alert("ws")</script>',
        filesScanned: 3,
        durationMs: 11,
        scannedAt: '2026-11-29T08:13:33Z',
        score: {
          score: 80,
          criticalCount: 1,
          highCount: 0,
          mediumCount: 0,
          totalFindings: 1,
          penaltyPoints: 20,
        },
        findings: [maliciousFinding],
      },
    });

    const assertZeroInjectedElements = (root: MockDomNode): void => {
      const allElements = collectAllElements(root);
      for (const el of allElements) {
        assert.notEqual(el.tagName, 'script', 'Injected <script> tag found');
        assert.notEqual(el.tagName, 'img', 'Injected <img> tag found');
        assert.notEqual(el.tagName, 'iframe', 'Injected <iframe> tag found');
        if (el.tagName === 'svg') {
          assert.ok(
            (el.getAttribute('class') ?? '').startsWith('codicon-svg'),
            `Unexpected <svg> element found: ${el.getAttribute('class')}`
          );
        }
        for (const attrName of el.attributes.keys()) {
          assert.equal(
            attrName.startsWith('on'),
            false,
            `Unexpected event handler attribute "${attrName}" on <${el.tagName}>`
          );
        }
      }
    };

    const findingsListEl = harness.documentObj.getElementById('findings-list');
    assert.ok(findingsListEl);
    const card = findingsListEl.querySelector('article');
    assert.ok(card);

    // Inspect every element inside findingsListEl to ensure ZERO injected tags or event handlers
    assertZeroInjectedElements(findingsListEl);

    // Verify all malicious payloads were preserved verbatim as inert text (with redacted tag for token)
    const cardText = card.textContent;
    assert.ok(cardText.includes(xssTitle));
    assert.ok(cardText.includes(xssMessage));
    assert.ok(cardText.includes(xssRelPath));
    assert.ok(cardText.includes('"><img src=x onerror=alert(1)>'));
    assert.equal(card.querySelectorAll('.redacted-tag').length, 1);
    assert.ok(cardText.includes(xssBacktickPayload));

    // Verify backticked XSS inside explanation rendered strictly as inert <code class="inline-code"> textContent
    const drawer = card.querySelector('.drawer');
    assert.ok(drawer);
    assert.equal(drawer.hidden, true);
    const inlineCodeNodes = drawer.querySelectorAll('.inline-code');
    assert.equal(inlineCodeNodes.length, 1);
    assert.equal(inlineCodeNodes[0].textContent, xssBacktickPayload);
    assert.ok(drawer.textContent.includes('<script>alert(2)</script>'));
    assert.ok(drawer.textContent.includes('`unclosed'));

    // Verify stopPropagation behavior: action buttons (open-finding, copy-fix, ignore-finding)
    // do not toggle the drawer, whereas toggle-finding toggles the drawer
    const metaToggleBtn = card.querySelector('button[data-action="toggle-finding"]');
    assert.ok(metaToggleBtn);
    assert.equal(metaToggleBtn.getAttribute('aria-expanded'), 'false');

    const openBtn = findingsListEl.querySelector('button[data-action="open-finding"]');
    assert.ok(openBtn);
    const openDispatch = openBtn.dispatchEvent({ type: 'click', target: openBtn });
    assert.equal(openDispatch.stopPropagationCalled, true);
    assert.equal(metaToggleBtn.getAttribute('aria-expanded'), 'false');
    assert.equal(drawer.hidden, true);

    const copyBtn = findingsListEl.querySelector('button[data-action="copy-fix"]');
    assert.ok(copyBtn);
    const copyDispatch = copyBtn.dispatchEvent({ type: 'click', target: copyBtn });
    assert.equal(copyDispatch.stopPropagationCalled, true);
    assert.equal(copyBtn.classList.contains('is-copied'), true);
    assert.equal(metaToggleBtn.getAttribute('aria-expanded'), 'false');
    assert.equal(drawer.hidden, true);

    const ignoreBtn = findingsListEl.querySelector('button[data-action="ignore-finding"]');
    assert.ok(ignoreBtn);
    const ignoreDispatch = ignoreBtn.dispatchEvent({ type: 'click', target: ignoreBtn });
    assert.equal(ignoreDispatch.stopPropagationCalled, true);
    assert.equal(drawer.hidden, true);

    const toggleDispatch = metaToggleBtn.dispatchEvent({ type: 'click', target: metaToggleBtn });
    assert.equal(toggleDispatch.stopPropagationCalled, false);
    assert.equal(metaToggleBtn.getAttribute('aria-expanded'), 'true');
    assert.equal(drawer.hidden, false);
    assertZeroInjectedElements(findingsListEl);

    const drawerOpenBtn = drawer.querySelector('button[data-action="open-finding"]');
    assert.ok(drawerOpenBtn);
    const drawerOpenDispatch = drawerOpenBtn.dispatchEvent({ type: 'click', target: drawerOpenBtn });
    assert.equal(drawerOpenDispatch.stopPropagationCalled, true);
    assert.equal(drawer.hidden, false);

    // Verify By File group header XSS (<script>alert(1)</script>.ts) renders strictly as inert text
    const byFileBtn = harness.bodyEl.querySelector('button[data-view="by-file"]');
    assert.ok(byFileBtn);
    byFileBtn.dispatchEvent({ type: 'click', target: byFileBtn });
    assertZeroInjectedElements(findingsListEl);

    const xssGroupHeader = findingsListEl.querySelector('button[data-action="toggle-group"]');
    assert.ok(xssGroupHeader);
    const xssGroupPath = xssGroupHeader.querySelector('.group-path');
    assert.equal(xssGroupPath?.textContent, xssRelPath);
    assert.equal(xssGroupHeader.getAttribute('aria-expanded'), 'true');
    xssGroupHeader.dispatchEvent({ type: 'click', target: xssGroupHeader });
    const xssGroupHeaderAfter = findingsListEl.querySelector('button[data-action="toggle-group"]');
    assert.equal(xssGroupHeaderAfter?.getAttribute('aria-expanded'), 'false');

    const listViewBtn = harness.bodyEl.querySelector('button[data-view="list"]');
    assert.ok(listViewBtn);
    listViewBtn.dispatchEvent({ type: 'click', target: listViewBtn });

    // Verify interactive controls emit typed messages & filter state persists
    const critPill = harness.bodyEl.querySelector('button[data-filter="critical"]');
    assert.ok(critPill);
    critPill.dispatchEvent({ type: 'click', target: critPill });
    assert.deepEqual(JSON.parse(JSON.stringify(harness.getPersistedState())), {
      activeFilter: 'critical',
    });

    const highPill = harness.bodyEl.querySelector('button[data-filter="high"]');
    assert.ok(highPill);
    highPill.dispatchEvent({ type: 'click', target: highPill });
    const filterEmpty = harness.documentObj.getElementById('filter-empty');
    assert.equal(filterEmpty?.hidden, false);

    const resetBtn = harness.documentObj.getElementById('reset-filter-btn');
    assert.ok(resetBtn);
    resetBtn.dispatchEvent({ type: 'click', target: resetBtn });
    assert.equal(filterEmpty?.hidden, true);

    assert.deepEqual(JSON.parse(JSON.stringify(harness.postedToExtension)), [
      { type: 'ready' },
      {
        type: 'openFinding',
        findingId: maliciousFinding.id,
        filePath: xssFilePath,
        line: 7,
        column: 3,
        endLine: 7,
        endColumn: 25,
      },
      { type: 'copyFixPrompt', findingId: maliciousFinding.id },
      { type: 'ignoreFinding', findingId: maliciousFinding.id },
      {
        type: 'openFinding',
        findingId: maliciousFinding.id,
        filePath: xssFilePath,
        line: 7,
        column: 3,
        endLine: 7,
        endColumn: 25,
      },
    ]);
  });

  it('renders native 1-line summary header, zero-gap :line path, redacted tags, inline code drawer, and By File grouping', () => {
    const nonce = generateNonce();
    const html = buildSidebarWebviewHtml({ cspSource: 'vscode-webview://hud' }, nonce);
    const harness = createWebviewDomHarness(html);

    harness.sendFromExtension({
      type: 'state',
      payload: {
        status: 'ready',
        plan: 'pro',
        workspaceName: 'demo-app',
        filesScanned: 10,
        ignoredCount: 2,
        durationMs: 9,
        scannedAt: '2026-11-29T10:00:00Z',
        score: {
          score: 0,
          criticalCount: 2,
          highCount: 0,
          mediumCount: 0,
          totalFindings: 2,
          penaltyPoints: 40,
        },
        findings: [
          {
            id: 'SS-SEC-001:src/app/api/checkout/route.ts:14:5',
            ruleId: 'SS-SEC-001',
            title: 'Hardcoded OpenAI Key',
            severity: 'critical',
            category: 'secrets',
            tier: 'free',
            filePath: '/repo/src/app/api/checkout/route.ts',
            relativePath: 'src/app/api/checkout/route.ts',
            line: 14,
            column: 5,
            endLine: 14,
            endColumn: 40,
            snippet: 'const k = "sk-proj-***REDACTED***";',
            message: 'Key exposed in client bundle.',
            explanation: 'Move secret to `process.env.OPENAI_API_KEY` on the server.',
          },
          {
            id: 'SS-SEC-009:src/app/api/checkout/route.ts:22:1',
            ruleId: 'SS-SEC-009',
            title: 'Private Key Block',
            severity: 'critical',
            category: 'secrets',
            tier: 'pro',
            filePath: '/repo/src/app/api/checkout/route.ts',
            relativePath: 'src/app/api/checkout/route.ts',
            line: 22,
            column: 1,
            endLine: 22,
            endColumn: 30,
            snippet: 'const pem = "[REDACTED_PRIVATE_KEY]";',
            message: 'Private key checked into repository.',
            explanation: 'Load key from `process.env.PRIVATE_KEY`.',
          },
        ],
      },
    });

    // 1. Compact native summary header & coverage line (with ignoredCount, zero hype copy)
    assert.equal(harness.documentObj.getElementById('score-label')?.textContent, 'Score: 0/100');
    assert.equal(harness.documentObj.getElementById('score-counts')?.textContent, '2 Crit');
    assert.equal(harness.documentObj.getElementById('coverage-line')?.textContent, '10 files · 2 ignored · 9ms');
    assert.equal(html.includes('0 bytes sent'), false);
    assert.equal(html.includes('LOCAL'), false);

    // 2. Zero-gap :line rendering, redacted tags, and PRO-only tier tag
    const findingsList = harness.documentObj.getElementById('findings-list');
    assert.ok(findingsList);
    const cards = findingsList.querySelectorAll('article');
    assert.equal(cards.length, 2);
    const firstFileBtn = cards[0].querySelector('button[data-action="open-finding"]');
    assert.equal(firstFileBtn?.textContent, 'src/app/api/checkout/route.ts:14');
    assert.equal(cards[0].querySelectorAll('.tier-tag').length, 0);
    assert.equal(cards[1].querySelectorAll('.tier-tag').length, 1);

    const redactedTags = cards[0].querySelectorAll('.redacted-tag');
    assert.ok(redactedTags.length >= 1);
    assert.equal(redactedTags[0].textContent, 'REDACTED');

    // 3. Expandable drawer & inline-code DOM parser
    const toggleBtn = cards[0].querySelector('button[data-action="toggle-finding"]');
    const drawer = cards[0].querySelector('.drawer');
    assert.ok(toggleBtn);
    assert.ok(drawer);
    assert.equal(toggleBtn.getAttribute('aria-expanded'), 'false');
    assert.equal(drawer.hidden, true);

    toggleBtn.dispatchEvent({ type: 'click', target: toggleBtn });
    assert.equal(toggleBtn.getAttribute('aria-expanded'), 'true');
    assert.equal(drawer.hidden, false);
    const inlineCode = drawer.querySelector('.inline-code');
    assert.equal(inlineCode?.textContent, 'process.env.OPENAI_API_KEY');

    // 4. By File grouping toggle & persistence
    const byFileBtn = harness.bodyEl.querySelector('button[data-view="by-file"]');
    assert.ok(byFileBtn);
    byFileBtn.dispatchEvent({ type: 'click', target: byFileBtn });
    assert.deepEqual(JSON.parse(JSON.stringify(harness.getPersistedState())), {
      activeFilter: 'all',
      viewMode: 'by-file',
    });

    const groupHeader = findingsList.querySelector('button[data-action="toggle-group"]');
    assert.ok(groupHeader);
    assert.equal(groupHeader.getAttribute('aria-expanded'), 'true');
    assert.ok(groupHeader.textContent.includes('src/app/api/checkout/route.ts'));
    assert.ok(groupHeader.textContent.includes('2'));

    groupHeader.dispatchEvent({ type: 'click', target: groupHeader });
    const groupHeaderAfter = findingsList.querySelector('button[data-action="toggle-group"]');
    assert.equal(groupHeaderAfter?.getAttribute('aria-expanded'), 'false');
  });

  it('strips all sensitive Pro finding fields on Free plan, renders locked XSS titles safely, and groups locked items under Pro Rules (Locked)', () => {
    const proFinding = makeFinding({
      id: 'SS-CFG-005:src/server/cors-secret-route.ts:42:7',
      ruleId: 'SS-CFG-005',
      title: '"><svg onload=alert(1)><script>alert(2)</script>CORS Wildcard',
      severity: 'high',
      category: 'misconfig',
      tier: 'pro',
      filePath: '/repo/src/server/cors-secret-route.ts',
      relativePath: 'src/server/cors-secret-route.ts',
      line: 42,
      column: 7,
      endLine: 42,
      endColumn: 25,
      snippet: 'origin: "*", credentials: true',
      message: 'Wildcard CORS with credentials enabled.',
      explanation: 'Restrict `origin` to explicit trusted domains.',
      fixPrompt: 'Replace origin: "*" with an explicit allowlist.',
    });
    const freeFinding = makeFinding({
      id: 'SS-SEC-001:src/client.ts:3:13',
      tier: 'free',
    });

    const lockedItem = toSidebarFindingItem(proFinding, 'free');
    assert.equal(lockedItem.locked, true);
    assert.equal(lockedItem.tier, 'pro');
    assert.equal(lockedItem.ruleId, 'SS-CFG-005');
    assert.match(lockedItem.id, /^locked:SS-CFG-005:[a-f0-9]{12}$/);
    const serializedLocked = JSON.stringify(lockedItem);
    assert.equal(serializedLocked.includes('cors-secret-route.ts'), false);
    assert.equal(serializedLocked.includes('42'), false);
    assert.equal(serializedLocked.includes('credentials'), false);
    assert.equal(serializedLocked.includes('fixPrompt'), false);
    for (const forbiddenKey of [
      'filePath',
      'relativePath',
      'line',
      'column',
      'endLine',
      'endColumn',
      'snippet',
      'message',
      'explanation',
      'fixPrompt',
    ]) {
      assert.equal(forbiddenKey in lockedItem, false, `Unexpected leaked key ${forbiddenKey}`);
    }

    // Also verify ShipSafeSidebarProvider emits zero Pro details on Free plan
    const provider = new ShipSafeSidebarProvider(
      MockUri.file(REPO_ROOT) as unknown as vscode.Uri,
      {
        onScanWorkspace: () => undefined,
        onOpenFinding: () => undefined,
        onCopyFixPrompt: () => undefined,
        onCopyAllFixPrompts: () => undefined,
        onExportReport: () => undefined,
      }
    );
    const view = createMockWebviewView(SHIPSAFE_SIDEBAR_VIEW_ID, 'vscode-webview://free-test');
    provider.resolveWebviewView(
      view as unknown as vscode.WebviewView,
      {} as vscode.WebviewViewResolveContext,
      {} as vscode.CancellationToken
    );
    provider.updateFromScan(makeScanResult([freeFinding, proFinding]), 'free-app');
    const latestPayload = JSON.stringify(view.webview.postedMessages.at(-1));
    assert.equal(latestPayload.includes('cors-secret-route.ts'), false);
    assert.equal(latestPayload.includes('credentials: true'), false);
    assert.equal(latestPayload.includes('Replace origin:'), false);

    // Render in node:vm DOM harness and verify XSS safety, upgradeToPro action, and By File grouping
    const nonce = generateNonce();
    const html = buildSidebarWebviewHtml({ cspSource: 'vscode-webview://free-vm' }, nonce);
    const harness = createWebviewDomHarness(html);

    harness.sendFromExtension(view.webview.postedMessages.at(-1));

    const findingsList = harness.documentObj.getElementById('findings-list');
    assert.ok(findingsList);
    for (const el of collectAllElements(findingsList)) {
      assert.notEqual(el.tagName, 'script');
      assert.notEqual(el.tagName, 'img');
      if (el.tagName === 'svg') {
        assert.ok((el.getAttribute('class') ?? '').startsWith('codicon-svg'));
      }
      for (const attrName of el.attributes.keys()) {
        assert.equal(attrName.startsWith('on'), false);
      }
    }

    const lockedCards = findingsList.querySelectorAll('.is-locked');
    assert.equal(lockedCards.length, 1);
    assert.equal(lockedCards[0].textContent.includes(proFinding.title), true);
    assert.equal(lockedCards[0].textContent.includes('cors-secret-route.ts'), false);
    assert.equal(lockedCards[0].querySelector('button[data-action="copy-fix"]'), null);
    assert.equal(lockedCards[0].querySelector('button[data-action="open-finding"]'), null);

    // Clicking Unlock Pro emits upgradeToPro (never openFinding/copyFixPrompt)
    const unlockBtn = lockedCards[0].querySelector('button[data-action="upgrade-pro"]');
    assert.ok(unlockBtn);
    unlockBtn.dispatchEvent({ type: 'click', target: unlockBtn });

    // Header plan button shows Free on Free tier and emits activateLicense
    const planBtn = harness.documentObj.getElementById('plan-btn');
    assert.ok(planBtn);
    assert.equal(planBtn.textContent, 'Free');
    planBtn.dispatchEvent({ type: 'click', target: planBtn });

    // By File view groups locked Pro items under "Pro Rules (Locked)"
    const byFileBtn = harness.bodyEl.querySelector('button[data-view="by-file"]');
    assert.ok(byFileBtn);
    byFileBtn.dispatchEvent({ type: 'click', target: byFileBtn });
    const groupPaths = findingsList
      .querySelectorAll('.group-path')
      .map((el) => el.textContent);
    assert.deepEqual(groupPaths, ['src/client.ts', 'Pro Rules (Locked)']);

    assert.deepEqual(JSON.parse(JSON.stringify(harness.postedToExtension)), [
      { type: 'ready' },
      { type: 'upgradeToPro' },
      { type: 'activateLicense' },
    ]);

    provider.dispose();
  });
});

describe('Extension Sprint 2 live synchronization & openFinding path traversal defense', () => {
  let tempRoot: string | undefined;

  beforeEach(() => {
    resetMockVscode();
  });

  afterEach(async () => {
    deactivate();
    if (tempRoot) {
      await fs.rm(tempRoot, { recursive: true, force: true });
      tempRoot = undefined;
    }
  });

  it('synchronizes sidebar across initial scan, commands, debounced save, and blocks malicious openFinding targets', async () => {
    tempRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'shipsafe-sidebar-sync-'));
    const srcDir = path.join(tempRoot, 'src');
    await fs.mkdir(srcDir, { recursive: true });

    const secret = ['sk', 'proj', 'SidebarSyncTestSecretKey12345678'].join('-');
    const fileA = path.join(srcDir, 'client.ts');
    await fs.writeFile(fileA, `export const key = "${secret}";\n`, 'utf8');

    const state = getMockVscodeState();
    state.workspaceFolders = [
      {
        uri: MockUri.file(tempRoot),
        name: 'shipsafe-sidebar-sync',
        index: 0,
      },
    ];
    await state.secrets.store(
      LICENSE_SECRET_STORAGE_KEY,
      JSON.stringify({
        plan: 'pro',
        licenseKeyMasked: 'PRO1-...-SYNC',
        activatedAt: new Date().toISOString(),
      })
    );

    const subscriptions: Array<{ dispose(): void }> = [];
    activate({
      subscriptions,
      extensionUri: MockUri.file(REPO_ROOT),
      secrets: state.secrets,
    } as unknown as vscode.ExtensionContext);

    const view = await resolveMockWebviewView(SHIPSAFE_SIDEBAR_VIEW_ID);

    // Wait for initial non-blocking workspace scan to sync to sidebar
    await new Promise((resolve) => setTimeout(resolve, 160));

    const latestReadyMsg = [...view.webview.postedMessages]
      .reverse()
      .find(
        (m): m is { type: 'state'; payload: { status: string; score: { score: number }; findings: Array<{ id: string; filePath: string; line: number; column: number; snippet: string }> } } =>
          Boolean(m && typeof m === 'object' && (m as { type?: string }).type === 'state' && (m as { payload?: { status?: string } }).payload?.status === 'ready')
      );
    assert.ok(latestReadyMsg, 'Expected ready state posted to Webview');
    assert.equal(latestReadyMsg.payload.score.score, 80);
    assert.equal(latestReadyMsg.payload.findings.length, 1);
    assert.equal(latestReadyMsg.payload.findings[0].snippet.includes(secret), false);

    // openDashboard command focuses Activity Bar view and calls show(false)
    const openDashCmd = state.commands.get('shipsafe.openDashboard');
    assert.ok(openDashCmd);
    await openDashCmd();
    assert.ok(
      state.executedCommands.some((c) => c.command === 'workbench.view.extension.shipsafe')
    );
    assert.deepEqual(view.showCalls, [{ preserveFocus: false }]);

    // Malicious openFinding navigation attempts MUST be rejected cleanly
    const finding = latestReadyMsg.payload.findings[0];
    const outsidePath = path.join(path.dirname(tempRoot), 'outside-secret.txt');
    for (const badTarget of [
      { findingId: finding.id, filePath: 'javascript:alert(1)', line: 1, column: 1 },
      { findingId: finding.id, filePath: '   javascript:alert(1)', line: 1, column: 1 },
      { findingId: finding.id, filePath: 'command:workbench.action.terminal.new', line: 1, column: 1 },
      { findingId: finding.id, filePath: 'file:///etc/passwd', line: 1, column: 1 },
      { findingId: 'nonexistent', filePath: '/etc/passwd', line: 1, column: 1 },
      { findingId: 'nonexistent', filePath: outsidePath, line: 1, column: 1 },
      { findingId: 'nonexistent', filePath: path.join(tempRoot, 'src', '..', '..', 'etc', 'passwd'), line: 1, column: 1 },
      { findingId: 'nonexistent', filePath: '../../etc/passwd', line: 1, column: 1 },
      { findingId: 'nonexistent', filePath: '\\\\evil-server\\share\\payload.ts', line: 1, column: 1 },
      { findingId: finding.id, filePath: path.join(srcDir, 'other.ts'), line: 1, column: 1 },
    ]) {
      view.webview.fireMessage({ type: 'openFinding', ...badTarget });
    }
    await new Promise((resolve) => setTimeout(resolve, 40));
    assert.equal(state.openedDocuments.length, 0);
    assert.equal(state.shownDocuments.length, 0);

    // Legitimate openFinding (including negative/0 line edge case) opens file & sets selection
    view.webview.fireMessage({
      type: 'openFinding',
      findingId: finding.id,
      filePath: finding.filePath,
      line: -3,
      column: 0,
    });
    await new Promise((resolve) => setTimeout(resolve, 40));
    assert.equal(state.openedDocuments.length, 1);
    assert.equal(state.shownEditors.length, 1);
    assert.equal(state.shownEditors[0].selection.start?.line, 0);
    assert.equal(state.shownEditors[0].selection.start?.character, 0);
    assert.equal(state.shownEditors[0].revealedRanges?.length, 1);

    // copyAllFixPrompts command notifies Webview
    const copyAllCmd = state.commands.get('shipsafe.copyAllFixPrompts');
    assert.ok(copyAllCmd);
    await copyAllCmd();
    assert.equal(state.clipboardText.includes(secret), false);
    assert.deepEqual(view.webview.postedMessages.at(-1), {
      type: 'copied',
      scope: 'all',
      findingId: undefined,
    });

    // exportReport command writes redacted Markdown report
    state.saveDialogTarget = MockUri.file(path.join(tempRoot, 'SHIPSAFE-REPORT.md'));
    const exportCmd = state.commands.get('shipsafe.exportReport');
    assert.ok(exportCmd);
    await exportCmd();
    assert.equal(state.writtenFiles.length, 1);
    assert.equal(state.writtenFiles[0].content.includes(secret), false);

    // Fix file and verify debounced save syncs clean state (100/100) to Webview
    await fs.writeFile(fileA, 'export const key = process.env.OPENAI_API_KEY;\n', 'utf8');
    state.saveEmitter.fire({ uri: MockUri.file(fileA), fileName: fileA });
    await new Promise((resolve) => setTimeout(resolve, 380));

    const cleanStateMsg = [...view.webview.postedMessages]
      .reverse()
      .find(
        (m): m is { type: 'state'; payload: { status: string; score: { score: number }; findings: unknown[] } } =>
          Boolean(
            m &&
              typeof m === 'object' &&
              (m as { type?: string }).type === 'state' &&
              (m as { payload?: { score?: { score?: number } } }).payload?.score?.score === 100
          )
      );
    assert.ok(cleanStateMsg, 'Expected debounced save to sync 100/100 score to Webview');
    assert.equal(cleanStateMsg.payload.findings.length, 0);

    // Reintroduce finding and verify scanCurrentFile syncs 80/100 back to Webview
    await fs.writeFile(fileA, `export const key = "${secret}";\n`, 'utf8');
    state.activeTextEditor = {
      document: { uri: MockUri.file(fileA), fileName: fileA },
      selection: { active: new MockPosition(0, 0) },
    };
    const scanFileCmd = state.commands.get('shipsafe.scanCurrentFile');
    assert.ok(scanFileCmd);
    await scanFileCmd();

    const fileScanMsg = [...view.webview.postedMessages]
      .reverse()
      .find(
        (m): m is { type: 'state'; payload: { status: string; score: { score: number }; findings: unknown[] } } =>
          Boolean(
            m &&
              typeof m === 'object' &&
              (m as { type?: string }).type === 'state' &&
              (m as { payload?: { score?: { score?: number } } }).payload?.score?.score === 80
          )
      );
    assert.ok(fileScanMsg, 'Expected scanCurrentFile to sync 80/100 score to Webview');
    assert.equal(fileScanMsg.payload.findings.length, 1);
  });

  it('enforces Free vs Pro gating end-to-end and unlocks/re-locks sidebar & commands on license activation/deactivation', async () => {
    tempRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'shipsafe-gating-e2e-'));
    const srcDir = path.join(tempRoot, 'src');
    await fs.mkdir(srcDir, { recursive: true });

    const freeSecret = ['sk', 'proj', 'FreeRuleSecretKey1234567890abcd'].join('-');
    const freeFile = path.join(srcDir, 'free-secret.ts');
    const proFile = path.join(srcDir, 'pro-cors.ts');
    await fs.writeFile(freeFile, `export const key = "${freeSecret}";\n`, 'utf8');
    await fs.writeFile(
      proFile,
      "app.use(cors({ origin: '*', credentials: true }));\n",
      'utf8'
    );

    const state = getMockVscodeState();
    state.workspaceFolders = [
      {
        uri: MockUri.file(tempRoot),
        name: 'shipsafe-gating-e2e',
        index: 0,
      },
    ];

    activate({
      subscriptions: [],
      extensionUri: MockUri.file(REPO_ROOT),
      secrets: state.secrets,
    } as unknown as vscode.ExtensionContext);

    const view = await resolveMockWebviewView(SHIPSAFE_SIDEBAR_VIEW_ID);
    await new Promise((resolve) => setTimeout(resolve, 160));

    type StateMsg = {
      type: 'state';
      payload: {
        status: string;
        plan: 'free' | 'pro';
        licenseKeyMasked?: string;
        findings: Array<{
          id: string;
          ruleId: string;
          tier: 'free' | 'pro';
          locked: boolean;
          filePath?: string;
          relativePath?: string;
          line?: number;
          snippet?: string;
        }>;
      };
    };

    const getLatestStateMsg = (): StateMsg => {
      const found = [...view.webview.postedMessages]
        .reverse()
        .find(
          (m): m is StateMsg =>
            Boolean(
              m &&
                typeof m === 'object' &&
                (m as { type?: string }).type === 'state' &&
                (m as { payload?: { status?: string } }).payload?.status === 'ready'
            )
        );
      assert.ok(found, 'Expected ready state posted to Webview');
      return found;
    };

    // 1. Free plan: Free finding unlocked, Pro finding locked with ZERO path/line/snippet leaks
    const freeStateMsg = getLatestStateMsg();
    assert.equal(freeStateMsg.payload.plan, 'free');
    const freeItem = freeStateMsg.payload.findings.find((f) => f.ruleId === 'SS-SEC-001');
    const lockedProItem = freeStateMsg.payload.findings.find((f) => f.ruleId === 'SS-CFG-005');
    assert.ok(freeItem && lockedProItem);
    assert.equal(freeItem.locked, false);
    assert.equal(lockedProItem.locked, true);
    assert.match(lockedProItem.id, /^locked:SS-CFG-005:[a-f0-9]{12}$/);
    const serializedLockedPro = JSON.stringify(lockedProItem);
    assert.equal(serializedLockedPro.includes('pro-cors.ts'), false);
    assert.equal(serializedLockedPro.includes('credentials'), false);
    assert.equal(lockedProItem.relativePath, undefined);
    assert.equal(lockedProItem.filePath, undefined);
    assert.equal(lockedProItem.line, undefined);
    assert.equal(lockedProItem.snippet, undefined);

    // 2. Gated commands on Free must NOT leak or execute Pro actions
    state.infoMessageSelection = `Get Pro — ${PRO_PRICE_LABEL}`;
    state.activeTextEditor = {
      document: { uri: MockUri.file(proFile), fileName: proFile },
      selection: { active: new MockPosition(0, 16) },
    };

    await state.commands.get('shipsafe.copyFixPrompt')!();
    assert.equal(state.clipboardText, '');
    assert.equal(state.openedExternalUrls.at(-1), CHECKOUT_URL);

    await state.commands.get('shipsafe.copyAllFixPrompts')!();
    assert.equal(state.clipboardText, '');

    state.saveDialogTarget = MockUri.file(path.join(tempRoot, 'SHIPSAFE-REPORT.md'));
    await state.commands.get('shipsafe.exportReport')!();
    assert.equal(state.writtenFiles.length, 0);

    await state.commands.get('shipsafe.installPreCommitHook')!();
    const hookExists = await fs
      .access(path.join(tempRoot, '.git', 'hooks', 'pre-commit'))
      .then(() => true)
      .catch(() => false);
    assert.equal(hookExists, false);

    view.webview.fireMessage({
      type: 'openFinding',
      findingId: lockedProItem.id,
      filePath: proFile,
      line: 1,
      column: 16,
    });
    await new Promise((resolve) => setTimeout(resolve, 40));
    assert.equal(state.openedDocuments.length, 0);

    // Clicking "Enter License Key" in upgrade prompt triggers activateLicense input box
    const rawLicenseKey = 'SHIP-FREE-2PRO-9999';
    state.infoMessageSelection = 'Enter License Key';
    state.inputBoxValue = rawLicenseKey;

    const fetchUrls: string[] = [];
    const originalFetch = globalThis.fetch;
    globalThis.fetch = (async (url: string | URL | Request) => {
      const target = String(url);
      fetchUrls.push(target);
      if (target === LICENSE_DEACTIVATE_URL) {
        return {
          ok: true,
          status: 200,
          json: async () => ({}),
        } as unknown as Response;
      }
      return {
        ok: true,
        status: 201,
        json: async () => ({
          id: 'lki_e2e_1',
          product_id: EXPECTED_PRODUCT_ID ?? 'pdt_shipsafe_e2e',
          customer: { email: 'e2e@shipsafe.dev' },
        }),
      } as unknown as Response;
    }) as typeof globalThis.fetch;

    try {
      await state.commands.get('shipsafe.copyAllFixPrompts')!();

      // 3. Pro activation unlocks sidebar cards, SecretStorage (masked metadata + isolated key), and all Pro commands
      const storedSecret = await state.secrets.get(LICENSE_SECRET_STORAGE_KEY);
      assert.ok(storedSecret);
      assert.equal(storedSecret.includes(rawLicenseKey), false);
      assert.equal(storedSecret.includes('SHIP-...-9999'), true);
      assert.equal(await state.secrets.get(LICENSE_KEY_SECRET_STORAGE_KEY), rawLicenseKey);

      const proStateMsg = getLatestStateMsg();
      assert.equal(proStateMsg.payload.plan, 'pro');
      assert.equal(proStateMsg.payload.licenseKeyMasked, 'SHIP-...-9999');
      const unlockedProItem = proStateMsg.payload.findings.find((f) => f.ruleId === 'SS-CFG-005');
      assert.ok(unlockedProItem);
      assert.equal(unlockedProItem.locked, false);
      assert.equal(unlockedProItem.relativePath, 'src/pro-cors.ts');
      assert.ok((unlockedProItem.snippet ?? '').includes('origin'));

      await state.commands.get('shipsafe.copyFixPrompt')!(unlockedProItem.id);
      assert.match(state.clipboardText, /\[SS-CFG-005\]/);

      state.clipboardText = '';
      await state.commands.get('shipsafe.copyAllFixPrompts')!();
      assert.match(state.clipboardText, /\[SS-SEC-001\]/);
      assert.match(state.clipboardText, /\[SS-CFG-005\]/);
      assert.equal(state.clipboardText.includes(freeSecret), false);

      await state.commands.get('shipsafe.exportReport')!();
      assert.equal(state.writtenFiles.length, 1);

      // 4. Deactivate license calls Dodo /licenses/deactivate and reverts sidebar & commands back to Free cleanly
      await state.commands.get('shipsafe.deactivateLicense')!();
      assert.equal(fetchUrls.includes(LICENSE_DEACTIVATE_URL), true);
      assert.equal(await state.secrets.get(LICENSE_SECRET_STORAGE_KEY), undefined);
      assert.equal(await state.secrets.get(LICENSE_KEY_SECRET_STORAGE_KEY), undefined);
    } finally {
      globalThis.fetch = originalFetch;
    }

    const relockedMsg = getLatestStateMsg();
    assert.equal(relockedMsg.payload.plan, 'free');
    const relockedPro = relockedMsg.payload.findings.find((f) => f.ruleId === 'SS-CFG-005');
    assert.ok(relockedPro);
    assert.equal(relockedPro.locked, true);
    assert.equal(relockedPro.relativePath, undefined);
    assert.equal(relockedPro.snippet, undefined);

    state.clipboardText = '';
    await state.commands.get('shipsafe.copyAllFixPrompts')!();
    assert.equal(state.clipboardText, '');
  });

  it('renders NOT ASSESSED for 0 eligible files scanned and shows incomplete-coverage indicator when large files are skipped', () => {
    assert.equal(getScoreVerdict(100, 0).label, 'NOT ASSESSED');
    assert.equal(getScoreVerdict(100, 0).tone, 'neutral');

    const nonce = generateNonce();
    const html = buildSidebarWebviewHtml({ cspSource: 'vscode-webview://coverage-test' }, nonce);
    const harness = createWebviewDomHarness(html);

    // 1. 0 scanned + 1 >500 KB skipped -> NOT ASSESSED
    harness.sendFromExtension({
      type: 'state',
      payload: {
        status: 'ready',
        plan: 'free',
        filesScanned: 0,
        filesSkipped: 1,
        skipReasons: { 'too-large': 1 },
        durationMs: 4,
        scannedAt: '2026-12-08T00:00:00Z',
        score: {
          score: 100,
          criticalCount: 0,
          highCount: 0,
          mediumCount: 0,
          totalFindings: 0,
          penaltyPoints: 0,
        },
        findings: [],
      },
    });

    assert.equal(harness.documentObj.getElementById('score-label')?.textContent, 'Not Assessed');
    assert.match(
      harness.documentObj.getElementById('coverage-line')?.textContent ?? '',
      /1 skipped \(>500 KB\)/
    );
    assert.match(
      harness.documentObj.getElementById('empty-title')?.textContent ?? '',
      /Not assessed/i
    );

    // 2. 1 scanned + 1 >500 KB skipped + 2 ignored -> Score: 100/100 + transparent coverage line
    harness.sendFromExtension({
      type: 'state',
      payload: {
        status: 'ready',
        plan: 'free',
        filesScanned: 1,
        filesSkipped: 1,
        skipReasons: { 'too-large': 1 },
        ignoredCount: 2,
        durationMs: 6,
        scannedAt: '2026-12-08T00:00:02Z',
        score: {
          score: 100,
          criticalCount: 0,
          highCount: 0,
          mediumCount: 0,
          totalFindings: 0,
          penaltyPoints: 0,
        },
        findings: [],
      },
    });

    assert.equal(harness.documentObj.getElementById('score-label')?.textContent, 'Score: 100/100');
    assert.equal(
      harness.documentObj.getElementById('coverage-line')?.textContent,
      '1 file · 1 skipped (>500 KB) · 2 ignored · 6ms'
    );
    assert.equal(
      harness.documentObj.getElementById('empty-title')?.textContent,
      'No issues found across 1 scanned file'
    );
    assert.equal(
      harness.documentObj.getElementById('empty-copy')?.textContent,
      'Incomplete coverage: 1 skipped (>500 KB).'
    );
  });
});
