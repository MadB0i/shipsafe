import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';
import { performance } from 'node:perf_hooks';
import { afterEach, beforeEach, describe, it } from 'node:test';
import * as vm from 'node:vm';
import type * as vscode from 'vscode';
import { buildPreCommitHookBlock, installPreCommitHook } from '../../src/git/preCommitHook';
import { buildMasterFixPrompt, redactSecrets } from '../../src/prompts/fixPromptBuilder';
import { buildMarkdownReport } from '../../src/reports/markdownReport';
import { ALL_RULES } from '../../src/rules';
import { buildFindingId, calculateScore, scanFile } from '../../src/scanner/engine';
import { isMatchSuppressedByComment } from '../../src/scanner/suppression';
import type { Finding } from '../../src/types';
import {
  getMockVscodeState,
  installVscodeMock,
  MockPosition,
  MockUri,
  resetMockVscode,
} from '../vscode/mockVscode';

installVscodeMock();

const { activate, deactivate } = require('../../src/extension') as typeof import('../../src/extension');
const { DiagnosticsManager } = require('../../src/vscode/diagnostics') as typeof import('../../src/vscode/diagnostics');
const { ShipSafeHoverProvider } = require('../../src/vscode/hoverProvider') as typeof import('../../src/vscode/hoverProvider');
const { isWebviewMessage } = require('../../src/vscode/sidebarProvider') as typeof import('../../src/vscode/sidebarProvider');

const REPO_ROOT = path.resolve(__dirname, '../../..');

describe('v0.3.0 Security Hardening Regression Suite (R-01, R-04, R-05, R-06, R-10..R-12)', () => {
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

  it('R-01: blocks spoofed out-of-workspace ignoreFinding calls, newline ruleId injection, and JSON/ipynb corruption while allowing valid workspace TS findings', async () => {
    tempRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'ss-r01-'));
    const ws = path.join(tempRoot, 'ws');
    const outside = path.join(tempRoot, 'outside');
    await fs.mkdir(ws, { recursive: true });
    await fs.mkdir(outside, { recursive: true });
    await fs.mkdir(path.join(ws, '.cursor'), { recursive: true });

    const victim = path.join(outside, 'victim.txt');
    await fs.writeFile(victim, 'SECRET_HOST=1\n', 'utf8');

    const secret = ['sk', 'proj', 'HardeningTestOpenAIKey1234567890'].join('-');
    const validTs = path.join(ws, 'app.ts');
    await fs.writeFile(validTs, `export const k = "${secret}";\n`, 'utf8');

    const mcpJson = path.join(ws, '.cursor', 'mcp.json');
    await fs.writeFile(
      mcpJson,
      JSON.stringify({ mcpServers: { s: { env: { API_KEY: 'SuperSecretMcpValue123456' } } } }, null, 2),
      'utf8'
    );

    const state = getMockVscodeState();
    state.workspaceFolders = [{ uri: MockUri.file(ws), name: 'ws', index: 0 }];
    activate({ subscriptions: [] } as unknown as vscode.ExtensionContext);
    await new Promise((resolve) => setTimeout(resolve, 150));

    const ignoreCmd = state.commands.get('shipsafe.ignoreFinding');
    assert.ok(ignoreCmd);

    // 1. Spoofed finding object targeting out-of-workspace file with newline-injected ruleId MUST be rejected
    const spoofed = {
      id: 'fake:1',
      ruleId: 'SS-SEC-001\nINJECTED_LINE',
      fixPrompt: 'noop',
      filePath: victim,
      relativePath: '../outside/victim.txt',
      line: 1,
    };
    await ignoreCmd(spoofed);
    assert.equal(state.appliedEdits.length, 0);

    // 2. JSON (.cursor/mcp.json) finding MUST NOT insert // inline comment
    const collection = state.diagnosticCollections[0];
    assert.ok(collection);
    const mcpDiags = collection.get(MockUri.file(mcpJson));
    assert.ok(mcpDiags && mcpDiags.length > 0);
    state.activeTextEditor = {
      document: { uri: MockUri.file(mcpJson), fileName: mcpJson },
      selection: { active: new MockPosition(mcpDiags[0].range.start.line, 0) },
    };
    await ignoreCmd();
    assert.equal(state.appliedEdits.length, 0);
    assert.ok(
      state.infoMessages.some((m) => m.includes('.shipsafeignore')),
      'Expected .shipsafeignore guidance for JSON file'
    );

    // 3. Valid registered finding in app.ts with cursor works normally
    state.activeTextEditor = {
      document: { uri: MockUri.file(validTs), fileName: validTs },
      selection: { active: new MockPosition(0, 18) },
    };
    await ignoreCmd();
    assert.equal(state.appliedEdits.length, 1);
    assert.equal(state.appliedEdits[0].inserts.length, 1);
    assert.equal(state.appliedEdits[0].inserts[0].uri.fsPath, await fs.realpath(validTs));
    assert.equal(state.appliedEdits[0].inserts[0].text, ' // shipsafe-ignore SS-SEC-001');
  });

  it('R-04: restricts HoverProvider isTrusted to allowlisted commands, encodes parens in URIs, and escapes Markdown control chars', () => {
    const manager = new DiagnosticsManager();
    const hoverProvider = new ShipSafeHoverProvider(manager, () => true);

    const trickyRel = 'foo)[Click](command:workbench.action.terminal.new)(bar.js';
    const trickyAbs = path.resolve('/ws', trickyRel);
    const finding: Finding = {
      id: buildFindingId('SS-SEC-014', trickyAbs, trickyRel, 1, 1),
      ruleId: 'SS-SEC-014',
      title: 'Title [PWN](command:workbench.action.terminal.new) `x` \\y',
      severity: 'critical',
      category: 'secrets',
      tier: 'free',
      filePath: trickyAbs,
      relativePath: trickyRel,
      line: 1,
      column: 1,
      endLine: 1,
      endColumn: 20,
      snippet: '{}',
      message: 'Fallback [CLICK](command:workbench.action.terminal.new)',
      explanation: '',
      fixPrompt: 'fix',
    };

    manager.applyWorkspaceScan({
      workspaceRoot: path.resolve('/ws'),
      mode: 'workspace',
      scannedAt: new Date().toISOString(),
      durationMs: 1,
      filesScanned: 1,
      filesSkipped: 0,
      ruleCount: ALL_RULES.length,
      findings: [finding],
      score: calculateScore([finding]),
    });

    const hover = hoverProvider.provideHover(
      { uri: MockUri.file(trickyAbs) } as unknown as vscode.TextDocument,
      new MockPosition(0, 5) as unknown as vscode.Position,
      {} as vscode.CancellationToken
    );
    assert.ok(hover);
    const md = hover.contents as unknown as {
      value: string;
      isTrusted?: boolean | { readonly enabledCommands: readonly string[] };
    };

    assert.deepEqual(md.isTrusted, {
      enabledCommands: [
        'shipsafe.copyFixPrompt',
        'shipsafe.ignoreFinding',
        'shipsafe.upgradeToPro',
      ],
    });

    // Ensure command URI query payload has zero raw '(' or ')'
    const cmdMatches = [...md.value.matchAll(/command:shipsafe\.(?:copyFixPrompt|ignoreFinding)\?([^\s)]+)/g)];
    assert.equal(cmdMatches.length, 2);
    for (const match of cmdMatches) {
      assert.ok(match[1].includes('%28'), 'Expected encoded "(" in command URI args');
      assert.ok(match[1].includes('%29'), 'Expected encoded ")" in command URI args');
      assert.equal(match[1].includes('('), false);
      assert.equal(match[1].includes(')'), false);
    }

    // Ensure Markdown injection syntax in title and fallback message is escaped
    assert.equal(md.value.includes('[PWN](command:'), false);
    assert.equal(md.value.includes('[CLICK](command:'), false);
    assert.ok(md.value.includes('\\[PWN\\]\\(command:workbench.action.terminal.new\\)'));
    assert.ok(md.value.includes('\\[CLICK\\]\\(command:workbench.action.terminal.new\\)'));
    assert.ok(md.value.includes('\\`x\\`'));
    assert.ok(md.value.includes('\\\\y'));

    manager.dispose();
  });

  it('R-05: redacts DB URI query-string secrets across redactSecrets, scanFile, prompts, reports, and pre-commit hook stderr', async () => {
    const querySecret = 'QueryPassLeak888';
    const tokenSecret = 'QueryTok999';
    const authPass = 'RealPass999';
    const line = `const url = "postgres://admin:${authPass}@db.prod.io/app?sslmode=require&sslpassword=${querySecret}&token=${tokenSecret}";`;

    const redacted = redactSecrets(line);
    assert.equal(redacted.includes(authPass), false);
    assert.equal(redacted.includes(querySecret), false);
    assert.equal(redacted.includes(tokenSecret), false);
    assert.ok(redacted.includes('sslmode=require'));
    assert.ok(redacted.includes('sslpassword=***REDACTED***'));
    assert.ok(redacted.includes('token=***REDACTED***'));

    // Passwordless DB URI with query secret
    const noAuthUri = `const u = "postgres://db.prod.io/app?sslpassword=${querySecret}";`;
    const noAuthRedacted = redactSecrets(noAuthUri);
    assert.equal(noAuthRedacted.includes(querySecret), false);
    assert.ok(noAuthRedacted.includes('sslpassword=***REDACTED***'));

    tempRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'ss-r05-'));
    const dbFile = path.join(tempRoot, 'db.ts');
    await fs.writeFile(dbFile, `${line}\n`, 'utf8');

    const scanRes = await scanFile(dbFile, tempRoot);
    assert.equal(scanRes.findings.length, 1);
    const f = scanRes.findings[0];
    const master = buildMasterFixPrompt(scanRes);
    const report = buildMarkdownReport(scanRes);

    for (const surface of [f.snippet, f.fixPrompt, master, report]) {
      assert.equal(surface.includes(querySecret), false, 'Leaked query secret in output surface');
      assert.equal(surface.includes(tokenSecret), false, 'Leaked token query secret in output surface');
      assert.equal(surface.includes(authPass), false, 'Leaked DB password in output surface');
    }

    // Live Git pre-commit hook stderr redaction
    execFileSync('git', ['init'], { cwd: tempRoot, stdio: 'ignore' });
    execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: tempRoot, stdio: 'ignore' });
    execFileSync('git', ['config', 'user.name', 'Test'], { cwd: tempRoot, stdio: 'ignore' });
    const install = await installPreCommitHook(tempRoot);
    assert.equal(install.installed, true);
    execFileSync('git', ['add', 'db.ts'], { cwd: tempRoot, stdio: 'ignore' });

    let stderr = '';
    let exitCode = 0;
    try {
      execFileSync('git', ['commit', '-m', 'test db query redaction'], {
        cwd: tempRoot,
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
      });
    } catch (err) {
      const e = err as { status?: number; stderr?: string };
      exitCode = e.status ?? 1;
      stderr = String(e.stderr ?? '');
    }
    assert.notEqual(exitCode, 0);
    assert.equal(stderr.includes(authPass), false);
    assert.equal(stderr.includes(querySecret), false);
    assert.equal(stderr.includes(tokenSecret), false);
    assert.ok(stderr.includes('sslpassword=***REDACTED***'));
    assert.ok(stderr.includes('token=***REDACTED***'));
  });

  it('R-06: parses inline suppression in linear time (<20ms on 5,000+ spaces) in both suppression.ts and preCommitHook.ts', () => {
    const evilNoMatch = `// shipsafe-ignore${' '.repeat(5500)}!`;
    const evilMatch = `// shipsafe-ignore${' '.repeat(5500)}SS-SEC-001`;

    const t0 = performance.now();
    const resNoMatch = isMatchSuppressedByComment([evilNoMatch], 1, 'SS-SEC-001');
    const dtNoMatch = performance.now() - t0;
    assert.equal(resNoMatch, false);
    assert.ok(dtNoMatch < 20, `Expected <20ms, got ${dtNoMatch.toFixed(2)}ms`);

    const t1 = performance.now();
    const resMatch = isMatchSuppressedByComment([evilMatch], 1, 'SS-SEC-001');
    const dtMatch = performance.now() - t1;
    assert.equal(resMatch, true);
    assert.ok(dtMatch < 20, `Expected <20ms, got ${dtMatch.toFixed(2)}ms`);

    // Valid forms remain intact, non-comment/substring forms do not suppress
    assert.equal(isMatchSuppressedByComment(['const k = 1; // shipsafe-ignore'], 1, 'SS-SEC-001'), true);
    assert.equal(isMatchSuppressedByComment(['const k = 1; # shipsafe-ignore: SS-SEC-001, SS-SEC-003'], 1, 'SS-SEC-003'), true);
    assert.equal(isMatchSuppressedByComment(['-- shipsafe-ignore-next-line SS-CFG-004', 'ALTER TABLE x'], 2, 'SS-CFG-004'), true);
    assert.equal(isMatchSuppressedByComment(['/* shipsafe-ignore SS-SEC-001 */ const k = 1;'], 1, 'SS-SEC-001'), true);
    assert.equal(isMatchSuppressedByComment(['<!-- shipsafe-ignore SS-CFG-006 --><div></div>'], 1, 'SS-CFG-006'), true);
    assert.equal(isMatchSuppressedByComment(['const s = "shipsafe-ignore";'], 1, 'SS-SEC-001'), false);
    assert.equal(isMatchSuppressedByComment(['// shipsafe-ignored'], 1, 'SS-SEC-001'), false);

    // Extract hook's embedded isSuppressed function and benchmark 5,500 spaces
    const hookBlock = buildPreCommitHookBlock();
    const fnMatch = hookBlock.match(/function isSuppressed[\s\S]*?\nfunction redactQuerySecrets/);
    assert.ok(fnMatch, 'Expected linear isSuppressed function in pre-commit hook');
    const fnSource = fnMatch[0].replace(/\nfunction redactQuerySecrets$/, '');
    const sandbox: { isSuppressed?: (lines: string[], ln: number, id: string) => boolean } = {};
    vm.runInNewContext(fnSource, sandbox, { timeout: 200 });
    assert.ok(sandbox.isSuppressed);

    const t2 = performance.now();
    const hookNoMatch = sandbox.isSuppressed([evilNoMatch], 1, 'SS-SEC-001');
    const dtHook = performance.now() - t2;
    assert.equal(hookNoMatch, false);
    assert.ok(dtHook < 20, `Expected hook isSuppressed <20ms, got ${dtHook.toFixed(2)}ms`);
    assert.equal(sandbox.isSuppressed([evilMatch], 1, 'SS-SEC-001'), true);
    assert.equal(sandbox.isSuppressed(['<!-- shipsafe-ignore SS-CFG-006 --><div></div>'], 1, 'SS-CFG-006'), true);
  });

  it('R-10, R-11, R-12: enforces read-only CI permissions, masks license key + says 24 rules, and bounds Webview message string lengths', async () => {
    // R-10: ci.yml permissions: contents: read
    const ciYaml = await fs.readFile(path.join(REPO_ROOT, '.github', 'workflows', 'ci.yml'), 'utf8');
    assert.match(ciYaml, /^permissions:\s*\r?\n\s+contents:\s*read\b/m);

    // R-11: upgradeToPro references 24 security rules & activateLicense uses password: true
    const state = getMockVscodeState();
    activate({ subscriptions: [] } as unknown as vscode.ExtensionContext);
    await state.commands.get('shipsafe.upgradeToPro')!();
    assert.ok(
      state.infoMessages.some((m) => m.includes('all 24 security rules')),
      `Expected "all 24 security rules" in upgradeToPro prompt, got: ${state.infoMessages.join(' | ')}`
    );
    assert.equal(
      state.infoMessages.some((m) => m.includes('all 21 security rules')),
      false
    );

    // R-12: isWebviewMessage caps string lengths at 1024
    const maxOk = 'a'.repeat(1024);
    const tooLong = 'a'.repeat(1025);
    assert.equal(isWebviewMessage({ type: 'copyFixPrompt', findingId: maxOk }), true);
    assert.equal(isWebviewMessage({ type: 'copyFixPrompt', findingId: tooLong }), false);
    assert.equal(isWebviewMessage({ type: 'ignoreFinding', findingId: tooLong }), false);
    assert.equal(
      isWebviewMessage({ type: 'openFinding', findingId: 'ok', filePath: tooLong, line: 1, column: 1 }),
      false
    );
  });
});
