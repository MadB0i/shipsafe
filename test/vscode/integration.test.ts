import assert from 'node:assert/strict';
import * as fs from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, beforeEach, describe, it } from 'node:test';
import type * as vscode from 'vscode';
import {
  EXPECTED_PRODUCT_ID,
  LICENSE_SECRET_STORAGE_KEY,
} from '../../src/licensing/config';
import type { Finding, ScanResult } from '../../src/types';
import {
  getMockVscodeState,
  installVscodeMock,
  MockCodeActionKind,
  MockDiagnostic,
  MockDiagnosticSeverity,
  MockMarkdownString,
  MockPosition,
  MockRange,
  MockUri,
  resetMockVscode,
} from './mockVscode';

installVscodeMock();

// Load modules that import 'vscode' AFTER installing the module loader hook.
const { DiagnosticsManager } = require('../../src/vscode/diagnostics') as typeof import('../../src/vscode/diagnostics');
const { ShipSafeCodeActionProvider } = require('../../src/vscode/codeActions') as typeof import('../../src/vscode/codeActions');
const { ShipSafeStatusBar } = require('../../src/vscode/statusBar') as typeof import('../../src/vscode/statusBar');
const { activate, deactivate } = require('../../src/extension') as typeof import('../../src/extension');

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
    fixPrompt: 'Replace with process.env.OPENAI_API_KEY (sk-proj-***REDACTED***).',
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
    scannedAt: new Date().toISOString(),
    durationMs: 12,
    filesScanned: 2,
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

describe('DiagnosticsManager', () => {
  beforeEach(() => {
    resetMockVscode();
  });

  it('maps severities, 0-based ranges, metadata, and updates single files without losing others', () => {
    const manager = new DiagnosticsManager();
    const state = getMockVscodeState();
    const collection = state.diagnosticCollections[0];
    assert.ok(collection);

    const fileA = path.resolve('repo/src/a.ts');
    const fileB = path.resolve('repo/src/b.ts');

    const crit = makeFinding({
      id: 'SS-SEC-001:src/a.ts:2:5',
      ruleId: 'SS-SEC-001',
      severity: 'critical',
      filePath: fileA,
      relativePath: 'src/a.ts',
      line: 2,
      column: 5,
      endLine: 2,
      endColumn: 20,
    });
    const med = makeFinding({
      id: 'SS-CFG-007:src/b.ts:4:1',
      ruleId: 'SS-CFG-007',
      title: 'Dynamic eval Usage',
      severity: 'medium',
      category: 'misconfig',
      filePath: fileB,
      relativePath: 'src/b.ts',
      line: 4,
      column: 1,
      endLine: 4,
      endColumn: 12,
      message: 'Avoid eval().',
    });

    const initialScore = manager.applyWorkspaceScan(makeScanResult([crit, med]));
    assert.equal(initialScore.score, 76);
    assert.equal(collection.entries.size, 2);

    const uriA = MockUri.file(fileA) as unknown as vscode.Uri;
    const uriB = MockUri.file(fileB) as unknown as vscode.Uri;

    const diagsA = collection.get(MockUri.file(fileA));
    assert.equal(diagsA?.length, 1);
    assert.equal(diagsA?.[0].severity, MockDiagnosticSeverity.Error);
    assert.equal(diagsA?.[0].source, 'ShipSafe');
    assert.equal(diagsA?.[0].code, 'SS-SEC-001');
    assert.equal(
      diagsA?.[0].message,
      '[SS-SEC-001] Hardcoded OpenAI API Key: OpenAI API key detected in source code.'
    );
    assert.ok(diagsA?.[0].range.isEqual(new MockRange(1, 4, 1, 19)));

    const diagsB = collection.get(MockUri.file(fileB));
    assert.equal(diagsB?.[0].severity, MockDiagnosticSeverity.Warning);

    // Rescan fileA with a high finding instead -> fileB remains untouched.
    const highA = makeFinding({
      id: 'SS-CFG-006:src/a.ts:10:3',
      ruleId: 'SS-CFG-006',
      title: 'Dynamic XSS Sink',
      severity: 'high',
      filePath: fileA,
      relativePath: 'src/a.ts',
      line: 10,
      column: 3,
      endLine: 10,
      endColumn: 25,
    });

    const updatedScore = manager.applyFileScan(
      uriA,
      makeScanResult([highA], { mode: 'file', targetFile: 'src/a.ts' })
    );
    assert.equal(updatedScore.score, 86); // 100 - 10 (high) - 4 (medium)
    assert.equal(manager.getFindingsForUri(uriA).length, 1);
    assert.equal(manager.getFindingsForUri(uriB).length, 1);

    // Rescan fileA with 0 findings -> fileA diagnostics deleted, fileB intact.
    const finalScore = manager.applyFileScan(
      uriA,
      makeScanResult([], { mode: 'file', targetFile: 'src/a.ts' })
    );
    assert.equal(finalScore.score, 96);
    assert.equal(collection.get(MockUri.file(fileA)), undefined);
    assert.equal(collection.get(MockUri.file(fileB))?.length, 1);

    manager.dispose();
    assert.equal(collection.disposed, true);
    assert.equal(manager.getAllFindings().length, 0);
  });

  it('resolves findings by diagnostic (value equality) and by cursor position (exact then same-line)', () => {
    const manager = new DiagnosticsManager();
    const fileA = path.resolve('repo/src/a.ts');
    const uriA = MockUri.file(fileA) as unknown as vscode.Uri;

    const first = makeFinding({
      id: 'SS-CFG-006:src/a.ts:5:10',
      ruleId: 'SS-CFG-006',
      title: 'XSS',
      severity: 'high',
      filePath: fileA,
      relativePath: 'src/a.ts',
      line: 5,
      column: 10,
      endLine: 5,
      endColumn: 20,
      message: 'XSS sink',
    });
    const second = makeFinding({
      id: 'SS-SEC-001:src/a.ts:5:30',
      ruleId: 'SS-SEC-001',
      severity: 'critical',
      filePath: fileA,
      relativePath: 'src/a.ts',
      line: 5,
      column: 30,
      endLine: 5,
      endColumn: 50,
    });

    manager.applyWorkspaceScan(makeScanResult([first, second]));

    // Cloned diagnostic (different object identity) still resolves.
    const clonedDiag = new MockDiagnostic(
      new MockRange(4, 9, 4, 19),
      '[SS-CFG-006] XSS: XSS sink',
      MockDiagnosticSeverity.Warning
    );
    clonedDiag.source = 'ShipSafe';
    clonedDiag.code = 'SS-CFG-006';

    assert.equal(
      manager.findFindingForDiagnostic(uriA, clonedDiag as unknown as vscode.Diagnostic)?.id,
      first.id
    );

    // Non-ShipSafe diagnostic is ignored.
    const eslintDiag = new MockDiagnostic(
      new MockRange(4, 9, 4, 19),
      '[SS-CFG-006] XSS: XSS sink',
      MockDiagnosticSeverity.Warning
    );
    eslintDiag.source = 'eslint';
    assert.equal(
      manager.findFindingForDiagnostic(uriA, eslintDiag as unknown as vscode.Diagnostic),
      undefined
    );

    // Exact range hit on first finding (col 12 -> 0-based 11).
    assert.equal(
      manager.findFindingAtPosition(uriA, new MockPosition(4, 11) as unknown as vscode.Position)?.id,
      first.id
    );

    // Same-line fallback picks closest finding horizontally (col 28 -> closer to second at 29).
    assert.equal(
      manager.findFindingAtPosition(uriA, new MockPosition(4, 27) as unknown as vscode.Position)?.id,
      second.id
    );

    // Different line with no findings returns undefined.
    assert.equal(
      manager.findFindingAtPosition(uriA, new MockPosition(99, 0) as unknown as vscode.Position),
      undefined
    );

    manager.dispose();
  });
});

describe('ShipSafeCodeActionProvider', () => {
  beforeEach(() => {
    resetMockVscode();
  });

  it('emits deduplicated QuickFix code actions only for ShipSafe diagnostics', () => {
    const manager = new DiagnosticsManager();
    const provider = new ShipSafeCodeActionProvider(manager);
    const fileA = path.resolve('repo/src/a.ts');
    const uriA = MockUri.file(fileA);
    const finding = makeFinding({ filePath: fileA, relativePath: 'src/a.ts' });

    manager.applyWorkspaceScan(makeScanResult([finding]));
    const collection = getMockVscodeState().diagnosticCollections[0];
    const emittedDiag = collection.get(uriA)?.[0];
    assert.ok(emittedDiag);

    const clonedDup = new MockDiagnostic(
      emittedDiag.range,
      emittedDiag.message,
      emittedDiag.severity
    );
    clonedDup.source = 'ShipSafe';
    clonedDup.code = finding.ruleId;

    const foreignDiag = new MockDiagnostic(emittedDiag.range, 'TS error');
    foreignDiag.source = 'ts';

    const actions = provider.provideCodeActions(
      { uri: uriA } as unknown as vscode.TextDocument,
      emittedDiag.range as unknown as vscode.Range,
      {
        triggerKind: 1,
        diagnostics: [foreignDiag, emittedDiag, clonedDup] as unknown as vscode.Diagnostic[],
        only: MockCodeActionKind.QuickFix as unknown as vscode.CodeActionKind,
      },
      {} as vscode.CancellationToken
    );

    assert.equal(actions.length, 2);
    assert.equal(actions[0].title, 'ShipSafe: Copy AI Fix Prompt');
    assert.equal(actions[0].isPreferred, true);
    assert.equal(actions[0].command?.command, 'shipsafe.copyFixPrompt');
    assert.deepEqual(actions[0].command?.arguments, [finding]);
    assert.equal(actions[1].title, 'ShipSafe: Ignore finding on this line');
    assert.equal(actions[1].command?.command, 'shipsafe.ignoreFinding');

    manager.dispose();
  });

  it('gates Pro diagnostic Quick Fixes behind Unlock Pro when !isPro() while keeping Free diagnostics unlocked', () => {
    const manager = new DiagnosticsManager();
    let proUnlocked = false;
    const provider = new ShipSafeCodeActionProvider(manager, () => proUnlocked);

    const fileA = path.resolve('repo/src/cors.ts');
    const uriA = MockUri.file(fileA);
    const freeFinding = makeFinding({
      id: 'SS-SEC-001:src/cors.ts:1:1',
      ruleId: 'SS-SEC-001',
      tier: 'free',
      filePath: fileA,
      relativePath: 'src/cors.ts',
      line: 1,
    });
    const proFinding = makeFinding({
      id: 'SS-CFG-005:src/cors.ts:2:1',
      ruleId: 'SS-CFG-005',
      title: 'CORS Wildcard with Credentials',
      severity: 'high',
      category: 'misconfig',
      tier: 'pro',
      filePath: fileA,
      relativePath: 'src/cors.ts',
      line: 2,
      endLine: 2,
      endColumn: 30,
    });

    manager.applyWorkspaceScan(makeScanResult([freeFinding, proFinding]));
    const collection = getMockVscodeState().diagnosticCollections[0];
    const diags = collection.get(uriA);
    assert.equal(diags?.length, 2);

    const freeActions = provider.provideCodeActions(
      { uri: uriA } as unknown as vscode.TextDocument,
      diags![0].range as unknown as vscode.Range,
      {
        triggerKind: 1,
        diagnostics: [diags![0]] as unknown as vscode.Diagnostic[],
        only: MockCodeActionKind.QuickFix as unknown as vscode.CodeActionKind,
      },
      {} as vscode.CancellationToken
    );
    assert.equal(freeActions.length, 2);
    assert.equal(freeActions[0].title, 'ShipSafe: Copy AI Fix Prompt');
    assert.equal(freeActions[0].command?.command, 'shipsafe.copyFixPrompt');
    assert.equal(freeActions[1].command?.command, 'shipsafe.ignoreFinding');

    const lockedProActions = provider.provideCodeActions(
      { uri: uriA } as unknown as vscode.TextDocument,
      diags![1].range as unknown as vscode.Range,
      {
        triggerKind: 1,
        diagnostics: [diags![1]] as unknown as vscode.Diagnostic[],
        only: MockCodeActionKind.QuickFix as unknown as vscode.CodeActionKind,
      },
      {} as vscode.CancellationToken
    );
    assert.equal(lockedProActions.length, 2);
    assert.equal(lockedProActions[0].title, 'ShipSafe: Unlock Pro to Copy AI Fix Prompt');
    assert.equal(lockedProActions[0].command?.command, 'shipsafe.upgradeToPro');
    assert.equal(lockedProActions[1].command?.command, 'shipsafe.ignoreFinding');

    proUnlocked = true;
    const unlockedProActions = provider.provideCodeActions(
      { uri: uriA } as unknown as vscode.TextDocument,
      diags![1].range as unknown as vscode.Range,
      {
        triggerKind: 1,
        diagnostics: [diags![1]] as unknown as vscode.Diagnostic[],
        only: MockCodeActionKind.QuickFix as unknown as vscode.CodeActionKind,
      },
      {} as vscode.CancellationToken
    );
    assert.equal(unlockedProActions.length, 2);
    assert.equal(unlockedProActions[0].title, 'ShipSafe: Copy AI Fix Prompt');
    assert.equal(unlockedProActions[0].command?.command, 'shipsafe.copyFixPrompt');
    assert.equal(unlockedProActions[1].command?.command, 'shipsafe.ignoreFinding');

    manager.dispose();
  });
});

describe('ShipSafeStatusBar', () => {
  beforeEach(() => {
    resetMockVscode();
  });

  it('formats idle, scanning, and color-coded score states accurately', () => {
    const statusBar = new ShipSafeStatusBar();
    const item = getMockVscodeState().statusBarItems[0];
    assert.ok(item);
    assert.equal(item.shown, true);
    assert.equal(item.command, 'shipsafe.scanWorkspace');
    assert.equal(item.text, '$(shield) ShipSafe: Ready');

    statusBar.setScanning();
    assert.equal(item.text, '$(sync~spin) ShipSafe: Scanning...');

    statusBar.updateScore(makeScanResult([]).score); // 100
    assert.equal(item.text, '$(shield) ShipSafe: 100/100');
    assert.equal(item.backgroundColor, undefined);
    assert.ok(item.tooltip instanceof MockMarkdownString);
    assert.match(item.tooltip.value, /100\/100/);

    statusBar.updateScore(
      makeScanResult([makeFinding({ severity: 'critical' }), makeFinding({ id: '2', severity: 'high' })]).score
    ); // 70
    assert.equal(item.text, '$(shield) ShipSafe: 70/100');
    assert.equal(
      (getMockVscodeState().statusBarItems[0].backgroundColor as { id?: string } | undefined)?.id,
      'statusBarItem.warningBackground'
    );

    statusBar.updateScore(
      makeScanResult([
        makeFinding({ id: '1', severity: 'critical' }),
        makeFinding({ id: '2', severity: 'critical' }),
        makeFinding({ id: '3', severity: 'critical' }),
      ]).score,
      { filesScanned: 5 },
      2
    ); // 40
    assert.equal(item.text, '$(shield) ShipSafe: 40/100');
    assert.ok(item.tooltip instanceof MockMarkdownString);
    assert.match(item.tooltip.value, /Files Scanned: \*\*5\*\*/);
    assert.match(item.tooltip.value, /Suppressed \(Ignored\): \*\*2\*\*/);
    assert.equal(
      (getMockVscodeState().statusBarItems[0].backgroundColor as { id?: string } | undefined)?.id,
      'statusBarItem.errorBackground'
    );

    statusBar.dispose();
    assert.equal(item.disposed, true);
  });
});

describe('extension activate, commands, debounced save, and deactivate', () => {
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

  it('scans on activation, copies redacted fix prompts, debounces save scans, and cleans up on deactivate', async () => {
    tempRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'shipsafe-ext-'));
    const srcDir = path.join(tempRoot, 'src');
    await fs.mkdir(srcDir, { recursive: true });

    const secret = ['sk', 'proj', 'ExtensionTestSecretKey1234567890'].join('-');
    const fileA = path.join(srcDir, 'secrets.ts');
    await fs.writeFile(fileA, `export const apiKey = "${secret}";\n`, 'utf8');

    const state = getMockVscodeState();
    state.workspaceFolders = [
      {
        uri: MockUri.file(tempRoot),
        name: 'shipsafe-ext-test',
        index: 0,
      },
    ];

    const subscriptions: Array<{ dispose(): void }> = [];
    activate({ subscriptions } as unknown as vscode.ExtensionContext);

    // Wait briefly for the non-blocking initial workspace scan to finish.
    await new Promise((resolve) => setTimeout(resolve, 150));

    const statusItem = state.statusBarItems[0];
    const collection = state.diagnosticCollections[0];
    const output = state.outputChannels[0];
    assert.ok(statusItem);
    assert.ok(collection);
    assert.ok(output);

    assert.equal(statusItem.text, '$(shield) ShipSafe: 80/100');
    assert.equal(collection.get(MockUri.file(fileA))?.length, 1);

    // Verify OutputChannel never contains the raw secret.
    const combinedOutput = output.lines.join('\n');
    assert.equal(combinedOutput.includes(secret), false);
    assert.match(combinedOutput, /Launch Readiness Score: 80\/100/);

    // Invoke copyFixPrompt from cursor on line 0.
    state.activeTextEditor = {
      document: { uri: MockUri.file(fileA), fileName: fileA },
      selection: { active: new MockPosition(0, 24) },
    };
    const copyCmd = state.commands.get('shipsafe.copyFixPrompt');
    assert.ok(copyCmd);
    await copyCmd();

    assert.equal(state.clipboardText.includes(secret), false);
    assert.match(state.clipboardText, /sk-proj-\*\*\*REDACTED\*\*\*/);
    assert.ok(
      state.infoMessages.some((m) =>
        m.includes('ShipSafe: Copied AI fix prompt for [SS-SEC-001] (secrets redacted).')
      )
    );

    // Fix the file on disk and trigger debounced save twice within 50ms -> single rescan after 300ms.
    await fs.writeFile(fileA, 'export const apiKey = process.env.OPENAI_API_KEY;\n', 'utf8');
    const doc = { uri: MockUri.file(fileA), fileName: fileA };
    state.saveEmitter.fire(doc);
    await new Promise((resolve) => setTimeout(resolve, 50));
    state.saveEmitter.fire(doc);

    // Before 300ms elapses, diagnostics should still reflect the old scan.
    assert.equal(collection.get(MockUri.file(fileA))?.length, 1);

    // Wait past the 300ms debounce window.
    await new Promise((resolve) => setTimeout(resolve, 400));
    assert.equal(collection.get(MockUri.file(fileA)), undefined);
    assert.equal(statusItem.text, '$(shield) ShipSafe: 100/100');

    // Trigger save then close document before 300ms -> pending timer should be cancelled cleanly.
    await fs.writeFile(fileA, `export const apiKey = "${secret}";\n`, 'utf8');
    state.saveEmitter.fire(doc);
    state.closeEmitter.fire(doc);
    await new Promise((resolve) => setTimeout(resolve, 380));
    assert.equal(statusItem.text, '$(shield) ShipSafe: 100/100');

    // Manual scanCurrentFile catches the file immediately.
    const scanFileCmd = state.commands.get('shipsafe.scanCurrentFile');
    assert.ok(scanFileCmd);
    await scanFileCmd();
    assert.equal(statusItem.text, '$(shield) ShipSafe: 80/100');

    // scanOnSave = false suppresses debounced save scans.
    state.scanOnSave = false;
    await fs.writeFile(fileA, 'export const apiKey = process.env.OPENAI_API_KEY;\n', 'utf8');
    state.saveEmitter.fire(doc);
    await new Promise((resolve) => setTimeout(resolve, 360));
    assert.equal(statusItem.text, '$(shield) ShipSafe: 80/100');

    // Manual scanWorkspace picks up the clean state and shows summary toast.
    const scanWsCmd = state.commands.get('shipsafe.scanWorkspace');
    assert.ok(scanWsCmd);
    await scanWsCmd();
    assert.equal(statusItem.text, '$(shield) ShipSafe: 100/100');
    assert.ok(
      state.infoMessages.some((m) =>
        m.includes('ShipSafe: Launch Readiness Score 100/100 — 0 findings (ready to ship!).')
      )
    );

    // Deactivate disposes all resources.
    deactivate();
    assert.equal(collection.disposed, true);
    assert.equal(statusItem.disposed, true);
    assert.equal(output.disposed, true);
  });

  it('copies combined master fix prompt and exports redacted Markdown report via commands', async () => {
    tempRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'shipsafe-ext-report-'));
    const srcDir = path.join(tempRoot, 'src');
    await fs.mkdir(srcDir, { recursive: true });

    const secret = ['sk', 'proj', 'ReportIntegrationSecretKey123456'].join('-');
    const fileA = path.join(srcDir, 'ai.ts');
    await fs.writeFile(fileA, `export const key = "${secret}";\n`, 'utf8');

    const state = getMockVscodeState();
    state.workspaceFolders = [
      {
        uri: MockUri.file(tempRoot),
        name: 'shipsafe-report-test',
        index: 0,
      },
    ];
    const reportUri = MockUri.file(path.join(tempRoot, 'SHIPSAFE-REPORT.md'));
    state.saveDialogTarget = reportUri;
    await state.secrets.store(
      LICENSE_SECRET_STORAGE_KEY,
      JSON.stringify({
        plan: 'pro',
        licenseKeyMasked: 'PRO1-...-RPT1',
        activatedAt: new Date().toISOString(),
      })
    );

    activate({
      subscriptions: [],
      secrets: state.secrets,
    } as unknown as vscode.ExtensionContext);
    await new Promise((resolve) => setTimeout(resolve, 150));

    // 1. Copy All AI Fix Prompts
    const copyAllCmd = state.commands.get('shipsafe.copyAllFixPrompts');
    assert.ok(copyAllCmd);
    await copyAllCmd();

    assert.equal(state.clipboardText.includes(secret), false);
    assert.match(state.clipboardText, /## CRITICAL/);
    assert.match(state.clipboardText, /### 1\. \[SS-SEC-001\]/);
    assert.match(state.clipboardText, /sk-proj-\*\*\*REDACTED\*\*\*/);

    // 2. Export Markdown Security Report
    const exportCmd = state.commands.get('shipsafe.exportReport');
    assert.ok(exportCmd);
    await exportCmd();

    assert.equal(state.writtenFiles.length, 1);
    const written = state.writtenFiles[0];
    assert.equal(written.uri.fsPath, reportUri.fsPath);
    assert.equal(written.content.includes(secret), false);
    assert.match(written.content, /^# ShipSafe Security Report/m);
    assert.match(written.content, /\| Launch Readiness Score \| \*\*80\/100\*\* \|/);
    assert.match(written.content, /- \[ \] \*\*\[CRITICAL\] `SS-SEC-001`/);
    assert.ok(
      written.content
        .trimEnd()
        .endsWith('Generated locally by ShipSafe — Zero code left your machine.')
    );
    assert.equal(state.shownDocuments.length, 1);

    // 3. Re-scan after single-file fix and verify clean copyAll + clean report
    await fs.writeFile(fileA, 'export const key = process.env.OPENAI_API_KEY;\n', 'utf8');
    state.activeTextEditor = {
      document: { uri: MockUri.file(fileA), fileName: fileA },
      selection: { active: new MockPosition(0, 0) },
    };
    const scanFileCmd = state.commands.get('shipsafe.scanCurrentFile');
    assert.ok(scanFileCmd);
    await scanFileCmd();

    state.clipboardText = '';
    await copyAllCmd();
    assert.equal(state.clipboardText, '');
    assert.ok(
      state.infoMessages.some((m) =>
        m.includes('ShipSafe: No security findings to copy — your workspace is clean.')
      )
    );

    state.saveDialogTarget = MockUri.file(path.join(tempRoot, 'SHIPSAFE-CLEAN.md'));
    await exportCmd();
    assert.equal(state.writtenFiles.length, 2);
    assert.match(state.writtenFiles[1].content, /All clear — 0 security issues detected\./);
    assert.match(state.writtenFiles[1].content, /READY TO SHIP/);
  });

  it('registers all 10 commands and installs pre-commit hook only when Pro is active', async () => {
    tempRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'shipsafe-ext-hook-'));
    await fs.mkdir(path.join(tempRoot, '.git'), { recursive: true });

    const state = getMockVscodeState();
    state.workspaceFolders = [
      {
        uri: MockUri.file(tempRoot),
        name: 'shipsafe-hook-test',
        index: 0,
      },
    ];

    activate({
      subscriptions: [],
      secrets: state.secrets,
    } as unknown as vscode.ExtensionContext);
    await new Promise((resolve) => setTimeout(resolve, 120));

    for (const cmd of [
      'shipsafe.scanWorkspace',
      'shipsafe.scanCurrentFile',
      'shipsafe.copyFixPrompt',
      'shipsafe.openDashboard',
      'shipsafe.copyAllFixPrompts',
      'shipsafe.exportReport',
      'shipsafe.activateLicense',
      'shipsafe.deactivateLicense',
      'shipsafe.upgradeToPro',
      'shipsafe.installPreCommitHook',
    ]) {
      assert.equal(state.commands.has(cmd), true, `Missing registered command ${cmd}`);
    }

    const hookCmd = state.commands.get('shipsafe.installPreCommitHook')!;
    const hookFile = path.join(tempRoot, '.git', 'hooks', 'pre-commit');

    // Free plan: gated, hook not created; dismissing upgradeToPro must NOT open external URL
    state.infoMessageSelection = undefined;
    await state.commands.get('shipsafe.upgradeToPro')!();
    assert.equal(state.openedExternalUrls.length, 0);

    state.infoMessageSelection = 'Get Pro — $19 One-Time';
    await state.commands.get('shipsafe.upgradeToPro')!();
    assert.equal(state.openedExternalUrls.length, 1);
    state.infoMessageSelection = undefined;

    await hookCmd();
    assert.equal(
      await fs.access(hookFile).then(() => true).catch(() => false),
      false
    );

    // Activate Pro -> installPreCommitHook creates .git/hooks/pre-commit and inputBox masks key (password: true)
    state.inputBoxValue = 'HOOK-1111-2222-PRO9';
    const originalFetch = globalThis.fetch;
    globalThis.fetch = (async () =>
      ({
        ok: true,
        status: 201,
        json: async () => ({
          id: 'lki_hook_1',
          product_id: EXPECTED_PRODUCT_ID ?? 'pdt_test_shipsafe',
        }),
      }) as unknown as Response) as typeof globalThis.fetch;
    try {
      await state.commands.get('shipsafe.activateLicense')!();
    } finally {
      globalThis.fetch = originalFetch;
    }

    const lastInputOptions = state.inputBoxCalls.at(-1) as { password?: boolean } | undefined;
    assert.equal(lastInputOptions?.password, true);

    await hookCmd();
    assert.equal(
      await fs.access(hookFile).then(() => true).catch(() => false),
      true
    );
  });
});
