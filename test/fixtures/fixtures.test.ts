import assert from 'node:assert/strict';
import * as fs from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';
import { after, before, describe, it } from 'node:test';
import type * as vscode from 'vscode';
import { ALL_RULES, getRuleById } from '../../src/rules';
import { calculateScore, scanWorkspace } from '../../src/scanner/engine';
import type { Finding, ScanResult } from '../../src/types';
import {
  createSyntheticSecrets,
  writeSafeWorkspace,
  writeVulnerableWorkspace,
  type SyntheticSecrets,
} from '../helpers/vulnerableFixtureBuilder';
import {
  getMockVscodeState,
  installVscodeMock,
  MockPosition,
  MockUri,
  resetMockVscode,
} from '../vscode/mockVscode';

installVscodeMock();

const { activate, deactivate } = require('../../src/extension') as typeof import('../../src/extension');

const REPO_ROOT = path.resolve(__dirname, '../../..');
const VULNERABLE_MISCONFIG_DIR = path.join(REPO_ROOT, 'test', 'fixtures', 'vulnerable');
const SAFE_FIXTURE_DIR = path.join(REPO_ROOT, 'test', 'fixtures', 'safe');

const ALL_21_RULE_IDS = ALL_RULES.map((r) => r.id).sort();

function assertAll21RulesAndNoSecretLeaks(result: ScanResult, secrets: SyntheticSecrets): void {
  assert.equal(result.ruleCount, 21);
  const detectedRuleIds = Array.from(new Set(result.findings.map((f) => f.ruleId))).sort();

  for (const expectedId of ALL_21_RULE_IDS) {
    assert.ok(
      detectedRuleIds.includes(expectedId),
      `Expected vulnerable fixture scan to trigger ${expectedId}. Detected: ${detectedRuleIds.join(', ')}`
    );
  }
  assert.deepEqual(detectedRuleIds, ALL_21_RULE_IDS);

  for (const finding of result.findings) {
    const rule = getRuleById(finding.ruleId);
    assert.ok(rule, `Unknown rule ${finding.ruleId}`);

    // Verify fixPrompt structure: relativePath, line number, redacted snippet, root cause, fix instructions
    assert.ok(
      finding.fixPrompt.includes(finding.relativePath),
      `fixPrompt missing relativePath ${finding.relativePath} for ${finding.ruleId}`
    );
    assert.ok(
      finding.fixPrompt.includes(`line ${finding.line}`),
      `fixPrompt missing line ${finding.line} for ${finding.ruleId}`
    );
    assert.ok(
      finding.fixPrompt.includes(finding.snippet),
      `fixPrompt missing redacted snippet for ${finding.ruleId}`
    );
    assert.ok(
      finding.fixPrompt.includes(finding.explanation.trim()),
      `fixPrompt missing root cause explanation for ${finding.ruleId}`
    );
    assert.ok(
      finding.fixPrompt.includes((finding.remediation ?? rule.fixPromptTemplate).trim()),
      `fixPrompt missing fix instructions for ${finding.ruleId}`
    );

    // Verify ZERO raw secrets leak anywhere in finding fields
    for (const rawSecret of secrets.rawSecretFragments) {
      assert.equal(
        finding.snippet.includes(rawSecret),
        false,
        `Raw secret leaked in snippet for ${finding.ruleId} (${finding.relativePath}:${finding.line})`
      );
      assert.equal(
        finding.fixPrompt.includes(rawSecret),
        false,
        `Raw secret leaked in fixPrompt for ${finding.ruleId} (${finding.relativePath}:${finding.line})`
      );
      assert.equal(
        finding.message.includes(rawSecret),
        false,
        `Raw secret leaked in message for ${finding.ruleId} (${finding.relativePath}:${finding.line})`
      );
    }
  }
}

describe('ShipSafe fixture integration suite (vulnerable vs safe)', () => {
  let tempVulnerableDir: string;
  let tempSafeDir: string;
  let secrets: SyntheticSecrets;

  before(async () => {
    const tmpBase = await fs.mkdtemp(path.join(os.tmpdir(), 'shipsafe-fixtures-'));
    tempVulnerableDir = path.join(tmpBase, 'vulnerable');
    tempSafeDir = path.join(tmpBase, 'safe');
    secrets = createSyntheticSecrets();

    await writeVulnerableWorkspace(REPO_ROOT, tempVulnerableDir, secrets);
    await writeSafeWorkspace(REPO_ROOT, tempSafeDir, secrets);
  });

  after(async () => {
    deactivate();
    if (tempVulnerableDir) {
      await fs.rm(path.dirname(tempVulnerableDir), { recursive: true, force: true });
    }
  });

  it('detects all 21 rules in dynamically generated vulnerable fixtures without leaking any raw secret', async () => {
    const generatedResult = await scanWorkspace(tempVulnerableDir);
    assertAll21RulesAndNoSecretLeaks(generatedResult, secrets);
    assert.equal(generatedResult.score.score, 0);

    // Checked-in non-secret misconfig fixtures also trigger SS-CFG-003..010 directly
    const misconfigResult = await scanWorkspace(VULNERABLE_MISCONFIG_DIR);
    const misconfigIds = new Set(misconfigResult.findings.map((f) => f.ruleId));
    for (const expectedMisconfig of [
      'SS-CFG-003',
      'SS-CFG-004',
      'SS-CFG-005',
      'SS-CFG-006',
      'SS-CFG-007',
      'SS-CFG-008',
      'SS-CFG-009',
      'SS-CFG-010',
    ]) {
      assert.ok(
        misconfigIds.has(expectedMisconfig),
        `Expected checked-in misconfig fixture to trigger ${expectedMisconfig}`
      );
    }
  });

  it('produces 0 findings and score 100 on test/fixtures/safe (including gitignored .env)', async () => {
    const clonedSafe = await scanWorkspace(tempSafeDir);
    assert.deepEqual(clonedSafe.findings, []);
    assert.equal(clonedSafe.score.score, 100);
    assert.equal(clonedSafe.score.totalFindings, 0);
    assert.equal(clonedSafe.score.penaltyPoints, 0);
    assert.ok(clonedSafe.filesScanned >= 10);

    const directSafe = await scanWorkspace(SAFE_FIXTURE_DIR);
    assert.deepEqual(directSafe.findings, []);
    assert.equal(directSafe.score.score, 100);
  });

  it('never leaks secrets via VS Code diagnostics, output channel, or clipboard copyFixPrompt on vulnerable fixtures', async () => {
    resetMockVscode();
    const state = getMockVscodeState();
    state.workspaceFolders = [
      {
        uri: MockUri.file(tempVulnerableDir),
        name: 'vulnerable-fixture',
        index: 0,
      },
    ];

    activate({ subscriptions: [] } as unknown as vscode.ExtensionContext);
    const scanCmd = state.commands.get('shipsafe.scanWorkspace');
    assert.ok(scanCmd);
    await scanCmd();

    const outputText = state.outputChannels[0]?.lines.join('\n') ?? '';
    const collection = state.diagnosticCollections[0];
    assert.ok(collection);
    assert.equal(state.statusBarItems[0]?.text, '$(shield) ShipSafe: 0/100');

    for (const rawSecret of secrets.rawSecretFragments) {
      assert.equal(
        outputText.includes(rawSecret),
        false,
        `Output channel leaked raw secret: ${rawSecret.slice(0, 8)}...`
      );
    }

    for (const diags of collection.entries.values()) {
      for (const diag of diags) {
        for (const rawSecret of secrets.rawSecretFragments) {
          assert.equal(
            diag.message.includes(rawSecret),
            false,
            `Diagnostic message leaked raw secret in ${diag.code}`
          );
        }
      }
    }

    // Copy fix prompt for the .env finding and verify clipboard is redacted
    const envFile = path.join(tempVulnerableDir, '.env');
    state.activeTextEditor = {
      document: { uri: MockUri.file(envFile), fileName: envFile },
      selection: { active: new MockPosition(2, 5) },
    };
    const copyCmd = state.commands.get('shipsafe.copyFixPrompt');
    assert.ok(copyCmd);
    await copyCmd();

    assert.ok(state.clipboardText.includes('SS-'));
    for (const rawSecret of secrets.rawSecretFragments) {
      assert.equal(state.clipboardText.includes(rawSecret), false);
    }

    deactivate();
  });

  it('verifies Launch Readiness Score weighted deductions and boundary clamping', () => {
    const mk = (severity: Finding['severity'], idx: number): Finding => ({
      id: `R:${idx}`,
      ruleId: `SS-TEST-${idx}`,
      title: 'Test',
      severity,
      category: 'misconfig',
      tier: 'free',
      filePath: `/repo/f${idx}.ts`,
      relativePath: `f${idx}.ts`,
      line: 1,
      column: 1,
      endLine: 1,
      endColumn: 2,
      snippet: 'x',
      message: 'x',
      explanation: 'x',
      fixPrompt: 'x',
    });

    assert.equal(calculateScore([]).score, 100);
    assert.equal(calculateScore([mk('critical', 1)]).score, 80);
    assert.equal(calculateScore([mk('high', 1)]).score, 90);
    assert.equal(calculateScore([mk('medium', 1)]).score, 96);

    // 2 critical (-40) + 3 high (-30) + 4 medium (-16) = 86 penalty -> 14
    const exact = calculateScore([
      mk('critical', 1),
      mk('critical', 2),
      mk('high', 3),
      mk('high', 4),
      mk('high', 5),
      mk('medium', 6),
      mk('medium', 7),
      mk('medium', 8),
      mk('medium', 9),
    ]);
    assert.equal(exact.penaltyPoints, 86);
    assert.equal(exact.score, 14);

    // Floor at 0 for many critical findings
    const many = calculateScore(Array.from({ length: 12 }, (_, i) => mk('critical', i)));
    assert.equal(many.penaltyPoints, 240);
    assert.equal(many.score, 0);
  });
});
