import assert from 'node:assert/strict';
import * as fs from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';
import { describe, it } from 'node:test';
import { buildMasterFixPrompt } from '../../src/prompts/fixPromptBuilder';
import { buildMarkdownReport } from '../../src/reports/markdownReport';
import { getScoreVerdict } from '../../src/scanner/coverage';
import {
  calculateScore,
  deduplicateFindings,
  scanFile,
  scanWorkspace,
  sortFindings,
} from '../../src/scanner/engine';
import { MAX_FILE_SIZE_BYTES } from '../../src/scanner/fileWalker';
import type { Finding, Rule } from '../../src/types';

function makeDummyFinding(overrides: Partial<Finding>): Finding {
  return {
    id: 'SS-SEC-001:src/a.ts:1:1',
    ruleId: 'SS-SEC-001',
    title: 'Test Finding',
    severity: 'critical',
    category: 'secrets',
    tier: 'free',
    filePath: '/repo/src/a.ts',
    relativePath: 'src/a.ts',
    line: 1,
    column: 1,
    endLine: 1,
    endColumn: 10,
    snippet: 'const x = 1;',
    message: 'Test message',
    explanation: 'Test explanation',
    fixPrompt: 'Fix it',
    ...overrides,
  };
}

describe('engine scoring, deduplication, and sorting', () => {
  it('calculates Launch Readiness Score accurately and floors at 0', () => {
    assert.equal(calculateScore([]).score, 100);

    const mixed = calculateScore([
      makeDummyFinding({ severity: 'critical' }),
      makeDummyFinding({ severity: 'high' }),
      makeDummyFinding({ severity: 'medium' }),
    ]);
    assert.equal(mixed.score, 66);
    assert.equal(mixed.criticalCount, 1);
    assert.equal(mixed.highCount, 1);
    assert.equal(mixed.mediumCount, 1);
    assert.equal(mixed.penaltyPoints, 34);

    const floored = calculateScore(
      Array.from({ length: 6 }, (_, i) =>
        makeDummyFinding({ id: `f-${i}`, line: i + 1, severity: 'critical' })
      )
    );
    assert.equal(floored.score, 0);
    assert.equal(floored.penaltyPoints, 120);
  });

  it('deduplicates identical rule/path/line/column findings and sorts deterministically', () => {
    const f1 = makeDummyFinding({ ruleId: 'SS-CFG-001', severity: 'medium', relativePath: 'b.ts', line: 5, column: 1 });
    const f2 = makeDummyFinding({ ruleId: 'SS-CFG-001', severity: 'medium', relativePath: 'b.ts', line: 5, column: 1 });
    const f3 = makeDummyFinding({ ruleId: 'SS-SEC-001', severity: 'critical', relativePath: 'z.ts', line: 10, column: 1 });
    const f4 = makeDummyFinding({ ruleId: 'SS-CFG-002', severity: 'high', relativePath: 'a.ts', line: 2, column: 1 });

    const deduped = deduplicateFindings([f1, f2, f3, f4]);
    assert.equal(deduped.length, 3);

    const sorted = sortFindings(deduped);
    assert.deepEqual(
      sorted.map((f) => f.ruleId),
      ['SS-SEC-001', 'SS-CFG-002', 'SS-CFG-001']
    );
  });
});

describe('scanWorkspace & scanFile', () => {
  it('executes both free and pro rules, redacts secrets, and computes scan results', async () => {
    const root = await fs.mkdtemp(path.join(os.tmpdir(), 'shipsafe-engine-'));
    try {
      const secretVal = ['sk', 'proj', 'EngineTestSecretValue1234567890'].join('-');
      const filePath = path.join(root, 'src', 'client.ts');
      await fs.mkdir(path.dirname(filePath), { recursive: true });
      await fs.writeFile(filePath, `const key = "${secretVal}";\n`, 'utf8');

      const freeRule: Rule = {
        id: 'SS-TEST-FREE',
        title: 'Test Free Rule',
        severity: 'critical',
        category: 'secrets',
        tier: 'free',
        explanation: 'Hardcoded secret',
        fixPromptTemplate: 'Use env vars.',
        evaluate: ({ file }) => {
          const idx = file.content.indexOf(secretVal);
          if (idx === -1) return [];
          return [
            {
              line: 1,
              column: idx + 1,
              secretMatches: [secretVal],
            },
          ];
        },
      };

      const proRule: Rule = {
        id: 'SS-TEST-PRO',
        title: 'Test Pro Rule',
        severity: 'medium',
        category: 'misconfig',
        tier: 'pro',
        explanation: 'Pro tier test rule still executes in Sprint 1.',
        fixPromptTemplate: 'Fix config.',
        evaluate: () => [{ line: 1 }],
      };

      const wsResult = await scanWorkspace(root, [freeRule, proRule]);
      assert.equal(wsResult.mode, 'workspace');
      assert.equal(wsResult.filesScanned, 1);
      assert.equal(wsResult.findings.length, 2);
      assert.equal(wsResult.score.score, 76); // 100 - 20 - 4

      for (const finding of wsResult.findings) {
        assert.equal(finding.snippet.includes(secretVal), false);
        assert.equal(finding.fixPrompt.includes(secretVal), false);
      }

      const fileResult = await scanFile(filePath, root, [freeRule, proRule]);
      assert.equal(fileResult.mode, 'file');
      assert.equal(fileResult.targetFile, 'src/client.ts');
      assert.equal(fileResult.findings.length, 2);
      assert.equal(fileResult.score.score, 76);

      const missingResult = await scanFile(path.join(root, 'does-not-exist.ts'), root, [freeRule]);
      assert.equal(missingResult.filesScanned, 0);
      assert.equal(missingResult.filesSkipped, 1);
      assert.equal(missingResult.skipReasons?.['not-found'], 1);
      assert.equal(missingResult.score.score, 100);
    } finally {
      await fs.rm(root, { recursive: true, force: true });
    }
  });

  it('reports NOT ASSESSED when 0 eligible files are scanned (large .ipynb >500 KB) and flags incomplete coverage when >=1 file is scanned', async () => {
    const rootOnlyLarge = await fs.mkdtemp(path.join(os.tmpdir(), 'shipsafe-cov-zero-'));
    const rootMixed = await fs.mkdtemp(path.join(os.tmpdir(), 'shipsafe-cov-mixed-'));
    try {
      const largeNotebook = JSON.stringify({
        cells: [{ cell_type: 'markdown', source: ['# ' + 'x'.repeat(MAX_FILE_SIZE_BYTES + 1024)] }],
        nbformat: 4,
      });

      // 1. Workspace with ONLY a >500 KB benign notebook -> 0 scanned, 1 skipped, NOT ASSESSED
      await fs.writeFile(path.join(rootOnlyLarge, 'huge.ipynb'), largeNotebook, 'utf8');
      const zeroRes = await scanWorkspace(rootOnlyLarge);
      assert.equal(zeroRes.filesScanned, 0);
      assert.equal(zeroRes.filesSkipped, 1);
      assert.equal(zeroRes.skipReasons?.['too-large'], 1);
      assert.equal(getScoreVerdict(zeroRes.score.score, zeroRes.filesScanned).label, 'NOT ASSESSED');

      const zeroMaster = buildMasterFixPrompt(zeroRes);
      const zeroReport = buildMarkdownReport(zeroRes);
      assert.match(zeroMaster, /NOT ASSESSED/i);
      assert.equal(zeroMaster.includes('READY TO SHIP'), false);
      assert.match(zeroReport, /NOT ASSESSED/);
      assert.equal(zeroReport.includes('READY TO SHIP'), false);
      assert.equal(zeroReport.includes('100/100'), false);

      // 2. Workspace with 1 clean file + 1 large >500 KB notebook -> score 100/100 + incomplete indicator
      await fs.writeFile(path.join(rootMixed, 'clean.py'), 'print("hello world")\n', 'utf8');
      await fs.writeFile(path.join(rootMixed, 'huge.ipynb'), largeNotebook, 'utf8');
      const mixedRes = await scanWorkspace(rootMixed);
      assert.equal(mixedRes.filesScanned, 1);
      assert.equal(mixedRes.filesSkipped, 1);
      assert.equal(mixedRes.skipReasons?.['too-large'], 1);
      assert.equal(mixedRes.score.score, 100);
      assert.equal(getScoreVerdict(mixedRes.score.score, mixedRes.filesScanned).label, 'READY TO SHIP');

      const mixedMaster = buildMasterFixPrompt(mixedRes);
      const mixedReport = buildMarkdownReport(mixedRes);
      assert.match(mixedMaster, /1 file skipped \(>500 KB\)/);
      assert.match(mixedReport, /1 file skipped \((?:>|&gt;)500 KB\)/);
    } finally {
      await fs.rm(rootOnlyLarge, { recursive: true, force: true });
      await fs.rm(rootMixed, { recursive: true, force: true });
    }
  });
});
