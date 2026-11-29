import assert from 'node:assert/strict';
import * as fs from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';
import { describe, it } from 'node:test';
import { buildMarkdownReport } from '../../src/reports/markdownReport';
import { scanWorkspace } from '../../src/scanner/engine';
import type { Finding, ScanResult } from '../../src/types';
import {
  createSyntheticSecrets,
  writeVulnerableWorkspace,
} from '../helpers/vulnerableFixtureBuilder';

const REPO_ROOT = path.resolve(__dirname, '../../..');
const SAFE_FIXTURE_DIR = path.join(REPO_ROOT, 'test', 'fixtures', 'safe');

function makeScanResult(findings: Finding[], overrides: Partial<ScanResult> = {}): ScanResult {
  const criticalCount = findings.filter((f) => f.severity === 'critical').length;
  const highCount = findings.filter((f) => f.severity === 'high').length;
  const mediumCount = findings.filter((f) => f.severity === 'medium').length;
  const penaltyPoints = criticalCount * 20 + highCount * 10 + mediumCount * 4;
  return {
    workspaceRoot: '/workspace/client-app',
    mode: 'workspace',
    scannedAt: '2026-11-29T08:09:14Z',
    durationMs: 42,
    filesScanned: 18,
    filesSkipped: 2,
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

function makeFinding(overrides: Partial<Finding> = {}): Finding {
  return {
    id: 'SS-SEC-001:src/lib/ai.ts:5:1',
    ruleId: 'SS-SEC-001',
    title: 'Hardcoded OpenAI API Key',
    severity: 'critical',
    category: 'secrets',
    tier: 'free',
    filePath: '/workspace/client-app/src/lib/ai.ts',
    relativePath: 'src/lib/ai.ts',
    line: 5,
    column: 1,
    endLine: 5,
    endColumn: 40,
    snippet: 'const openaiKey = "sk-proj-***REDACTED***";',
    message: 'Hardcoded OpenAI key detected.',
    explanation: 'API keys in source expose billing quotas.',
    fixPrompt: 'Move to process.env.OPENAI_API_KEY.',
    ...overrides,
  };
}

describe('buildMarkdownReport', () => {
  it('renders clean-workspace report with summary table, READY TO SHIP verdict, and exact footer', () => {
    const report = buildMarkdownReport(makeScanResult([]));

    assert.ok(report.startsWith('# ShipSafe Security Report\n'));
    assert.match(report, /\*\*100\/100\*\*/);
    assert.match(report, /\*\*READY TO SHIP\*\*/);
    assert.match(report, /\| Launch Readiness Score \| \*\*100\/100\*\* \|/);
    assert.match(report, /\| Verdict \| \*\*READY TO SHIP\*\* \|/);
    assert.match(report, /\| Total Findings \| 0 \|/);
    assert.match(report, /\| Files Scanned \| 18 \|/);
    assert.match(report, /\| Scan Duration \| 42 ms \|/);
    assert.match(report, /\| Scanned At \| `2026-11-29T08:09:14Z` \|/);
    assert.match(report, /All clear — 0 security issues detected\./);
    assert.ok(
      report.trimEnd().endsWith('Generated locally by ShipSafe — Zero code left your machine.')
    );
  });

  it('maps score thresholds to ALMOST READY, FIX BEFORE LAUNCH, and DO NOT SHIP verdicts', () => {
    const almostReady = buildMarkdownReport(
      makeScanResult([makeFinding({ severity: 'medium', ruleId: 'SS-CFG-007' })])
    );
    assert.match(almostReady, /96\/100/);
    assert.match(almostReady, /ALMOST READY/);

    const fixBeforeLaunch = buildMarkdownReport(
      makeScanResult([
        makeFinding({ id: '1', severity: 'critical' }),
        makeFinding({ id: '2', severity: 'high', ruleId: 'SS-CFG-006' }),
      ])
    );
    assert.match(fixBeforeLaunch, /70\/100/);
    assert.match(fixBeforeLaunch, /FIX BEFORE LAUNCH/);

    const doNotShip = buildMarkdownReport(
      makeScanResult([
        makeFinding({ id: '1', severity: 'critical' }),
        makeFinding({ id: '2', severity: 'critical', line: 10 }),
        makeFinding({ id: '3', severity: 'critical', line: 20 }),
      ])
    );
    assert.match(doNotShip, /40\/100/);
    assert.match(doNotShip, /DO NOT SHIP/);
  });

  it('orders checklist items by severity -> path -> line, escapes Markdown/HTML breaks, and never leaks secrets', () => {
    const rawOpenAi = ['sk', 'proj', 'ReportOpenAiSecretValue12345678'].join('-');
    const rawStripe = ['sk', 'live', '51ReportStripeSecret1234567890'].join('_');

    const mediumFinding = makeFinding({
      id: 'SS-CFG-007:src/z.ts:12:1',
      ruleId: 'SS-CFG-007',
      title: 'Eval *Danger* <script>alert(1)</script>',
      severity: 'medium',
      category: 'misconfig',
      relativePath: 'src/z.ts',
      line: 12,
      snippet: 'eval("```" + x)',
      explanation: 'Uses <script> injection vector\nacross lines and `safeCode`.',
      fixPrompt: 'Use `JSON.parse()` instead of <eval>.',
    });

    const highFinding = makeFinding({
      id: 'SS-CFG-006:src/a.ts:20:1',
      ruleId: 'SS-CFG-006',
      title: 'XSS Sink',
      severity: 'high',
      category: 'misconfig',
      relativePath: 'src/a.ts',
      line: 20,
      snippet: `el.innerHTML = "${rawStripe}";`,
      explanation: 'Direct DOM injection.',
      fixPrompt: 'Sanitize with DOMPurify.',
    });

    const criticalFinding = makeFinding({
      id: 'SS-SEC-001:src/lib/ai.ts:5:1',
      ruleId: 'SS-SEC-001',
      title: 'Hardcoded OpenAI API Key',
      severity: 'critical',
      relativePath: 'src/lib/ai.ts',
      line: 5,
      snippet: `const key = "${rawOpenAi}";`,
      message: `Leaked ${rawOpenAi}`,
      explanation: `Hardcoding ${rawOpenAi} leaks billing access.`,
      fixPrompt: 'Use process.env.OPENAI_API_KEY.',
    });

    const report = buildMarkdownReport(
      makeScanResult([mediumFinding, highFinding, criticalFinding], {
        workspaceRoot: '/tmp/app|name<bad>',
        scannedAt: '2026-11-29|08:00<tag>',
      })
    );

    // Checklist formatting and order
    const critIdx = report.indexOf(
      '- [ ] **[CRITICAL] `SS-SEC-001` — Hardcoded OpenAI API Key** (`src/lib/ai.ts:5`)'
    );
    const highIdx = report.indexOf(
      '- [ ] **[HIGH] `SS-CFG-006` — XSS Sink** (`src/a.ts:20`)'
    );
    const medIdx = report.indexOf('- [ ] **[MEDIUM] `SS-CFG-007`');
    assert.ok(critIdx !== -1 && highIdx !== -1 && medIdx !== -1);
    assert.ok(critIdx < highIdx && highIdx < medIdx);

    // Table and prose escaping without corrupting inline backticks or fenced snippets
    assert.ok(report.includes('app\\|name&lt;bad&gt;'));
    assert.ok(report.includes('2026-11-29\\|08:00&lt;tag&gt;'));
    assert.ok(report.includes('Eval \\*Danger\\* &lt;script&gt;alert(1)&lt;/script&gt;'));
    assert.ok(report.includes('Uses &lt;script&gt; injection vector across lines and `safeCode`.'));
    assert.ok(report.includes('  ~~~~\n  eval("```" + x)\n  ~~~~'));

    // Zero raw secret leakage
    assert.equal(report.includes(rawOpenAi), false);
    assert.equal(report.includes(rawStripe), false);
    assert.ok(report.includes('sk-proj-***REDACTED***'));
    assert.ok(report.includes('sk_live_***REDACTED***'));

    // Exact footer
    assert.ok(
      report.trimEnd().endsWith('Generated locally by ShipSafe — Zero code left your machine.')
    );
  });

  it('generates full Markdown security report for 20-rule vulnerable workspace and safe fixture without leaking secrets', async () => {
    const tmpBase = await fs.mkdtemp(path.join(os.tmpdir(), 'shipsafe-md-report-'));
    try {
      const secrets = createSyntheticSecrets();
      await writeVulnerableWorkspace(REPO_ROOT, tmpBase, secrets);

      const vulnResult = await scanWorkspace(tmpBase);
      assert.equal(vulnResult.score.score, 0);
      assert.ok(vulnResult.findings.length >= 20);

      const vulnReport = buildMarkdownReport(vulnResult);

      assert.ok(vulnReport.startsWith('# ShipSafe Security Report\n'));
      assert.match(vulnReport, /\| Launch Readiness Score \| \*\*0\/100\*\* \|/);
      assert.match(vulnReport, /\| Verdict \| \*\*DO NOT SHIP\*\* \|/);
      assert.match(
        vulnReport,
        new RegExp(`\\| Total Findings \\| ${vulnResult.score.totalFindings} \\|`)
      );
      assert.match(
        vulnReport,
        new RegExp(`\\| Critical Findings \\| ${vulnResult.score.criticalCount} \\|`)
      );
      assert.match(
        vulnReport,
        new RegExp(`\\| High Findings \\| ${vulnResult.score.highCount} \\|`)
      );
      assert.match(
        vulnReport,
        new RegExp(`\\| Medium Findings \\| ${vulnResult.score.mediumCount} \\|`)
      );
      assert.match(
        vulnReport,
        new RegExp(`\\| Files Scanned \\| ${vulnResult.filesScanned} \\|`)
      );

      for (const finding of vulnResult.findings) {
        assert.ok(
          vulnReport.includes(
            `- [ ] **[${finding.severity.toUpperCase()}] \`${finding.ruleId}\``
          ),
          `Missing checklist item for ${finding.ruleId}`
        );
        assert.ok(
          vulnReport.includes(`(\`${finding.relativePath}:${finding.line}\`)`),
          `Missing location for ${finding.ruleId}`
        );
      }

      assert.ok(
        vulnReport
          .trimEnd()
          .endsWith('Generated locally by ShipSafe — Zero code left your machine.')
      );

      for (const rawSecret of secrets.rawSecretFragments) {
        assert.equal(
          vulnReport.includes(rawSecret),
          false,
          `Raw secret fragment leaked in buildMarkdownReport: ${rawSecret.slice(0, 8)}...`
        );
      }

      const safeResult = await scanWorkspace(SAFE_FIXTURE_DIR);
      assert.equal(safeResult.findings.length, 0);
      const safeReport = buildMarkdownReport(safeResult);
      assert.ok(safeReport.startsWith('# ShipSafe Security Report\n'));
      assert.match(safeReport, /\| Launch Readiness Score \| \*\*100\/100\*\* \|/);
      assert.match(safeReport, /\| Verdict \| \*\*READY TO SHIP\*\* \|/);
      assert.match(safeReport, /All clear — 0 security issues detected\./);
      assert.ok(
        safeReport
          .trimEnd()
          .endsWith('Generated locally by ShipSafe — Zero code left your machine.')
      );
    } finally {
      await fs.rm(tmpBase, { recursive: true, force: true });
    }
  });
});
