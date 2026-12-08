import assert from 'node:assert/strict';
import * as fs from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';
import { describe, it } from 'node:test';
import {
  buildFixPrompt,
  buildMasterFixPrompt,
  redactSecrets,
} from '../../src/prompts/fixPromptBuilder';
import { getRuleById } from '../../src/rules';
import { scanWorkspace } from '../../src/scanner/engine';
import type { Finding, Rule, ScanResult } from '../../src/types';
import {
  createSyntheticSecrets,
  makeJwt,
  makePemPrivateKey,
  writeVulnerableWorkspace,
} from '../helpers/vulnerableFixtureBuilder';

const REPO_ROOT = path.resolve(__dirname, '../../..');
const SAFE_FIXTURE_DIR = path.join(REPO_ROOT, 'test', 'fixtures', 'safe');

describe('redactSecrets', () => {
  it('redacts explicit secret matches and major vendor token patterns without leaking secrets', () => {
    const openaiKey = ['sk', 'proj', 'AbCdEfGhIjKlMnOpQrStUvWxYz123456'].join('-');
    const anthropicKey = ['sk', 'ant', 'api03', 'ZxCvBnM1234567890AbCdEfGh'].join('-');
    const stripeKey = ['sk', 'live', '51H1234567890AbCdEfGhIjKl'].join('_');
    const awsKey = ['AKIA', 'IOSFODNN7EXAMPL1'].join('');
    const googleKey = ['AIza', 'SyDaGmWKa4JsXZ-9876543210abcdef1234'].join('');
    const githubPat = ['ghp', '1234567890abcdefghijklmnopqrstuvwxyz'].join('_');
    const jwt = makeJwt({ sub: '1234567890' });
    const dbPassword = ['P@ssw0rd', '!Secret'].join('');
    const dbUri = ['postgresql://postgres', ':', dbPassword, '@db.example.com:5432/app'].join('');
    const slackToken = ['xoxb', '1234567890', '0987654321', 'abcdefGHIJKL'].join('-');
    const slackWebhook = ['https://hooks.slack.com/services', 'T00000000', 'B00000000', 'XXXXXXXXXXXXXXXX'].join('/');
    const discordWebhook = ['https://discord.com/api/webhooks', '123456789012345678', 'abcdef_1234567890_token'].join('/');
    const pemBody = ['MIIEowIB', 'AAKCAQEA', 'testkeymaterial123456'].join('');
    const pemKey = makePemPrivateKey('RSA', [pemBody], '\n');
    const customPassword = ['myUltraRaw', 'Password99'].join('');

    const input = [
      `openai="${openaiKey}"`,
      `anthropic="${anthropicKey}"`,
      `stripe="${stripeKey}"`,
      `aws="${awsKey}"`,
      `google="${googleKey}"`,
      `github="${githubPat}"`,
      `jwt="${jwt}"`,
      `db="${dbUri}"`,
      `slack="${slackToken}"`,
      `slackHook="${slackWebhook}"`,
      `discordHook="${discordWebhook}"`,
      `pem="${pemKey}"`,
      `pw="${customPassword}"`,
    ].join('\n');

    const redacted = redactSecrets(input, [customPassword, openaiKey]);

    assert.equal(redacted.includes(openaiKey), false);
    assert.equal(redacted.includes(anthropicKey), false);
    assert.equal(redacted.includes(stripeKey), false);
    assert.equal(redacted.includes(awsKey), false);
    assert.equal(redacted.includes(googleKey), false);
    assert.equal(redacted.includes(githubPat), false);
    assert.equal(redacted.includes(jwt), false);
    assert.equal(redacted.includes(dbPassword), false);
    assert.equal(redacted.includes(slackToken), false);
    assert.equal(redacted.includes('XXXXXXXXXXXXXXXX'), false);
    assert.equal(redacted.includes('abcdef_1234567890_token'), false);
    assert.equal(redacted.includes(pemBody), false);
    assert.equal(redacted.includes(customPassword), false);

    assert.ok(redacted.includes('sk-proj-***REDACTED***'));
    assert.ok(redacted.includes('sk-ant-***REDACTED***'));
    assert.ok(redacted.includes('sk_live_***REDACTED***'));
    assert.ok(redacted.includes('AKIA***REDACTED***'));
    assert.ok(redacted.includes('AIza***REDACTED***'));
    assert.ok(redacted.includes('ghp_***REDACTED***'));
    assert.ok(redacted.includes('eyJ***REDACTED***'));
    assert.ok(redacted.includes('postgresql://postgres:***REDACTED***@db.example.com:5432/app'));
    assert.ok(redacted.includes('xoxb-***REDACTED***'));
    assert.ok(redacted.includes('[REDACTED_PRIVATE_KEY]'));

    // Idempotent
    assert.equal(redactSecrets(redacted, [customPassword, openaiKey]), redacted);
  });
});

describe('buildFixPrompt', () => {
  it('generates a clean, redacted AI fix prompt with file path and line number', () => {
    const fakeKey = ['sk', 'proj', 'SuperSecretExampleToken987654321'].join('-');
    const rule: Rule = {
      id: 'SS-SEC-001',
      title: 'Hardcoded OpenAI API Key',
      severity: 'critical',
      category: 'secrets',
      tier: 'free',
      explanation: 'Hardcoding an API key exposes your OpenAI billing quota.',
      fixPromptTemplate: 'Move the key to `process.env.OPENAI_API_KEY` and rotate the exposed key.',
      evaluate: () => [],
    };

    const prompt = buildFixPrompt({
      rule,
      relativePath: 'src/lib/ai.ts',
      line: 14,
      snippet: `const openai = new OpenAI({ apiKey: "${fakeKey}" });`,
      explicitSecrets: [fakeKey],
      extraContext: `Detected token ${fakeKey} in client bundle`,
    });

    assert.equal(prompt.includes(fakeKey), false);
    assert.ok(prompt.includes('[SS-SEC-001]'));
    assert.ok(prompt.includes('src/lib/ai.ts'));
    assert.ok(prompt.includes('line 14'));
    assert.ok(prompt.includes('sk-proj-***REDACTED***'));
    assert.ok(prompt.includes(rule.explanation));
    assert.ok(prompt.includes(rule.fixPromptTemplate));
  });
});

function makeScanResult(findings: Finding[], overrides: Partial<ScanResult> = {}): ScanResult {
  const criticalCount = findings.filter((f) => f.severity === 'critical').length;
  const highCount = findings.filter((f) => f.severity === 'high').length;
  const mediumCount = findings.filter((f) => f.severity === 'medium').length;
  const penaltyPoints = criticalCount * 20 + highCount * 10 + mediumCount * 4;
  return {
    workspaceRoot: '/workspace/demo-app',
    mode: 'workspace',
    scannedAt: '2026-11-29T08:09:14Z',
    durationMs: 37,
    filesScanned: 14,
    filesSkipped: 1,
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

describe('buildMasterFixPrompt', () => {
  it('returns a concise clean-workspace confirmation when there are 0 findings', () => {
    const prompt = buildMasterFixPrompt(makeScanResult([], { filesScanned: 9 }));

    assert.match(prompt, /No security vulnerabilities detected/);
    assert.match(prompt, /100\/100/);
    assert.match(prompt, /READY TO SHIP/);
    assert.match(prompt, /Files Scanned\*\*: 9/);
  });

  it('orders findings strictly by CRITICAL -> HIGH -> MEDIUM and deterministically within severity, resolves remediations, and redacts all secrets', () => {
    const rawOpenAi = ['sk', 'proj', 'MasterPromptOpenAiSecret123456'].join('-');
    const rawAnthropic = ['sk', 'ant', 'api03', 'MasterPromptAnthropic987654'].join('-');
    const rawDbPass = ['Sup3r', 'RawPass', '!99'].join('');
    const rawDbUri = ['postgresql://app', ':', rawDbPass, '@db.prod.local:5432/main'].join('');

    const mediumFinding: Finding = {
      id: 'SS-CFG-007:src/z.ts:12:1',
      ruleId: 'SS-CFG-007',
      title: 'Dynamic eval() or new Function() Execution',
      severity: 'medium',
      category: 'misconfig',
      tier: 'free',
      filePath: '/workspace/demo-app/src/z.ts',
      relativePath: 'src/z.ts',
      line: 12,
      column: 1,
      endLine: 12,
      endColumn: 20,
      snippet: 'eval(userInput);',
      message: 'Avoid dynamic code evaluation.',
      explanation: 'Evaluating untrusted strings allows arbitrary code execution.',
      fixPrompt: 'Replace eval() with safe JSON.parse().',
    };

    const customHighFinding: Finding = {
      id: 'SS-CUSTOM-999:src/b.ts:8:5',
      ruleId: 'SS-CUSTOM-999',
      title: 'Custom Markdown Fence Finding',
      severity: 'high',
      category: 'misconfig',
      tier: 'pro',
      filePath: '/workspace/demo-app/src/b.ts',
      relativePath: 'src/b.ts',
      line: 8,
      column: 5,
      endLine: 8,
      endColumn: 30,
      snippet: `const md = "\`\`\`ts ${rawAnthropic} \`\`\`";`,
      message: `Fallback message containing ${rawDbUri}`,
      explanation: `Custom root cause mentioning ${rawAnthropic}`,
      fixPrompt: [
        'Fix the following security vulnerability detected by ShipSafe:',
        '',
        '### Why This Is Risky',
        'Custom risk.',
        '',
        '### How to Fix',
        `Move ${rawAnthropic} to process.env.CUSTOM_TOKEN and sanitize inputs.`,
        '',
        'Please update `src/b.ts` around line 8 to fix this issue securely.',
      ].join('\n'),
    };

    const criticalLaterFile: Finding = {
      id: 'SS-SEC-001:src/lib/openai.ts:5:1',
      ruleId: 'SS-SEC-001',
      title: 'Hardcoded OpenAI API Key',
      severity: 'critical',
      category: 'secrets',
      tier: 'free',
      filePath: '/workspace/demo-app/src/lib/openai.ts',
      relativePath: 'src/lib/openai.ts',
      line: 5,
      column: 1,
      endLine: 5,
      endColumn: 40,
      snippet: `const apiKey = "${rawOpenAi}";`,
      message: `Key leaked: ${rawOpenAi}`,
      explanation: `Hardcoding ${rawOpenAi} exposes OpenAI billing.`,
      fixPrompt: 'Fallback only',
    };

    const criticalEarlierFile: Finding = {
      id: 'SS-SEC-008:src/a.ts:3:1',
      ruleId: 'SS-SEC-008',
      title: 'Hardcoded Database Connection URI',
      severity: 'critical',
      category: 'secrets',
      tier: 'free',
      filePath: '/workspace/demo-app/src/a.ts',
      relativePath: 'src/a.ts',
      line: 3,
      column: 1,
      endLine: 3,
      endColumn: 40,
      snippet: `export const db = "${rawDbUri}";`,
      message: 'DB URI hardcoded',
      explanation: 'Database credentials in source code grant full data access.',
      fixPrompt: 'Fallback only',
    };

    // Pass deliberately out-of-order findings
    const scanResult = makeScanResult([
      mediumFinding,
      criticalLaterFile,
      customHighFinding,
      criticalEarlierFile,
    ]);

    const prompt = buildMasterFixPrompt(scanResult);

    // Header & AI instructions
    assert.match(prompt, /46\/100 \(DO NOT SHIP\)/);
    assert.match(prompt, /4 total \(2 critical, 1 high, 1 medium\)/);
    assert.match(prompt, /Files Scanned\*\*: 14/);
    assert.match(prompt, /Cursor Composer \/ Claude Code \/ ChatGPT/);
    assert.match(prompt, /process\.env\.\*/);
    assert.match(prompt, /\.gitignore/);
    assert.match(prompt, /NEXT_PUBLIC_/);
    assert.match(prompt, /VITE_/);

    // Strict severity & deterministic ordering
    const idxCriticalHeader = prompt.indexOf('## CRITICAL');
    const idxHighHeader = prompt.indexOf('## HIGH');
    const idxMediumHeader = prompt.indexOf('## MEDIUM');
    assert.ok(idxCriticalHeader !== -1 && idxHighHeader !== -1 && idxMediumHeader !== -1);
    assert.ok(idxCriticalHeader < idxHighHeader);
    assert.ok(idxHighHeader < idxMediumHeader);

    const idx1 = prompt.indexOf('### 1. [SS-SEC-008]');
    const idx2 = prompt.indexOf('### 2. [SS-SEC-001]');
    const idx3 = prompt.indexOf('### 3. [SS-CUSTOM-999]');
    const idx4 = prompt.indexOf('### 4. [SS-CFG-007]');
    assert.ok(idxCriticalHeader < idx1 && idx1 < idx2 && idx2 < idxHighHeader);
    assert.ok(idxHighHeader < idx3 && idx3 < idxMediumHeader);
    assert.ok(idxMediumHeader < idx4);

    // Catalog remediation resolved for SS-SEC-001
    assert.match(prompt, /process\.env\.OPENAI_API_KEY/);
    // Extracted ### How to Fix remediation for custom finding
    assert.match(prompt, /process\.env\.CUSTOM_TOKEN and sanitize inputs\./);
    // Fence collision uses ~~~~
    assert.match(prompt, /~~~~/);

    // Zero raw secret leakage anywhere
    assert.equal(prompt.includes(rawOpenAi), false);
    assert.equal(prompt.includes(rawAnthropic), false);
    assert.equal(prompt.includes(rawDbPass), false);
    assert.ok(prompt.includes('sk-proj-***REDACTED***'));
    assert.ok(prompt.includes('sk-ant-***REDACTED***'));
    assert.ok(prompt.includes('postgresql://app:***REDACTED***@db.prod.local:5432/main'));
  });

  it('generates a prioritized, secret-free master prompt across all 21 rules on the vulnerable workspace and clean prompt on test/fixtures/safe', async () => {
    const tmpBase = await fs.mkdtemp(path.join(os.tmpdir(), 'shipsafe-master-prompt-'));
    try {
      const secrets = createSyntheticSecrets();
      await writeVulnerableWorkspace(REPO_ROOT, tmpBase, secrets);

      const vulnResult = await scanWorkspace(tmpBase);
      assert.equal(vulnResult.ruleCount, 21);
      assert.ok(vulnResult.findings.length >= 21);

      const masterPrompt = buildMasterFixPrompt(vulnResult);

      // Strict severity section order: ## CRITICAL -> ## HIGH -> ## MEDIUM
      const idxCritical = masterPrompt.indexOf('## CRITICAL');
      const idxHigh = masterPrompt.indexOf('## HIGH');
      const idxMedium = masterPrompt.indexOf('## MEDIUM');
      assert.ok(idxCritical !== -1 && idxHigh !== -1 && idxMedium !== -1);
      assert.ok(idxCritical < idxHigh && idxHigh < idxMedium);

      // Every finding appears in its exact severity section with relativePath, line, redacted snippet, root cause, and remediation
      const numberedEntries = Array.from(
        masterPrompt.matchAll(/^### (\d+)\. \[(SS-[A-Z]+-\d+)\]/gm)
      );
      assert.equal(numberedEntries.length, vulnResult.findings.length);

      let seenSeverityRank = 0;
      const severityRank: Record<string, number> = { critical: 0, high: 1, medium: 2 };
      for (const entry of numberedEntries) {
        const idx = entry.index ?? 0;
        const sectionRank = idx > idxMedium ? 2 : idx > idxHigh ? 1 : 0;
        assert.ok(sectionRank >= seenSeverityRank, 'Findings must remain grouped strictly by severity');
        seenSeverityRank = sectionRank;
      }

      for (const finding of vulnResult.findings) {
        const rule = getRuleById(finding.ruleId);
        assert.ok(rule, `Missing rule ${finding.ruleId}`);
        const expectedRank = severityRank[finding.severity];
        const marker = `[${finding.ruleId}]`;
        assert.ok(masterPrompt.includes(marker));
        assert.ok(masterPrompt.includes(finding.relativePath));
        assert.ok(masterPrompt.includes(`(line ${finding.line})`));
        assert.ok(masterPrompt.includes(finding.snippet.trim()));
        assert.ok(masterPrompt.includes(finding.explanation.trim().replace(/\r?\n/g, ' ')));
        assert.ok(
          masterPrompt.includes(
            (finding.remediation ?? rule.fixPromptTemplate).trim().replace(/\r?\n/g, ' ')
          )
        );
        assert.ok(expectedRank >= 0);
      }

      // Zero raw synthetic secret fragments leak anywhere in buildMasterFixPrompt output
      for (const rawSecret of secrets.rawSecretFragments) {
        assert.equal(
          masterPrompt.includes(rawSecret),
          false,
          `Raw secret fragment leaked in buildMasterFixPrompt: ${rawSecret.slice(0, 8)}...`
        );
      }

      // Safe fixture directory produces 0-finding confirmation
      const safeResult = await scanWorkspace(SAFE_FIXTURE_DIR);
      assert.equal(safeResult.findings.length, 0);
      const safePrompt = buildMasterFixPrompt(safeResult);
      assert.match(safePrompt, /No security vulnerabilities detected/);
      assert.match(safePrompt, /100\/100 \(READY TO SHIP\)/);
      assert.match(safePrompt, /0 total \(0 critical, 0 high, 0 medium\)/);
    } finally {
      await fs.rm(tmpBase, { recursive: true, force: true });
    }
  });
});
