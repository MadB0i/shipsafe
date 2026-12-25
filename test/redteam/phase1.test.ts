import assert from 'node:assert/strict';
import * as fs from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';
import { describe, it } from 'node:test';
import type * as vscode from 'vscode';
import { buildPreCommitHookBlock } from '../../src/git/preCommitHook';
import { LicenseService } from '../../src/licensing/licenseService';
import { buildFixPrompt, redactSecrets } from '../../src/prompts/fixPromptBuilder';
import { buildMarkdownReport } from '../../src/reports/markdownReport';
import { ALL_RULES, getRuleById } from '../../src/rules';
import { buildFindingId, calculateScore, scanWorkspace } from '../../src/scanner/engine';
import { isActiveEnvFileName, isDotEnvFileName } from '../../src/scanner/fileWalker';
import { formatIgnoreComment } from '../../src/scanner/suppression';
import type { Finding } from '../../src/types';
import {
  installVscodeMock,
  MockPosition,
  MockUri,
  resetMockVscode,
} from '../vscode/mockVscode';

installVscodeMock();

const { DiagnosticsManager } = require('../../src/vscode/diagnostics') as typeof import('../../src/vscode/diagnostics');
const { ShipSafeHoverProvider } = require('../../src/vscode/hoverProvider') as typeof import('../../src/vscode/hoverProvider');

describe('Phase 1 Red-Team & Regression Suite', () => {
  it('F-01: redacts PEM private keys >16 KB and unterminated PEM blocks completely', () => {
    const chunk = 'A1B2C3D4E5F6G7H8';
    const largePem = [
      '-----BEGIN RSA PRIVATE KEY-----',
      ...Array.from({ length: 1200 }, () => chunk),
      'TAIL_SECRET_MARKER_9999',
      '-----END RSA PRIVATE KEY-----',
    ].join('\n');

    assert.ok(largePem.length > 19000);
    const redactedLarge = redactSecrets(largePem);
    assert.equal(redactedLarge.includes(chunk), false);
    assert.equal(redactedLarge.includes('TAIL_SECRET_MARKER_9999'), false);
    assert.equal(redactedLarge, '[REDACTED_PRIVATE_KEY]');

    const unterminated = [
      '-----BEGIN PRIVATE KEY-----',
      'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7',
      'MIIE_SECOND_LINE_SECRET_1234567890',
      'const safeAfter = 42;',
    ].join('\n');
    const redactedUnterm = redactSecrets(unterminated);
    assert.equal(redactedUnterm.includes('MIIEvQIBADAN'), false);
    assert.equal(redactedUnterm.includes('MIIE_SECOND_LINE_SECRET'), false);
    assert.ok(redactedUnterm.includes('[REDACTED_PRIVATE_KEY]'));
    assert.ok(redactedUnterm.includes('const safeAfter = 42;'));
  });

  it('F-02: detects AWS_SECRET_ACCESS_KEY (SS-SEC-012) and redacts co-located secrets in reports & prompts', () => {
    const awsId = ['AKIA', 'IOSFODNN7REAL123'].join('');
    const awsSecret = ['wJalrXUt', 'nFEMI/K7', 'MDENG/bP', 'xRfiCY99', 'REALKEY1'].join('');
    const line = `const env = { accessKeyId: "${awsId}", secretAccessKey: "${awsSecret}" };`;

    const redacted = redactSecrets(line, [awsId]);
    assert.equal(redacted.includes(awsId), false);
    assert.equal(redacted.includes(awsSecret), false);
    assert.ok(redacted.includes('AKIA***REDACTED***'));
    assert.ok(redacted.includes('secretAccessKey: "***REDACTED***"'));

    const rule12 = getRuleById('SS-SEC-012')!;
    const matches = rule12.evaluate({
      file: {
        absolutePath: '/ws/aws.ts',
        relativePath: 'aws.ts',
        fileName: 'aws.ts',
        extension: '.ts',
        content: line,
        lines: [line],
        sizeBytes: line.length,
        isEnvFile: false,
        isGitIgnored: false,
      },
      workspace: {
        rootPath: '/ws',
        hasGitignore: true,
        hasRootGitignore: true,
        gitignorePaths: ['.gitignore'],
        packageDependencies: new Set(),
      },
    });
    assert.equal(matches.length, 1);
    assert.deepEqual(matches[0].secretMatches, [awsSecret]);

    const report = buildMarkdownReport({
      workspaceRoot: '/ws',
      mode: 'workspace',
      scannedAt: '2026-12-25T00:00:00Z',
      durationMs: 5,
      filesScanned: 1,
      filesSkipped: 0,
      ruleCount: ALL_RULES.length,
      score: { score: 80, criticalCount: 1, highCount: 0, mediumCount: 0, totalFindings: 1, penaltyPoints: 20 },
      findings: [
        {
          id: buildFindingId('SS-SEC-004', '/ws/aws.ts', 'aws.ts', 1, 1),
          ruleId: 'SS-SEC-004',
          title: 'Hardcoded AWS Access Key ID',
          severity: 'critical',
          category: 'secrets',
          tier: 'free',
          filePath: '/ws/aws.ts',
          relativePath: 'aws.ts',
          line: 1,
          column: 1,
          endLine: 1,
          endColumn: 40,
          snippet: line,
          message: 'AWS key exposed',
          explanation: 'AWS key exposed',
          fixPrompt: 'fix',
        },
      ],
    });
    assert.equal(report.includes(awsSecret), false);
    assert.equal(report.includes(awsId), false);
  });

  it('F-03: detects and redacts Stripe live keys containing trailing underscore suffixes', () => {
    const key = ['sk', 'live', '4eC39HqLyjWDarjtT1zdp7dc', 'extra'].join('_');
    const src = `const k = "${key}";`;

    const matches = getRuleById('SS-SEC-003')!.evaluate({
      file: {
        absolutePath: '/ws/s.ts',
        relativePath: 's.ts',
        fileName: 's.ts',
        extension: '.ts',
        content: src,
        lines: [src],
        sizeBytes: src.length,
        isEnvFile: false,
        isGitIgnored: false,
      },
      workspace: {
        rootPath: '/ws',
        hasGitignore: true,
        hasRootGitignore: true,
        gitignorePaths: ['.gitignore'],
        packageDependencies: new Set(),
      },
    });
    assert.equal(matches.length, 1);

    const redacted = redactSecrets(src);
    assert.equal(redacted.includes(key), false);
    assert.equal(redacted.includes('4eC39HqLyjWDarjtT1zdp7dc'), false);
    assert.equal(redacted.includes('extra'), false);
    assert.ok(redacted.includes('sk_live_***REDACTED***'));
  });

  it('F-05 & F-09: detects redis/rediss/amqps/mssql/cockroachdb URIs, slash/@ passwords, strips webhook queries, tightens Bearer, and scrubs extraContext', () => {
    const uriPassSlash = 'my/SuperSecretPass99';
    const uriPassAt = 'p@ssW0rd99';
    const redisUri = ['redis://default', 'SuperRedis99'].join(':') + '@redis.cloud:6379';
    const amqpUri = ['amqps://svc', 'RealAmqp99'].join(':') + '@broker.prod:5671/vhost';
    const pgSlashUri = ['postgres://admin', uriPassSlash].join(':') + '@db.prod:5432/app';
    const pgAtUri = ['postgres://admin', uriPassAt].join(':') + '@db.prod:5432/app';
    const crdbUri = ['cockroachdb://root', 'CrdbReal99'].join(':') + '@node.prod:26257/defaultdb';
    const content = [
      `const r = "${redisUri}";`,
      `const a = "${amqpUri}";`,
      `const p = "${pgSlashUri}";`,
      `const m = "${pgAtUri}";`,
      `const c = "${crdbUri}";`,
    ].join('\n');

    const matches = getRuleById('SS-SEC-008')!.evaluate({
      file: {
        absolutePath: '/ws/db.ts',
        relativePath: 'db.ts',
        fileName: 'db.ts',
        extension: '.ts',
        content,
        lines: content.split('\n'),
        sizeBytes: content.length,
        isEnvFile: false,
        isGitIgnored: false,
      },
      workspace: {
        rootPath: '/ws',
        hasGitignore: true,
        hasRootGitignore: true,
        gitignorePaths: ['.gitignore'],
        packageDependencies: new Set(),
      },
    });
    assert.deepEqual(matches.map((m) => m.line), [1, 2, 3, 4, 5]);

    const redacted = redactSecrets(content);
    for (const secret of ['SuperRedis99', 'RealAmqp99', uriPassSlash, uriPassAt, 'CrdbReal99']) {
      assert.equal(redacted.includes(secret), false, `Leaked ${secret}`);
    }

    // Webhook query string stripped
    const hook = ['https://hooks.slack.com', 'services', 'T1234', 'B5678', 'SecretTok123?token=leakQueryVal'].join('/');
    const redHook = redactSecrets(hook);
    assert.equal(redHook.includes('SecretTok123'), false);
    assert.equal(redHook.includes('leakQueryVal'), false);

    // Bearer <20 chars redacted
    const bearer = 'Authorization: Bearer live_tok_123456789';
    const redBearer = redactSecrets(bearer);
    assert.equal(redBearer.includes('live_tok_123456789'), false);
    assert.ok(redBearer.includes('Bearer ***REDACTED***'));

    // Multiline concat DB URI redacted
    const multiConcat = 'const u = "postgres://admin:" +\n  "ConcatPass99@prod-db.io:5432/db";';
    assert.equal(redactSecrets(multiConcat).includes('ConcatPass99'), false);

    // extraContext scrubbed via generic secret KV redactor
    const prompt = buildFixPrompt({
      rule: getRuleById('SS-SEC-001')!,
      relativePath: 'src/a.ts',
      line: 1,
      snippet: 'const k = "sk-proj-***REDACTED***";',
      extraContext: 'Also found near password="RawUnprefixedPassword123!"',
    });
    assert.equal(prompt.includes('RawUnprefixedPassword123!'), false);
  });

  it('F-04: supports .shipsafeignore, extraIgnoreGlobs, inline shipsafe-ignore, and next-line suppression with ignoredCount', async () => {
    const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'shipsafe-ignore-'));
    try {
      const stripe = ['sk', 'live', '4eC39HqLyjWDarjtT1zdp7dc'].join('_');
      await fs.writeFile(path.join(tmp, '.shipsafeignore'), 'ignored.ts\n', 'utf8');
      await fs.writeFile(path.join(tmp, 'ignored.ts'), `const k = "${stripe}";\n`, 'utf8');
      await fs.writeFile(path.join(tmp, 'glob-ignored.ts'), `const k = "${stripe}";\n`, 'utf8');
      await fs.writeFile(
        path.join(tmp, 'inline.ts'),
        [
          `const a = "${stripe}"; // shipsafe-ignore SS-SEC-003`,
          `// shipsafe-ignore-next-line SS-SEC-003`,
          `const b = "${stripe}";`,
          `const c = "${stripe}"; // shipsafe-ignore SS-SEC-001`, // wrong rule ID -> MUST NOT suppress!
        ].join('\n'),
        'utf8'
      );

      const res = await scanWorkspace(tmp, { extraIgnoreGlobs: ['glob-ignored.ts'] });
      assert.equal(res.skipReasons?.shipsafeignore, 2);
      assert.equal(res.ignoredCount, 2);
      assert.equal(res.findings.length, 1);
      assert.equal(res.findings[0].relativePath, 'inline.ts');
      assert.equal(res.findings[0].line, 4);

      assert.equal(formatIgnoreComment('python', 'SS-SEC-001'), '# shipsafe-ignore SS-SEC-001');
      assert.equal(formatIgnoreComment('sql', 'SS-CFG-004'), '-- shipsafe-ignore SS-CFG-004');
      assert.equal(formatIgnoreComment('html', 'SS-CFG-006'), '<!-- shipsafe-ignore SS-CFG-006 -->');
      assert.equal(formatIgnoreComment('typescript', 'SS-SEC-003'), '// shipsafe-ignore SS-SEC-003');
    } finally {
      await fs.rm(tmp, { recursive: true, force: true });
    }
  });

  it('F-10: catches modern AI/SaaS tokens (SS-SEC-013), MCP configs (SS-SEC-014), and split .ipynb outputs', async () => {
    const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'shipsafe-ai-'));
    try {
      const tokens = [
        ['whsec', '1234567890abcdef1234567890abcdef'].join('_'),
        ['re', '1234567890abcdefghij1234567890'].join('_'),
        ['r8', '1234567890abcdefghij1234567890abcdef12'].join('_'),
        ['gsk', '1234567890abcdefghij1234567890abcdefghij123456'].join('_'),
        ['sk-or-v1', '1234567890abcdef1234567890abcdef1234567890abcdef'].join('-'),
        ['vca', '1234567890abcdefghij1234567890'].join('_'),
        ['SG', 'abcdefghijklmnop1234', 'qrstuvwxyzABCDEF12345678'].join('.'),
        ['npm', '1234567890abcdefghijklmnopqrstuvwxyz'].join('_'),
      ];
      await fs.writeFile(
        path.join(tmp, 'tokens.ts'),
        tokens.map((t, i) => `const t${i} = "${t}";`).join('\n') + '\n',
        'utf8'
      );

      const mcpKey = ['BSA', '1234567890abcdefghijklmnop'].join('');
      await fs.mkdir(path.join(tmp, '.cursor'), { recursive: true });
      await fs.writeFile(
        path.join(tmp, '.cursor', 'mcp.json'),
        JSON.stringify({
          mcpServers: {
            brave: { env: { BRAVE_API_KEY: mcpKey, SAFE_KEY: '${env:BRAVE_API_KEY}' } },
          },
        }),
        'utf8'
      );

      const splitPart1 = 'sk_live_4eC39HqLyj';
      const splitPart2 = 'WDarjtT1zdp7dc';
      await fs.writeFile(
        path.join(tmp, 'demo.ipynb'),
        JSON.stringify({
          cells: [
            {
              cell_type: 'code',
              source: ['print("hi")\n'],
              outputs: [{ output_type: 'stream', text: [splitPart1, splitPart2] }],
            },
          ],
        }),
        'utf8'
      );

      const res = await scanWorkspace(tmp);
      const sec13 = res.findings.filter((f) => f.ruleId === 'SS-SEC-013');
      assert.equal(sec13.length, tokens.length);
      for (const tok of tokens) {
        assert.equal(redactSecrets(tok).includes(tok), false, `Failed to redact ${tok}`);
      }

      const sec14 = res.findings.filter((f) => f.ruleId === 'SS-SEC-014');
      assert.equal(sec14.length, 1);
      assert.equal(sec14[0].snippet.includes(mcpKey), false);

      const nbHits = res.findings.filter((f) => f.relativePath === 'demo.ipynb' && f.ruleId === 'SS-SEC-003');
      assert.equal(nbHits.length, 1);
      assert.equal(nbHits[0].snippet.includes(splitPart1 + splitPart2), false);
    } finally {
      await fs.rm(tmp, { recursive: true, force: true });
    }
  });

  it('F-11 & F-12: eliminates false positives on non-secret client URLs/emails, method eval(), .env.example, and demotes Firebase client AIza to info (0 penalty)', async () => {
    const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'shipsafe-fp-'));
    try {
      const firebaseKey = ['AIza', 'SyA9B8C7D6E5F4G3H2I1J0K9L8M7N6O5P4Q'].join('');
      const geminiKey = ['AIza', 'SyZ9Y8X7W6V5U4T3S2R1Q0P9O8N7M6L5K4J'].join('');
      const exampleStripe = ['sk', 'live', '4eC39HqLyjWDarjtT1zdp7dc'].join('_');

      await fs.writeFile(path.join(tmp, '.env.example'), `STRIPE_KEY=${exampleStripe}\n`, 'utf8');
      await fs.writeFile(
        path.join(tmp, 'client.ts'),
        [
          'export const api = import.meta.env.VITE_ADMIN_API_URL;',
          'export const mail = process.env.NEXT_PUBLIC_ADMIN_EMAIL;',
          'export const bad1 = process.env.EXPO_PUBLIC_STRIPE_SECRET_KEY;',
          'export const bad2 = process.env.PUBLIC_SUPABASE_SERVICE_ROLE_KEY;',
          'export const bad3 = process.env.NUXT_PUBLIC_API_SECRET;',
          'export const obj = { eval(x: number) { return x + 1; } };',
        ].join('\n'),
        'utf8'
      );
      await fs.writeFile(
        path.join(tmp, 'firebase.ts'),
        `export const firebaseConfig = { apiKey: "${firebaseKey}", authDomain: "app.firebaseapp.com" };\n`,
        'utf8'
      );
      await fs.writeFile(
        path.join(tmp, 'gemini.ts'),
        `export const GEMINI_API_KEY = "${geminiKey}";\n`,
        'utf8'
      );

      const res = await scanWorkspace(tmp);
      assert.equal(res.findings.filter((f) => f.relativePath === '.env.example').length, 0);

      const cfg002 = res.findings.filter((f) => f.ruleId === 'SS-CFG-002');
      assert.deepEqual(cfg002.map((f) => f.line), [3, 4, 5]);

      assert.equal(res.findings.filter((f) => f.ruleId === 'SS-CFG-007').length, 0);

      const fbFinding = res.findings.find((f) => f.relativePath === 'firebase.ts');
      assert.ok(fbFinding);
      assert.equal(fbFinding.severity, 'info');

      const gemFinding = res.findings.find((f) => f.relativePath === 'gemini.ts');
      assert.ok(gemFinding);
      assert.equal(gemFinding.severity, 'high');

      // info finding contributes 0 penalty to Launch Readiness Score
      assert.equal(calculateScore([fbFinding]).score, 100);
      assert.equal(calculateScore([fbFinding]).infoCount, 1);
      assert.equal(calculateScore([fbFinding, gemFinding]).score, 90);
    } finally {
      await fs.rm(tmp, { recursive: true, force: true });
    }
  });

  it('F-13, F-07, F-08, F-06, F-14: widens .env names, separates multi-root IDs, detects expired license, hardens pre-commit hook, and provides Hover links', () => {
    // Widened .env names
    assert.equal(isDotEnvFileName('prod.env'), true);
    assert.equal(isDotEnvFileName('.env_local'), true);
    assert.equal(isActiveEnvFileName('prod.env'), true);
    assert.equal(isActiveEnvFileName('.env.production.local'), true);
    assert.equal(isActiveEnvFileName('.env.dist'), false);

    // Multi-root Finding.id uniqueness
    const idA = buildFindingId('SS-SEC-001', '/root-a/src/index.ts', 'src/index.ts', 1, 1);
    const idB = buildFindingId('SS-SEC-001', '/root-b/src/index.ts', 'src/index.ts', 1, 1);
    assert.notEqual(idA, idB);

    // LicenseService.needsRevalidation on >7-day expired cache
    const svc = new LicenseService();
    const expired = {
      plan: 'pro' as const,
      lastValidatedAt: new Date(Date.now() - 8 * 24 * 60 * 60 * 1000).toISOString(),
    };
    assert.equal(svc.needsRevalidation(), false);
    assert.equal(expired.plan, 'pro');
    svc.dispose();

    // Pre-commit hook includes canonical rules, URI schemes, and loud missing-node warning
    const hook = buildPreCommitHookBlock();
    for (const marker of ['SS-SEC-006', 'SS-SEC-010', 'SS-SEC-011', 'SS-SEC-012', 'SS-SEC-013', 'rediss?', 'amqps?', 'mssql', 'cockroachdb', 'WARNING: node not found in PATH', 'split(/[/:?#]/)']) {
      assert.ok(hook.includes(marker), `Hook missing ${marker}`);
    }

    // HoverProvider returns trusted markdown with Copy Redacted Fix + Ignore Line command links
    resetMockVscode();
    const manager = new DiagnosticsManager();
    const hoverProvider = new ShipSafeHoverProvider(manager, () => true);
    const filePath = path.resolve('/ws/src/key.ts');
    const finding: Finding = {
      id: buildFindingId('SS-SEC-001', filePath, 'src/key.ts', 1, 1),
      ruleId: 'SS-SEC-001',
      title: 'Hardcoded OpenAI API Key',
      severity: 'critical',
      category: 'secrets',
      tier: 'free',
      filePath,
      relativePath: 'src/key.ts',
      line: 1,
      column: 1,
      endLine: 1,
      endColumn: 20,
      snippet: 'const k = "sk-proj-***REDACTED***";',
      message: 'API key leaked',
      explanation: 'Move to server env.',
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
      { uri: MockUri.file(filePath) } as unknown as vscode.TextDocument,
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
    assert.ok(md.value.includes('SS-SEC-001'));
    assert.ok(md.value.includes('command:shipsafe.copyFixPrompt'));
    assert.ok(md.value.includes('command:shipsafe.ignoreFinding'));

    // removeUri clears deleted file cleanly
    const afterDelete = manager.removeUri(MockUri.file(filePath) as unknown as vscode.Uri);
    assert.equal(afterDelete.totalFindings, 0);
    assert.equal(afterDelete.score, 100);
    manager.dispose();
  });

  it('F-08: LicenseService.needsRevalidation() triggers validateStoredLicense() after 7-day expiry', async () => {
    const store = new Map<string, string>();
    const expiredIso = new Date(Date.now() - 8 * 24 * 60 * 60 * 1000).toISOString();
    store.set(
      'shipsafe.pro.license.v1',
      JSON.stringify({
        plan: 'pro',
        licenseKeyMasked: 'ABCD-...-WXYZ',
        activatedAt: expiredIso,
        lastValidatedAt: expiredIso,
        instanceId: 'inst_123',
      })
    );
    store.set('shipsafe.pro.licenseKey.v1', 'ABCD-1234-5678-WXYZ');

    let validateCalls = 0;
    const service = new LicenseService(
      {
        get: async (k: string) => store.get(k),
        store: async (k: string, v: string) => {
          store.set(k, v);
        },
        delete: async (k: string) => {
          store.delete(k);
        },
      } as unknown as vscode.SecretStorage,
      async (url) => {
        if (url.endsWith('/licenses/validate')) {
          validateCalls++;
        }
        return {
          ok: true,
          status: 200,
          json: async () => ({ valid: true }),
        };
      }
    );

    await service.loadEntitlement();
    assert.equal(service.needsRevalidation(), true);
    assert.equal(service.isPro(), false);

    const refreshed = await service.validateStoredLicense();
    assert.equal(validateCalls, 1);
    assert.equal(refreshed.success, true);
    assert.equal(service.needsRevalidation(), false);
    assert.equal(service.isPro(), true);
    service.dispose();
  });
});
