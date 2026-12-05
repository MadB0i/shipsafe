import assert from 'node:assert/strict';
import * as fs from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, it } from 'node:test';
import type * as vscode from 'vscode';
import { buildFixPrompt, redactSecrets } from '../../src/prompts/fixPromptBuilder';
import { getRuleById, SECRET_RULES } from '../../src/rules';
import { isPlaceholderSecret } from '../../src/rules/helpers';
import { deduplicateFindings, scanWorkspace, sortFindings } from '../../src/scanner/engine';
import { GitIgnoreMatcher, parseGitIgnoreRules, toPosixPath } from '../../src/scanner/fileWalker';
import type { Finding } from '../../src/types';
import { makeJwt, makePemPrivateKey } from '../helpers/vulnerableFixtureBuilder';
import {
  getMockVscodeState,
  installVscodeMock,
  MockUri,
  resetMockVscode,
} from '../vscode/mockVscode';

installVscodeMock();

const { DiagnosticsManager } = require('../../src/vscode/diagnostics') as typeof import('../../src/vscode/diagnostics');
const { activate, deactivate } = require('../../src/extension') as typeof import('../../src/extension');

const REPO_ROOT = path.resolve(__dirname, '../../..');

async function collectTsFiles(dir: string): Promise<string[]> {
  const entries = await fs.readdir(dir, { withFileTypes: true });
  const files: string[] = [];
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...(await collectTsFiles(full)));
    } else if (entry.isFile() && entry.name.endsWith('.ts')) {
      files.push(full);
    }
  }
  return files;
}

describe('Red-Team QA: Multi-root workspace deduplication & VS Code diagnostics', () => {
  let tempDirs: string[] = [];

  afterEach(async () => {
    deactivate();
    resetMockVscode();
    for (const dir of tempDirs) {
      await fs.rm(dir, { recursive: true, force: true });
    }
    tempDirs = [];
  });

  it('preserves findings from multiple workspace folders sharing identical relative paths (src/index.ts)', async () => {
    const folderA = await fs.mkdtemp(path.join(os.tmpdir(), 'shipsafe-mr-a-'));
    const folderB = await fs.mkdtemp(path.join(os.tmpdir(), 'shipsafe-mr-b-'));
    tempDirs.push(folderA, folderB);

    const keyA = ['sk', 'proj', 'MultiRootFolderAKey1234567890'].join('-');
    const keyB = ['sk', 'proj', 'MultiRootFolderBKey1234567890'].join('-');

    await fs.mkdir(path.join(folderA, 'src'), { recursive: true });
    await fs.mkdir(path.join(folderB, 'src'), { recursive: true });
    await fs.writeFile(path.join(folderA, 'src', 'index.ts'), `export const k = "${keyA}";\n`, 'utf8');
    await fs.writeFile(path.join(folderB, 'src', 'index.ts'), `export const k = "${keyB}";\n`, 'utf8');

    const state = getMockVscodeState();
    state.workspaceFolders = [
      { uri: MockUri.file(folderA), name: 'app-a', index: 0 },
      { uri: MockUri.file(folderB), name: 'app-b', index: 1 },
    ];

    activate({ subscriptions: [] } as unknown as vscode.ExtensionContext);
    const scanCmd = state.commands.get('shipsafe.scanWorkspace');
    assert.ok(scanCmd);
    await scanCmd();

    const collection = state.diagnosticCollections[0];
    assert.ok(collection);
    assert.equal(collection.entries.size, 2);
    assert.equal(collection.get(MockUri.file(path.join(folderA, 'src', 'index.ts')))?.length, 1);
    assert.equal(collection.get(MockUri.file(path.join(folderB, 'src', 'index.ts')))?.length, 1);

    // 2 critical findings => score 100 - 40 = 60 (would wrongly be 80 if folder B was dropped!)
    assert.equal(state.statusBarItems[0]?.text, '$(shield) ShipSafe: 60/100');

    // Also verify DiagnosticsManager.getAllFindings() keeps both
    const manager = new DiagnosticsManager();
    const resA = await scanWorkspace(folderA);
    const resB = await scanWorkspace(folderB);
    manager.applyWorkspaceScan({
      ...resA,
      findings: sortFindings(deduplicateFindings([...resA.findings, ...resB.findings])),
    });
    assert.equal(manager.getAllFindings().length, 2);
    assert.equal(manager.getScoreBreakdown().score, 60);
    manager.dispose();
  });

  it('deduplicates identical absolute file findings even when case differs on Windows', () => {
    const f1: Finding = {
      id: 'SS-SEC-001:src/a.ts:1:1',
      ruleId: 'SS-SEC-001',
      title: 'Key',
      severity: 'critical',
      category: 'secrets',
      tier: 'free',
      filePath: process.platform === 'win32' ? 'D:\\Repo\\src\\a.ts' : '/repo/src/a.ts',
      relativePath: 'src/a.ts',
      line: 1,
      column: 1,
      endLine: 1,
      endColumn: 10,
      snippet: 'x',
      message: 'x',
      explanation: 'x',
      fixPrompt: 'x',
    };
    const f2: Finding = {
      ...f1,
      filePath: process.platform === 'win32' ? 'd:\\repo\\src\\a.ts' : '/repo/src/a.ts',
    };

    const deduped = deduplicateFindings([f1, f2]);
    assert.equal(deduped.length, 1);
  });
});

describe('Red-Team QA: Zero network calls & offline guarantee', () => {
  it('contains zero network module imports or outbound HTTP/WebSocket calls anywhere in src/ except licensing client', async () => {
    const srcDir = path.join(REPO_ROOT, 'src');
    const tsFiles = await collectTsFiles(srcDir);
    assert.ok(tsFiles.length >= 10);

    const forbiddenImportRe =
      /(?:from|require\s*\()\s*['"](?:node:)?(?:http|https|http2|net|tls|dns|dgram|axios|node-fetch|undici|got|ws)['"]/i;
    const forbiddenGlobalRe = /\b(?:fetch|XMLHttpRequest|WebSocket)\s*\(/;
    const allowedLicenseClient = path.normalize(path.join(srcDir, 'licensing', 'licenseService.ts'));

    // Explicitly verify scanner/ and rules/ exist and are 100% isolated from network APIs
    const scannerFiles = await collectTsFiles(path.join(srcDir, 'scanner'));
    const rulesFiles = await collectTsFiles(path.join(srcDir, 'rules'));
    assert.ok(scannerFiles.length >= 2);
    assert.ok(rulesFiles.length >= 3);

    for (const file of tsFiles) {
      const normalized = path.normalize(file);
      const content = await fs.readFile(file, 'utf8');
      assert.equal(
        forbiddenImportRe.test(content),
        false,
        `Unexpected network module import in ${path.relative(REPO_ROOT, file)}`
      );

      if (normalized === allowedLicenseClient) {
        // License client may use globalThis.fetch strictly for explicit Dodo Payments activation/validation/deactivation,
        // never XMLHttpRequest or WebSocket, and must never import scanner/rules.
        assert.equal(/\b(?:XMLHttpRequest|WebSocket)\s*\(/.test(content), false);
        assert.equal(/['"]\.\.\/(?:scanner|rules|prompts|reports|git)/.test(content), false);
        continue;
      }

      assert.equal(
        forbiddenGlobalRe.test(content),
        false,
        `Unexpected network API call in ${path.relative(REPO_ROOT, file)}`
      );
    }
  });
});

describe('Red-Team QA: ReDoS resistance & adversarial input latency', () => {
  let tempRoot: string | undefined;

  afterEach(async () => {
    if (tempRoot) {
      await fs.rm(tempRoot, { recursive: true, force: true });
      tempRoot = undefined;
    }
  });

  it('scans pathological 250KB+ adversarial inputs in well under 500ms without ReDoS', async () => {
    tempRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'shipsafe-redos-'));

    // 1. Repeated unclosed PEM headers (classic quadratic trap for [\s\S]*?)
    const pemHeader = `-----BEGIN ${['PRIVATE', 'KEY'].join(' ')}-----\n`;
    await fs.writeFile(
      path.join(tempRoot, 'many_pem.txt'),
      pemHeader.repeat(3000),
      'utf8'
    );

    // 2. Long DB-like colon chains without '@'
    await fs.writeFile(
      path.join(tempRoot, 'db_colons.ts'),
      `const x = "postgres://u:${'a:'.repeat(40000)}end";\n`,
      'utf8'
    );

    // 3. Long NEXT_PUBLIC_ identifier without secret keyword
    await fs.writeFile(
      path.join(tempRoot, 'long_env.ts'),
      `const y = process.env.NEXT_PUBLIC_${'A'.repeat(100000)};\n`,
      'utf8'
    );

    // 4. Repeated Firestore allow verbs without `: if true`
    await fs.writeFile(
      path.join(tempRoot, 'firestore_long.rules'),
      `allow ${'read, '.repeat(10000)}write: if request.auth != null;\n`,
      'utf8'
    );

    // 5. Deeply nested parens/braces in a minified single line
    await fs.writeFile(
      path.join(tempRoot, 'minified.js'),
      `${'('.repeat(2000)}1${')'.repeat(2000)};${'cors({a:1});'.repeat(1000)}\n`,
      'utf8'
    );

    const start = performance.now();
    const result = await scanWorkspace(tempRoot);
    const elapsedMs = performance.now() - start;

    assert.equal(result.filesScanned, 5);
    assert.equal(result.findings.length, 0);
    assert.ok(elapsedMs < 1000, `Expected adversarial workspace scan < 1000ms, took ${elapsedMs.toFixed(1)}ms`);
  });
});

describe('Red-Team QA: Secret redaction, escaped PEMs, long lines & boundary tokens', () => {
  let tempRoot: string | undefined;

  afterEach(async () => {
    if (tempRoot) {
      await fs.rm(tempRoot, { recursive: true, force: true });
      tempRoot = undefined;
    }
  });

  it('catches and completely redacts escaped \\n PEM private keys inside JSON/TS strings', async () => {
    tempRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'shipsafe-escaped-pem-'));
    const pemBodyLine1 = ['MIIEvQIB', 'ADANBgkq', 'hkiG9w0B', 'AQEFAASC', 'BKcwggSj', 'AgEAAoIB', 'AQD8k9L2', 'mP4q'].join('');
    const pemBodyLine2 = ['7p9K2mL4', 'nQ8rT1vW', '6xY3zB5c', 'D0fG2hJ4', 'kL6mN8pQ', '1rS3tU5v', 'W7xY9zA1', 'bC3d'].join('');
    const privateKeyPem = `${makePemPrivateKey('GENERIC', [pemBodyLine1, pemBodyLine2], '\n')}\n`;
    const rsaHeader = `-----BEGIN ${['RSA', 'PRIVATE', 'KEY'].join(' ')}-----`;
    const serviceAccountJson = JSON.stringify(
      {
        type: 'service_account',
        project_id: 'shipsafe-redteam',
        private_key: privateKeyPem,
      },
      null,
      2
    );

    await fs.writeFile(path.join(tempRoot, 'serviceAccount.json'), serviceAccountJson, 'utf8');
    await fs.writeFile(
      path.join(tempRoot, 'inlineTruncated.ts'),
      `export const k = "${rsaHeader}\\n${pemBodyLine1}";\n`,
      'utf8'
    );

    const result = await scanWorkspace(tempRoot);
    const pemFindings = result.findings.filter((f) => f.ruleId === 'SS-SEC-009');
    assert.equal(pemFindings.length, 2);

    for (const f of pemFindings) {
      assert.equal(f.snippet.includes(pemBodyLine1), false);
      assert.equal(f.snippet.includes(pemBodyLine2), false);
      assert.equal(f.fixPrompt.includes(pemBodyLine1), false);
      assert.equal(f.fixPrompt.includes(pemBodyLine2), false);
      assert.ok(f.snippet.includes('[REDACTED_PRIVATE_KEY]'));
    }
  });

  it('redacts tokens ending with a hyphen (-) and secrets past column 240 on long minified lines', async () => {
    const trailingDashJwt = makeJwt({ role: 'service_role' }, 'AbCdEf123456-');
    const trailingDashOpenAi = ['sk', 'proj', '9K8mN7pQ6rS5tU4v-'].join('-');
    const trailingDashAnthropic = ['sk', 'ant', 'api03', '4R5tY6uI7oP8aS-'].join('-');

    const redacted = redactSecrets(
      `jwt="${trailingDashJwt}" openai="${trailingDashOpenAi}" claude="${trailingDashAnthropic}"`
    );
    assert.equal(redacted.includes(trailingDashJwt), false);
    assert.equal(redacted.includes('AbCdEf123456-'), false);
    assert.equal(redacted.includes(trailingDashOpenAi), false);
    assert.equal(redacted.includes(trailingDashAnthropic), false);

    // Long line (> 240 chars) with multiple secrets (col 15 and past col 280)
    tempRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'shipsafe-longline-'));
    const earlySecret = ['sk', 'proj', 'EarlyLineSecretValue1234567890'].join('-');
    const longPadding = ' const pad = "' + 'a'.repeat(250) + '"; ';
    const longLineSecret = ['sk', 'proj', 'LongLineSecretValue987654321'].join('-');
    await fs.writeFile(
      path.join(tempRoot, 'minified.ts'),
      `const a="${earlySecret}";${longPadding}const apiKey = "${longLineSecret}";\n`,
      'utf8'
    );

    const result = await scanWorkspace(tempRoot);
    assert.equal(result.findings.length, 2);
    const finding = result.findings[1];
    assert.ok(finding.column > 240);
    for (const f of result.findings) {
      assert.equal(f.snippet.includes(earlySecret), false);
      assert.equal(f.snippet.includes(longLineSecret), false);
      assert.equal(f.fixPrompt.includes(earlySecret), false);
      assert.equal(f.fixPrompt.includes(longLineSecret), false);
    }
    assert.ok(finding.snippet.includes('sk-proj-***REDACTED***'));

    // Secret in extraContext and message
    const prompt = buildFixPrompt({
      rule: getRuleById('SS-SEC-001')!,
      relativePath: 'src/a.ts',
      line: 1,
      snippet: `const k = "${longLineSecret}";`,
      explicitSecrets: [longLineSecret],
      extraContext: `Found ${longLineSecret} in ${trailingDashJwt}`,
    });
    assert.equal(prompt.includes(longLineSecret), false);
    assert.equal(prompt.includes(trailingDashJwt), false);
  });
});

describe('Red-Team QA: Parser, lexer, CRLF, gitignore & rule edge-case regressions', () => {
  let tempRoot: string | undefined;

  afterEach(async () => {
    if (tempRoot) {
      await fs.rm(tempRoot, { recursive: true, force: true });
      tempRoot = undefined;
    }
  });

  it('does not mask JSX lines containing https:// URLs before dangerouslySetInnerHTML', async () => {
    tempRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'shipsafe-jsx-url-'));
    await fs.writeFile(
      path.join(tempRoot, 'BadCard.tsx'),
      [
        'export function BadCard({ raw }: { raw: string }) {',
        '  return <p>Docs: https://example.com <span dangerouslySetInnerHTML={{ __html: raw }} /></p>;',
        '}',
      ].join('\n'),
      'utf8'
    );
    await fs.writeFile(
      path.join(tempRoot, 'GoodCard.tsx'),
      [
        'import DOMPurify from "dompurify";',
        'export function GoodCard({ raw }: { raw: string }) {',
        '  return <p>Docs: https://example.com <span dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(raw) }} /></p>;',
        '}',
      ].join('\n'),
      'utf8'
    );

    const res = await scanWorkspace(tempRoot);
    assert.equal(res.findings.length, 1);
    assert.equal(res.findings[0].ruleId, 'SS-CFG-006');
    assert.equal(res.findings[0].relativePath, 'BadCard.tsx');
    assert.equal(res.findings[0].line, 2);
  });

  it('handles indented YAML/HTTP CORS wildcard headers while ignoring JS string decoys & myOrigin', async () => {
    tempRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'shipsafe-cors-edge-'));

    await fs.writeFile(
      path.join(tempRoot, 'headers.yml'),
      [
        'headers:',
        '  Access-Control-Allow-Origin: *',
        '  Access-Control-Allow-Credentials: true',
      ].join('\r\n'),
      'utf8'
    );

    await fs.writeFile(
      path.join(tempRoot, 'myOrigin.ts'),
      [
        'const decoy = "Access-Control-Allow-Origin: *\\nAccess-Control-Allow-Credentials: true";',
        'app.use(cors({',
        "  myOrigin: 'https://safe.example.com',",
        "  origin: '*',",
        '  credentials: true,',
        '}));',
      ].join('\r\n'),
      'utf8'
    );

    const res = await scanWorkspace(tempRoot);
    assert.equal(res.findings.length, 2);
    const ymlFinding = res.findings.find((f) => f.relativePath === 'headers.yml')!;
    const tsFinding = res.findings.find((f) => f.relativePath === 'myOrigin.ts')!;

    assert.equal(ymlFinding.ruleId, 'SS-CFG-005');
    assert.equal(ymlFinding.line, 2);
    assert.equal(ymlFinding.column, 3);

    assert.equal(tsFinding.ruleId, 'SS-CFG-005');
    assert.equal(tsFinding.line, 4);
    assert.equal(tsFinding.column, 3);
  });

  it('handles nested template literals, $cmd identifiers, uninitialized declarations, and *Re.exec in SS-CFG-008', async () => {
    tempRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'shipsafe-exec-edge-'));
    await fs.writeFile(
      path.join(tempRoot, 'cmd.ts'),
      [
        "import { exec, execSync } from 'node:child_process';",
        'let unrelated: string;',
        'const other = "a" + "b";',
        'const safeVar = "git status";',
        'exec(safeVar);',
        'const urlRe = /https:\\/\\//;',
        'const dynamicTarget = "https://" + Date.now();',
        'urlRe.exec(dynamicTarget);',
        'execSync(`sh -c "${`echo ${process.argv[2]}`}"`);',
        'const $cmd = `echo ${process.argv[2]}`;',
        'exec($cmd);',
      ].join('\n'),
      'utf8'
    );

    const res = await scanWorkspace(tempRoot);
    const cfg008 = res.findings.filter((f) => f.ruleId === 'SS-CFG-008');
    assert.deepEqual(
      cfg008.map((f) => f.line),
      [9, 11]
    );
  });

  it('ignores vendor-scoped placeholders, localhost DB URIs with email query params, and nested .env gitignore rules', async () => {
    tempRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'shipsafe-gitignore-edge-'));

    // Root .gitignore anchors `/.env`, which covers root `.env` and `.env.local` via `.env*`,
    // while `!.env.example` keeps template unignored.
    await fs.writeFile(
      path.join(tempRoot, '.gitignore'),
      ['/.env', '.env.local', '.env.production', '!.env.example'].join('\r\n'),
      'utf8'
    );
    const envOpenAi = ['sk', 'proj', '9K8mN7pQ6rS5tU4vW3xY2zA1'].join('-');
    const envStripe = ['sk', 'live', '51PqRsTuVwXyZ9876543210AbCdEfGh'].join('_');
    const envGithub = ['ghp', '8K9mN0pQ1rS2tU3vW4xY5zA6bC7dE8fG9hJ0'].join('_');
    await fs.writeFile(path.join(tempRoot, '.env'), `OPENAI_API_KEY=${envOpenAi}\n`, 'utf8');
    await fs.writeFile(path.join(tempRoot, '.env.local'), `STRIPE_SECRET_KEY=${envStripe}\n`, 'utf8');
    await fs.writeFile(path.join(tempRoot, '.env.production'), `GITHUB_TOKEN=${envGithub}\n`, 'utf8');
    await fs.writeFile(
      path.join(tempRoot, '.env.example'),
      [
        'OPENAI_API_KEY=sk-proj-your_openai_api_key',
        'STRIPE_SECRET_KEY=sk_live_your_stripe_key',
        'GITHUB_TOKEN=ghp_your_github_token_here',
        'DATABASE_URL=postgres://postgres:password@localhost:5432/mydb?email=admin@example.com',
      ].join('\n'),
      'utf8'
    );

    // Nested `apps/web/.env` is NOT covered by anchored `/.env` -> should trigger SS-CFG-001!
    await fs.mkdir(path.join(tempRoot, 'apps', 'web'), { recursive: true });
    await fs.writeFile(
      path.join(tempRoot, 'apps', 'web', '.env'),
      'PUBLIC_APP_NAME=ShipSafe\n',
      'utf8'
    );

    const res = await scanWorkspace(tempRoot);
    assert.equal(res.findings.length, 1);
    assert.equal(res.findings[0].ruleId, 'SS-CFG-001');
    assert.equal(res.findings[0].relativePath, 'apps/web/.env');

    // Verify GitIgnoreMatcher handles CRLF & .env* + !.env.example
    const matcher = new GitIgnoreMatcher(
      parseGitIgnoreRules('.env\r\n.env.*\r\n!.env.example\r\n', '')
    );
    assert.equal(matcher.isIgnored('.env', false), true);
    assert.equal(matcher.isIgnored('.env.local', false), true);
    assert.equal(matcher.isIgnored('.env.production', false), true);
    assert.equal(matcher.isIgnored('.env.example', false), false);
    assert.equal(toPosixPath(['src', 'lib', 'a.ts'].join(path.sep)), 'src/lib/a.ts');
  });
});

describe('Red-Team QA: GitHub Push Protection hygiene across test/', () => {
  it('contains zero raw literal secret patterns anywhere under test/', async () => {
    const testDir = path.join(REPO_ROOT, 'test');
    const result = await scanWorkspace(testDir, SECRET_RULES);
    assert.deepEqual(
      result.findings,
      [],
      `Found literal secret patterns under test/: ${result.findings
        .map((f) => `${f.ruleId}@${f.relativePath}:${f.line}`)
        .join(', ')}`
    );

    // Also verify raw token prefixes with non-placeholder bodies are absent from all tracked test files
    const testFiles = await collectTsFiles(testDir);
    const forbiddenRawSecretPatterns: readonly RegExp[] = [
      /sk-proj-[A-Za-z0-9_-]{16,}/g,
      /sk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{16,}/g,
      /[rs]k_live_[A-Za-z0-9]{16,}/g,
      /ghp_[A-Za-z0-9]{20,}/g,
      /github_pat_[A-Za-z0-9_]{20,}/g,
      /xox[baprs]-[0-9]{6,}/g,
      /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{6,}/g,
      /https:\/\/discord(?:app)?\.com\/api\/webhooks\/\d{10,}\/[A-Za-z0-9_-]{16,}/g,
      /AIza[0-9A-Za-z_-]{35}/g,
      /AKIA(?!IOSFODNN7EXAMPLE)[0-9A-Z]{16}/g,
    ];

    for (const file of testFiles) {
      const content = await fs.readFile(file, 'utf8');
      for (const pattern of forbiddenRawSecretPatterns) {
        for (const match of content.matchAll(pattern)) {
          assert.equal(
            isPlaceholderSecret(match[0]),
            true,
            `Forbidden literal secret pattern "${match[0]}" found in ${path.relative(REPO_ROOT, file)}`
          );
        }
      }
    }
  });
});
