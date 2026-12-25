import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import * as fs from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';
import { performance } from 'node:perf_hooks';
import { afterEach, beforeEach, describe, it } from 'node:test';
import type * as vscode from 'vscode';
import { installPreCommitHook } from '../../src/git/preCommitHook';
import { redactSecrets } from '../../src/prompts/fixPromptBuilder';
import { getRuleById } from '../../src/rules';
import { scanFile } from '../../src/scanner/engine';
import {
  GitIgnoreMatcher,
  parseGitIgnoreRules,
  readSingleFile,
} from '../../src/scanner/fileWalker';
import { isMatchSuppressedByComment } from '../../src/scanner/suppression';
import {
  getMockVscodeState,
  installVscodeMock,
  MockUri,
  resetMockVscode,
  resolveMockWebviewView,
} from '../vscode/mockVscode';

installVscodeMock();

const { activate, deactivate } = require('../../src/extension') as typeof import('../../src/extension');

const REPO_ROOT = path.resolve(__dirname, '../../..');

function git(cwd: string, args: string[]): void {
  execFileSync('git', args, { cwd, stdio: 'ignore' });
}

function tryCommit(cwd: string, msg: string): { status: number; stderr: string } {
  const res = spawnSync('git', ['commit', '-m', msg], {
    cwd,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  return { status: res.status ?? 1, stderr: String(res.stderr ?? '') };
}

describe('v0.3.1 Hardening & Parity Regression Suite (R-02, R-07, R-08, R-09, R-10, R-13)', () => {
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

  it('R-02: rejects file and parent-directory symlinks escaping workspace root in readSingleFile, scanFile, and openFinding', async () => {
    tempRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'ss-r02-'));
    const ws = path.join(tempRoot, 'ws');
    const outside = path.join(tempRoot, 'outside');
    await fs.mkdir(ws, { recursive: true });
    await fs.mkdir(outside, { recursive: true });

    const secretKey = ['sk', 'proj', 'SymlinkEscapeTestSecret123456'].join('-');
    const outsideSecret = path.join(outside, 'secret.env');
    await fs.writeFile(outsideSecret, `OPENAI_API_KEY=${secretKey}\n`, 'utf8');
    await fs.writeFile(path.join(outside, 'ignore.txt'), '*.env\n', 'utf8');
    await fs.writeFile(path.join(ws, 'clean.ts'), 'export const ok = 1;\n', 'utf8');

    const fileLink = path.join(ws, 'escape-link.js');
    const dirLink = path.join(ws, 'escape-dir');
    const ignoreLink = path.join(ws, '.shipsafeignore');
    try {
      await fs.symlink(outsideSecret, fileLink, 'file');
      await fs.symlink(outside, dirLink, process.platform === 'win32' ? 'junction' : 'dir');
      await fs.symlink(path.join(outside, 'ignore.txt'), ignoreLink, 'file');
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === 'EPERM' || code === 'ENOSYS') {
        return;
      }
      throw err;
    }

    // 1. Direct file symlink rejected
    const singleFile = await readSingleFile(fileLink, ws);
    assert.equal(singleFile.file, null);
    assert.equal(singleFile.skippedReason, 'not-a-file');
    const scanFileRes = await scanFile(fileLink, ws);
    assert.equal(scanFileRes.findings.length, 0);

    // 2. Parent-directory symlink escaping workspace rejected
    const nestedViaLink = path.join(dirLink, 'secret.env');
    const nestedRes = await readSingleFile(nestedViaLink, ws);
    assert.equal(nestedRes.file, null);
    assert.equal(nestedRes.skippedReason, 'not-a-file');
    const nestedScan = await scanFile(nestedViaLink, ws);
    assert.equal(nestedScan.findings.length, 0);

    // 3. Symlinked .shipsafeignore outside workspace is ignored safely
    const cleanRes = await readSingleFile(path.join(ws, 'clean.ts'), ws);
    assert.ok(cleanRes.file);

    // 4. openFinding refuses symlink escaping workspace root
    const state = getMockVscodeState();
    state.workspaceFolders = [{ uri: MockUri.file(ws), name: 'ws', index: 0 }];
    activate({ subscriptions: [] } as unknown as vscode.ExtensionContext);
    await new Promise((resolve) => setTimeout(resolve, 100));
    const view = await resolveMockWebviewView();
    view.webview.fireMessage({
      type: 'openFinding',
      findingId: 'unknown-symlink',
      filePath: fileLink,
      line: 1,
      column: 1,
    });
    view.webview.fireMessage({
      type: 'openFinding',
      findingId: 'unknown-dir-symlink',
      filePath: nestedViaLink,
      line: 1,
      column: 1,
    });
    await new Promise((resolve) => setTimeout(resolve, 50));
    assert.equal(state.shownDocuments.length, 0);
  });

  it('R-08: matches gitignore globs with zero exponential backtracking (<15ms on adversarial *a*x12 b vs 200x a)', () => {
    const evilMatcher = new GitIgnoreMatcher(
      parseGitIgnoreRules(`${'*a'.repeat(12)}*b\n`, '')
    );

    const t35 = performance.now();
    const m35 = evilMatcher.isIgnored(`${'a'.repeat(35)}c`, false);
    const dt35 = performance.now() - t35;
    assert.equal(m35, false);
    assert.ok(dt35 < 15, `Expected <15ms for n=35, got ${dt35.toFixed(2)}ms`);

    const t200 = performance.now();
    const m200 = evilMatcher.isIgnored(`${'a'.repeat(200)}c`, false);
    const dt200 = performance.now() - t200;
    assert.equal(m200, false);
    assert.ok(dt200 < 15, `Expected <15ms for n=200, got ${dt200.toFixed(2)}ms`);
    console.log(`[v0.3.1 benches] R-08(n35)=${dt35.toFixed(2)}ms | R-08(n200)=${dt200.toFixed(2)}ms`);

    // Verify semantics: character classes, negation, globstars, wildcards
    const matcher = new GitIgnoreMatcher(
      parseGitIgnoreRules(
        ['file[0-9].log', 'note[!0-9].txt', 'src/**/*.snap', 'cache/**', 'a/**/b.js', '!file0.log'].join('\n'),
        ''
      )
    );
    assert.equal(matcher.isIgnored('file3.log', false), true);
    assert.equal(matcher.isIgnored('file0.log', false), false);
    assert.equal(matcher.isIgnored('filea.log', false), false);
    assert.equal(matcher.isIgnored('notea.txt', false), true);
    assert.equal(matcher.isIgnored('note5.txt', false), false);
    assert.equal(matcher.isIgnored('src/x.snap', false), true);
    assert.equal(matcher.isIgnored('src/a/b/x.snap', false), true);
    assert.equal(matcher.isIgnored('cache/a/b/c', false), true);
    assert.equal(matcher.isIgnored('a/b.js', false), true);
    assert.equal(matcher.isIgnored('a/x/y/b.js', false), true);
    assert.equal(matcher.isIgnored('ab.js', false), false);
  });

  it('R-06 & R-09: keeps suppression, scanDbUris, redactPemBlocks, and stripOuterParens fast (<150ms on 100 KB adversarial inputs)', () => {
    const ws = {
      rootPath: REPO_ROOT,
      hasGitignore: true,
      hasRootGitignore: true,
      gitignorePaths: ['.gitignore'],
      packageDependencies: new Set<string>(),
    };
    const mkFile = (content: string) => ({
      absolutePath: path.join(REPO_ROOT, 'fuzz.js'),
      relativePath: 'fuzz.js',
      fileName: 'fuzz.js',
      extension: '.js',
      content,
      lines: content.split(/\r?\n/),
      sizeBytes: Buffer.byteLength(content, 'utf8'),
      isEnvFile: false,
      isGitIgnored: false,
    });

    // R-06: 5,500 spaces
    const tSup = performance.now();
    assert.equal(isMatchSuppressedByComment([`// shipsafe-ignore${' '.repeat(5500)}!`], 1, 'SS-SEC-001'), false);
    const dtSup = performance.now() - tSup;
    assert.ok(dtSup < 20, `R-06 expected <20ms, got ${dtSup.toFixed(2)}ms`);

    // R-09a: 100 KB chained postgres://a:b@
    const dbPayload = 'postgres://a:b@'.repeat(7000) + 'host';
    const tDb = performance.now();
    getRuleById('SS-SEC-008')!.evaluate({ file: mkFile(dbPayload), workspace: ws });
    const dtDb = performance.now() - tDb;
    assert.ok(dtDb < 150, `R-09 scanDbUris expected <150ms, got ${dtDb.toFixed(2)}ms`);

    // R-09b: 100 KB+ repeated unterminated PEM BEGIN markers
    const pemPayload = '-----BEGIN PRIVATE KEY-----\n'.repeat(5000);
    const tPem = performance.now();
    redactSecrets(pemPayload);
    const dtPem = performance.now() - tPem;
    assert.ok(dtPem < 150, `R-09 redactPemBlocks expected <150ms, got ${dtPem.toFixed(2)}ms`);

    // R-09c: 100 KB deeply nested parens in SS-CFG-006 (includes full cold lexAndMask + extractJsRhsExpression + stripOuterParens)
    const xssPayload = `el.innerHTML = ${'('.repeat(50000)}userInput${')'.repeat(50000)};`;
    const xssFile = mkFile(xssPayload);
    const tXss = performance.now();
    const xssMatches = getRuleById('SS-CFG-006')!.evaluate({ file: xssFile, workspace: ws });
    const dtXss = performance.now() - tXss;
    assert.equal(xssMatches.length, 1);
    assert.ok(dtXss < 150, `R-09 stripOuterParens expected <150ms, got ${dtXss.toFixed(2)}ms`);

    // Confirm nested DOMPurify & mismatched parens still handled accurately
    const safeXss = `el.innerHTML = ${'('.repeat(10)}DOMPurify.sanitize(x)${')'.repeat(10)};`;
    assert.equal(getRuleById('SS-CFG-006')!.evaluate({ file: mkFile(safeXss), workspace: ws }).length, 0);
    const unsafeMixed = 'el.innerHTML = ((DOMPurify.sanitize(x)) + (unsafe));';
    assert.equal(getRuleById('SS-CFG-006')!.evaluate({ file: mkFile(unsafeMixed), workspace: ws }).length, 1);

    console.log(
      `[v0.3.1 benches] R-06(5500sp)=${dtSup.toFixed(2)}ms | R-09a(db100k)=${dtDb.toFixed(2)}ms | R-09b(pem5k)=${dtPem.toFixed(2)}ms | R-09c(parens100k)=${dtXss.toFixed(2)}ms`
    );
  });

  it('R-07 & R-13: closes trailing NUL, >500KB warning, split .ipynb, and .cursor/mcp.json hook bypasses + fixes webhook placeholder check', async () => {
    tempRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'ss-r07-'));
    git(tempRoot, ['init']);
    git(tempRoot, ['config', 'user.email', 'test@example.com']);
    git(tempRoot, ['config', 'user.name', 'Test']);
    const installed = await installPreCommitHook(tempRoot);
    assert.equal(installed.installed, true);

    const fakeOpenAi = ['sk', 'proj', 'HookBypassTestSecret1234567890'].join('-');

    // 1. Trailing NUL byte at 100 KB MUST NOT bypass scanning
    await fs.writeFile(
      path.join(tempRoot, 'nul-end.js'),
      Buffer.from(`const k = "${fakeOpenAi}";\n${'x'.repeat(100000)}\x00`, 'utf8')
    );
    git(tempRoot, ['add', 'nul-end.js']);
    const rNul = tryCommit(tempRoot, 'nul end');
    assert.notEqual(rNul.status, 0);
    assert.equal(rNul.stderr.includes('HookBypassTestSecret1234567890'), false);
    git(tempRoot, ['rm', '--cached', '-f', 'nul-end.js']);
    await fs.unlink(path.join(tempRoot, 'nul-end.js'));

    // 2. >500 KB staged file emits explicit WARNING on stderr (not silent)
    await fs.writeFile(path.join(tempRoot, 'huge.js'), `${'//a\n'.repeat(130000)}`, 'utf8');
    git(tempRoot, ['add', 'huge.js']);
    const rBig = tryCommit(tempRoot, 'huge file');
    assert.equal(rBig.status, 0);
    assert.match(rBig.stderr, /WARNING: Skipped 1 staged file\(s\) exceeding 500 KB/);
    assert.ok(rBig.stderr.includes('huge.js'));
    await fs.unlink(path.join(tempRoot, 'huge.js'));
    git(tempRoot, ['rm', 'huge.js']);

    // 3. Split .ipynb array chunks caught
    await fs.writeFile(
      path.join(tempRoot, 'split.ipynb'),
      JSON.stringify({
        cells: [{ cell_type: 'code', source: ['sk-proj-', 'HookBypassTestSecret1234567890'] }],
      }),
      'utf8'
    );
    git(tempRoot, ['add', 'split.ipynb']);
    const rNb = tryCommit(tempRoot, 'split ipynb');
    assert.notEqual(rNb.status, 0);
    assert.ok(rNb.stderr.includes('SS-SEC-001'));
    assert.equal(rNb.stderr.includes('HookBypassTestSecret1234567890'), false);
    git(tempRoot, ['rm', '--cached', '-f', 'split.ipynb']);
    await fs.unlink(path.join(tempRoot, 'split.ipynb'));

    // 4. .cursor/mcp.json unprefixed secret caught (SS-SEC-014)
    await fs.mkdir(path.join(tempRoot, '.cursor'), { recursive: true });
    const mcpVal = 'UnprefixedMcpSecretValue999';
    await fs.writeFile(
      path.join(tempRoot, '.cursor', 'mcp.json'),
      JSON.stringify({ mcpServers: { s: { env: { MY_API_KEY: mcpVal } } } }),
      'utf8'
    );
    git(tempRoot, ['add', '.cursor/mcp.json']);
    const rMcp = tryCommit(tempRoot, 'mcp secret');
    assert.notEqual(rMcp.status, 0);
    assert.ok(rMcp.stderr.includes('SS-SEC-014'));
    assert.ok(rMcp.stderr.includes('MY_API_KEY=***REDACTED***'));
    assert.equal(rMcp.stderr.includes(mcpVal), false);
    git(tempRoot, ['rm', '--cached', '-f', '.cursor/mcp.json']);
    await fs.rm(path.join(tempRoot, '.cursor'), { recursive: true, force: true });

    // 5. R-13: Slack webhook placeholder secret segment allowed while team ID looks real
    const placeholderHook = ['https://hooks.slack.com', 'services', 'T01234567', 'B76543210', 'YOUR_WEBHOOK_SECRET'].join('/');
    await fs.writeFile(path.join(tempRoot, 'hook-ph.js'), `const u = "${placeholderHook}";\n`, 'utf8');
    git(tempRoot, ['add', 'hook-ph.js']);
    const rPh = tryCommit(tempRoot, 'placeholder hook');
    assert.equal(rPh.status, 0);
  });

  it('R-10, R-13, v0.3.1: pins verified CI action SHAs, deduplicates KNOWN_SAFE_PREFIXES, and syncs package version to 0.3.1', async () => {
    const ciYaml = await fs.readFile(path.join(REPO_ROOT, '.github', 'workflows', 'ci.yml'), 'utf8');
    assert.match(ciYaml, /^permissions:\s*\r?\n\s+contents:\s*read\b/m);
    assert.match(ciYaml, /actions\/checkout@11d5960a326750d5838078e36cf38b85af677262\s+#\s*v4\.4\.0/);
    assert.match(ciYaml, /actions\/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020\s+#\s*v4\.4\.0/);

    const fpbSrc = await fs.readFile(path.join(REPO_ROOT, 'src', 'prompts', 'fixPromptBuilder.ts'), 'utf8');
    const prefixBlock = fpbSrc.match(/const KNOWN_SAFE_PREFIXES: readonly string\[\] = \[([\s\S]*?)\];/);
    assert.ok(prefixBlock);
    const items = [...prefixBlock[1].matchAll(/'([^']+)'/g)].map((m) => m[1]);
    assert.equal(items.length, new Set(items).size, `Duplicate prefixes found: ${items.join(', ')}`);

    const pkg = JSON.parse(await fs.readFile(path.join(REPO_ROOT, 'package.json'), 'utf8')) as { version: string };
    const lock = JSON.parse(await fs.readFile(path.join(REPO_ROOT, 'package-lock.json'), 'utf8')) as {
      version: string;
      packages: Record<string, { version: string }>;
    };
    assert.equal(pkg.version, '0.3.1');
    assert.equal(lock.version, '0.3.1');
    assert.equal(lock.packages[''].version, '0.3.1');
  });
});
