import assert from 'node:assert/strict';
import * as fs from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';
import { describe, it } from 'node:test';
import {
  GitIgnoreMatcher,
  MAX_FILE_SIZE_BYTES,
  SKIPPED_DIRECTORIES,
  SKIPPED_LOCKFILES,
  parseGitIgnoreRules,
  readSingleFile,
  walkWorkspace,
} from '../../src/scanner/fileWalker';

async function makeTempWorkspace(): Promise<string> {
  return fs.mkdtemp(path.join(os.tmpdir(), 'shipsafe-walker-'));
}

async function writeTempFile(root: string, relPath: string, content: string | Buffer): Promise<string> {
  const fullPath = path.join(root, relPath);
  await fs.mkdir(path.dirname(fullPath), { recursive: true });
  await fs.writeFile(fullPath, content);
  return fullPath;
}

describe('GitIgnoreMatcher', () => {
  it('supports comments, blank lines, negations, leading/trailing slashes, and wildcards', () => {
    const gitignore = [
      '# Comment line',
      '',
      '*.log',
      '!important.log',
      '/root-only.txt',
      'build-output/',
      'apps/web/secret.json',
      '**/temp/*.ts',
      'a/**/b.js',
      'file?.txt',
    ].join('\n');

    const matcher = new GitIgnoreMatcher(parseGitIgnoreRules(gitignore, ''));

    assert.equal(matcher.isIgnored('app.log', false), true);
    assert.equal(matcher.isIgnored('logs/app.log', false), true);
    assert.equal(matcher.isIgnored('important.log', false), false);
    assert.equal(matcher.isIgnored('sub/important.log', false), false);

    assert.equal(matcher.isIgnored('root-only.txt', false), true);
    assert.equal(matcher.isIgnored('nested/root-only.txt', false), false);

    assert.equal(matcher.isIgnored('build-output', true), true);
    assert.equal(matcher.isIgnored('build-output/bundle.js', false), true);
    assert.equal(matcher.isIgnored('build-output', false), false);

    assert.equal(matcher.isIgnored('apps/web/secret.json', false), true);
    assert.equal(matcher.isIgnored('other/apps/web/secret.json', false), false);

    assert.equal(matcher.isIgnored('temp/x.ts', false), true);
    assert.equal(matcher.isIgnored('src/temp/x.ts', false), true);

    assert.equal(matcher.isIgnored('a/b.js', false), true);
    assert.equal(matcher.isIgnored('a/x/y/b.js', false), true);

    assert.equal(matcher.isIgnored('file1.txt', false), true);
    assert.equal(matcher.isIgnored('file12.txt', false), false);
  });

  it('supports nested .gitignore overrides', () => {
    const rootMatcher = new GitIgnoreMatcher(parseGitIgnoreRules('*.secret\n', ''));
    const nestedMatcher = rootMatcher.extend('!allowed.secret\nlocal-only.txt\n', 'packages/api');

    assert.equal(nestedMatcher.isIgnored('root.secret', false), true);
    assert.equal(nestedMatcher.isIgnored('packages/api/denied.secret', false), true);
    assert.equal(nestedMatcher.isIgnored('packages/api/allowed.secret', false), false);
    assert.equal(nestedMatcher.isIgnored('packages/api/local-only.txt', false), true);
    assert.equal(nestedMatcher.isIgnored('packages/web/local-only.txt', false), false);
  });
});

describe('walkWorkspace & readSingleFile', () => {
  it('skips vendor dirs, lockfiles, binaries, >500KB files, and respects .gitignore except .env*', async () => {
    const root = await makeTempWorkspace();
    try {
      await writeTempFile(
        root,
        '.gitignore',
        ['.env', '.env.local', 'ignored-dir/', '*.ignored.ts', '!.env.example'].join('\n')
      );
      await writeTempFile(
        root,
        'package.json',
        JSON.stringify({
          name: 'demo-app',
          dependencies: { next: '15.0.0', openai: '4.0.0' },
          devDependencies: { typescript: '5.0.0' },
        })
      );

      // Should be scanned
      await writeTempFile(root, 'src/index.ts', 'export const ok = true;\n');
      await writeTempFile(root, '.env', 'OPENAI_API_KEY=demo\n');
      await writeTempFile(root, '.env.local', 'STRIPE_KEY=demo\n');
      await writeTempFile(root, '.env.production', 'NODE_ENV=production\n'); // NOT gitignored!
      await writeTempFile(root, '.env.example', 'OPENAI_API_KEY=your_key_here\n');

      // Should be skipped
      await writeTempFile(root, 'ignored.ignored.ts', 'const secret = 1;\n');
      await writeTempFile(root, 'ignored-dir/file.ts', 'const x = 1;\n');
      await writeTempFile(root, 'assets/logo.png', Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00]));
      await writeTempFile(root, 'data/blob.txt', Buffer.from('hello\x00world', 'utf8'));
      await writeTempFile(root, 'src/huge.ts', 'a'.repeat(MAX_FILE_SIZE_BYTES + 1));

      for (const dir of SKIPPED_DIRECTORIES) {
        await writeTempFile(root, `${dir}/skip.ts`, 'const skipped = true;\n');
      }
      for (const lockfile of SKIPPED_LOCKFILES) {
        await writeTempFile(root, lockfile, '# lockfile\n');
      }

      const result = await walkWorkspace(root);
      const relPaths = result.files.map((f) => f.relativePath);

      assert.ok(relPaths.includes('src/index.ts'));
      assert.ok(relPaths.includes('package.json'));
      assert.ok(relPaths.includes('.env'));
      assert.ok(relPaths.includes('.env.local'));
      assert.ok(relPaths.includes('.env.production'));
      assert.ok(relPaths.includes('.env.example'));

      assert.equal(relPaths.includes('ignored.ignored.ts'), false);
      assert.equal(relPaths.includes('ignored-dir/file.ts'), false);
      assert.equal(relPaths.includes('assets/logo.png'), false);
      assert.equal(relPaths.includes('data/blob.txt'), false);
      assert.equal(relPaths.includes('src/huge.ts'), false);
      assert.equal(relPaths.some((p) => p.includes('node_modules/')), false);
      assert.equal(relPaths.some((p) => p.endsWith('package-lock.json')), false);

      const envFile = result.files.find((f) => f.relativePath === '.env');
      const envLocal = result.files.find((f) => f.relativePath === '.env.local');
      const envProd = result.files.find((f) => f.relativePath === '.env.production');
      const envExample = result.files.find((f) => f.relativePath === '.env.example');

      assert.equal(envFile?.isEnvFile, true);
      assert.equal(envFile?.isGitIgnored, true);

      assert.equal(envLocal?.isEnvFile, true);
      assert.equal(envLocal?.isGitIgnored, true);

      assert.equal(envProd?.isEnvFile, true);
      assert.equal(envProd?.isGitIgnored, false);

      assert.equal(envExample?.isEnvFile, false);
      assert.equal(envExample?.isGitIgnored, false);

      assert.equal(result.workspace.hasGitignore, true);
      assert.equal(result.workspace.hasRootGitignore, true);
      assert.equal(result.workspace.packageDependencies.has('next'), true);
      assert.equal(result.workspace.packageDependencies.has('typescript'), true);

      // Single-file reader respects rules and exposes env flags
      const singleEnvProd = await readSingleFile(path.join(root, '.env.production'));
      assert.equal(singleEnvProd.file?.isEnvFile, true);
      assert.equal(singleEnvProd.file?.isGitIgnored, false);

      const singleIgnored = await readSingleFile(path.join(root, 'ignored.ignored.ts'), root);
      assert.equal(singleIgnored.file, null);
      assert.equal(singleIgnored.skippedReason, 'gitignored');

      const singleLock = await readSingleFile(path.join(root, 'yarn.lock'), root);
      assert.equal(singleLock.file, null);
      assert.equal(singleLock.skippedReason, 'lockfile');
    } finally {
      await fs.rm(root, { recursive: true, force: true });
    }
  });
});
