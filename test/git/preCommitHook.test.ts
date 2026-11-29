import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, it } from 'node:test';
import {
  buildPreCommitHookBlock,
  installPreCommitHook,
  SHIPSAFE_HOOK_END,
  SHIPSAFE_HOOK_START,
} from '../../src/git/preCommitHook';

function runGit(cwd: string, args: string[]): { status: number | null; stdout: string; stderr: string } {
  const res = spawnSync('git', args, {
    cwd,
    encoding: 'utf8',
    env: {
      ...process.env,
      GIT_TERMINAL_PROMPT: '0',
    },
  });
  return {
    status: res.status,
    stdout: res.stdout ?? '',
    stderr: res.stderr ?? '',
  };
}

function initTempGitRepo(dir: string): void {
  const init = runGit(dir, ['init']);
  assert.equal(init.status, 0, `git init failed: ${init.stderr}`);
  assert.equal(runGit(dir, ['config', 'user.name', 'ShipSafe Test']).status, 0);
  assert.equal(runGit(dir, ['config', 'user.email', 'test@shipsafe.local']).status, 0);
}

describe('installPreCommitHook & Git pre-commit guard execution', () => {
  let tempDirs: string[] = [];

  afterEach(async () => {
    for (const dir of tempDirs) {
      await fs.rm(dir, { recursive: true, force: true });
    }
    tempDirs = [];
  });

  it('returns not-git-repo when workspace root is not a Git repository', async () => {
    const nonGitDir = await fs.mkdtemp(path.join(os.tmpdir(), 'shipsafe-nongit-'));
    tempDirs.push(nonGitDir);

    const res = await installPreCommitHook(nonGitDir);
    assert.equal(res.installed, false);
    assert.equal(res.reason, 'not-git-repo');
    assert.match(res.message, /not a Git repository/i);
  });

  it('creates hook cleanly, appends to existing user scripts, and updates idempotently', async () => {
    const repoA = await fs.mkdtemp(path.join(os.tmpdir(), 'shipsafe-hook-create-'));
    const repoB = await fs.mkdtemp(path.join(os.tmpdir(), 'shipsafe-hook-append-'));
    tempDirs.push(repoA, repoB);

    initTempGitRepo(repoA);
    initTempGitRepo(repoB);

    // 1. Fresh creation
    const created = await installPreCommitHook(repoA);
    assert.equal(created.installed, true);
    assert.equal(created.mode, 'created');
    assert.ok(created.hookPath);

    const createdContent = await fs.readFile(created.hookPath, 'utf8');
    assert.equal(createdContent.startsWith('#!/bin/sh\n'), true);
    assert.equal(createdContent.includes(SHIPSAFE_HOOK_START), true);
    assert.equal(createdContent.includes(SHIPSAFE_HOOK_END), true);
    assert.equal(createdContent.includes(buildPreCommitHookBlock()), true);

    if (process.platform !== 'win32') {
      const stat = await fs.stat(created.hookPath);
      assert.equal((stat.mode & 0o111) !== 0, true, 'Expected executable permission bits on POSIX');
    }

    // 2. Append to existing user hook without duplicating
    const hooksDirB = path.join(repoB, '.git', 'hooks');
    const hookPathB = path.join(hooksDirB, 'pre-commit');
    await fs.mkdir(hooksDirB, { recursive: true });
    const existingUserScript = '#!/bin/sh\necho "user-hook-ran" > .user-hook-marker\n';
    await fs.writeFile(hookPathB, existingUserScript, 'utf8');

    const appended = await installPreCommitHook(repoB);
    assert.equal(appended.installed, true);
    assert.equal(appended.mode, 'appended');

    const appendedContent = await fs.readFile(hookPathB, 'utf8');
    assert.equal(appendedContent.includes('echo "user-hook-ran" > .user-hook-marker'), true);
    assert.equal(appendedContent.split(SHIPSAFE_HOOK_START).length - 1, 1);
    assert.equal(appendedContent.split(SHIPSAFE_HOOK_END).length - 1, 1);

    // 3. Idempotent re-install updates in place with zero duplicate markers
    const updated = await installPreCommitHook(repoB);
    assert.equal(updated.installed, true);
    assert.equal(updated.mode, 'updated');

    const updatedContent = await fs.readFile(hookPathB, 'utf8');
    assert.equal(updatedContent.includes('echo "user-hook-ran" > .user-hook-marker'), true);
    assert.equal(updatedContent.split(SHIPSAFE_HOOK_START).length - 1, 1);
    assert.equal(updatedContent.split(SHIPSAFE_HOOK_END).length - 1, 1);
  });

  it('blocks staged secrets with redacted stderr, blocks active .env (SS-CFG-001), allows .env.example and clean commits', async () => {
    const repo = await fs.mkdtemp(path.join(os.tmpdir(), 'shipsafe-hook-exec-'));
    tempDirs.push(repo);
    initTempGitRepo(repo);

    // Preserve a user hook marker so we also prove existing hook commands still execute when clean.
    const hooksDir = path.join(repo, '.git', 'hooks');
    await fs.mkdir(hooksDir, { recursive: true });
    await fs.writeFile(
      path.join(hooksDir, 'pre-commit'),
      '#!/bin/sh\ntouch .user-hook-ok\n',
      'utf8'
    );

    const installRes = await installPreCommitHook(repo);
    assert.equal(installRes.installed, true);
    assert.equal(installRes.mode, 'appended');

    // 1. Staged file with synthetic secret -> blocked with exit code 1 & redacted output
    const syntheticKey = ['sk', 'proj', 'PreCommitGuardSecret1234567890'].join('-');
    await fs.mkdir(path.join(repo, 'src'), { recursive: true });
    await fs.writeFile(
      path.join(repo, 'src', 'config.ts'),
      `export const apiKey = "${syntheticKey}";\n`,
      'utf8'
    );
    assert.equal(runGit(repo, ['add', 'src/config.ts']).status, 0);

    const secretCommit = runGit(repo, ['-c', 'commit.gpgsign=false', 'commit', '-m', 'add secret']);
    assert.equal(secretCommit.status, 1);
    assert.match(secretCommit.stderr, /\[SS-SEC-001\]/);
    assert.match(secretCommit.stderr, /sk-proj-\*\*\*REDACTED\*\*\*/);
    assert.equal(secretCommit.stderr.includes(syntheticKey), false);

    // 2. Replace with clean code, but stage an active .env AND .env.example -> blocks .env as SS-CFG-001
    await fs.writeFile(
      path.join(repo, 'src', 'config.ts'),
      'export const apiKey = process.env.OPENAI_API_KEY;\n',
      'utf8'
    );
    await fs.writeFile(path.join(repo, '.env'), 'APP_ENV=local\n', 'utf8');
    await fs.writeFile(
      path.join(repo, '.env.example'),
      'OPENAI_API_KEY=sk-proj-your_openai_api_key\n',
      'utf8'
    );
    assert.equal(runGit(repo, ['add', 'src/config.ts', '.env', '.env.example']).status, 0);

    const envCommit = runGit(repo, ['-c', 'commit.gpgsign=false', 'commit', '-m', 'add env']);
    assert.equal(envCommit.status, 1);
    assert.match(envCommit.stderr, /\[SS-CFG-001\]/);
    assert.match(envCommit.stderr, /\.env\b/);
    assert.equal(envCommit.stderr.includes('.env.example'), false);

    // 3. Unstage & remove active .env while keeping .env.example and clean src/config.ts -> passes (exit 0)
    assert.equal(runGit(repo, ['reset', 'HEAD', '--', '.env']).status, 0);
    await fs.rm(path.join(repo, '.env'), { force: true });

    const cleanCommit = runGit(repo, ['-c', 'commit.gpgsign=false', 'commit', '-m', 'clean commit']);
    assert.equal(cleanCommit.status, 0, `Expected clean commit to succeed: ${cleanCommit.stderr}`);
    const markerStat = await fs.stat(path.join(repo, '.user-hook-ok'));
    assert.equal(markerStat.isFile(), true);
  });
});
