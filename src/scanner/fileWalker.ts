import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import type {
  SkipReasonCounts,
  SkippedFileReason,
  WalkedFile,
  WorkspaceContext,
  WorkspacePackageJson,
} from '../types';

/** Maximum file size scanned by ShipSafe (500 KB). */
export const MAX_FILE_SIZE_BYTES = 500 * 1024;

/** Number of leading bytes inspected for NUL bytes to detect binary files. */
export const BINARY_CHECK_BYTES = 8 * 1024;

/** Directories always skipped during workspace walking and single-file scanning. */
export const SKIPPED_DIRECTORIES: ReadonlySet<string> = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  '.next',
  'out',
  '.nuxt',
  '.svelte-kit',
  '.turbo',
  '.cache',
  'coverage',
  '.vscode-test',
]);

/** Lockfiles skipped to avoid noisy false positives and large dependency trees. */
export const SKIPPED_LOCKFILES: ReadonlySet<string> = new Set([
  'package-lock.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  'bun.lockb',
  'bun.lock',
  'composer.lock',
  'Gemfile.lock',
  'Cargo.lock',
  'poetry.lock',
  'Pipfile.lock',
]);

const SKIPPED_LOCKFILES_LOWER: ReadonlySet<string> = new Set(
  Array.from(SKIPPED_LOCKFILES, (name) => name.toLowerCase())
);

/** Common binary and archive extensions skipped without reading file contents. */
export const BINARY_EXTENSIONS: ReadonlySet<string> = new Set([
  '.png',
  '.jpg',
  '.jpeg',
  '.gif',
  '.webp',
  '.ico',
  '.bmp',
  '.tiff',
  '.tif',
  '.avif',
  '.svgz',
  '.pdf',
  '.zip',
  '.tar',
  '.gz',
  '.tgz',
  '.bz2',
  '.xz',
  '.7z',
  '.rar',
  '.woff',
  '.woff2',
  '.ttf',
  '.otf',
  '.eot',
  '.mp3',
  '.mp4',
  '.mov',
  '.avi',
  '.mkv',
  '.webm',
  '.wav',
  '.flac',
  '.ogg',
  '.m4a',
  '.exe',
  '.dll',
  '.so',
  '.dylib',
  '.bin',
  '.dat',
  '.wasm',
  '.class',
  '.jar',
  '.war',
  '.ear',
  '.pyc',
  '.pyo',
  '.pyd',
  '.o',
  '.obj',
  '.a',
  '.lib',
  '.node',
  '.sqlite',
  '.sqlite3',
  '.db',
  '.psd',
  '.ai',
  '.sketch',
  '.fig',
  '.dmg',
  '.iso',
  '.apk',
  '.ipa',
  '.vsix',
]);

/** Options controlling file walker limits and ignore behavior. */
export interface WalkOptions {
  readonly maxFileSizeBytes?: number;
  readonly extraIgnoreDirs?: readonly string[];
  readonly extraIgnoreGlobs?: readonly string[];
}

/** Result returned by `walkWorkspace`. */
export interface WalkWorkspaceResult {
  readonly files: WalkedFile[];
  readonly workspace: WorkspaceContext;
  readonly filesSkipped: number;
  readonly skipReasons: SkipReasonCounts;
}

export type { SkippedFileReason };

/** Result returned by `readSingleFile`. */
export interface ReadSingleFileResult {
  readonly file: WalkedFile | null;
  readonly workspace: WorkspaceContext;
  readonly skippedReason?: SkippedFileReason;
}

type GlobToken =
  | { readonly kind: 'globstar' }
  | { readonly kind: 'globstarSlash' }
  | { readonly kind: 'slashGlobstarSlash' }
  | { readonly kind: 'slashGlobstar' }
  | { readonly kind: 'star' }
  | { readonly kind: 'qmark' }
  | { readonly kind: 'char'; readonly value: string }
  | { readonly kind: 'class'; readonly negated: boolean; readonly ranges: ReadonlyArray<readonly [number, number]>; readonly singles: ReadonlySet<string> };

interface GitIgnoreRule {
  readonly baseDirRel: string;
  readonly negated: boolean;
  readonly dirOnly: boolean;
  readonly tokens: readonly GlobToken[];
}

/** Convert OS-specific path separators to POSIX forward slashes. */
export function toPosixPath(inputPath: string): string {
  return inputPath.split(path.sep).join('/');
}

/**
 * Returns true if the filename is a `.env`, `.env.*`, `.env_*`, or `*.env` file
 * (including `.env.local`, `.env.production.local`, `.env_local`, `prod.env`, `.env.example`, etc.).
 */
export function isDotEnvFileName(fileName: string): boolean {
  const lower = fileName.toLowerCase();
  return (
    lower === '.env' ||
    lower.startsWith('.env.') ||
    lower.startsWith('.env_') ||
    (lower.endsWith('.env') && lower.length > 4)
  );
}

/** Returns true for sample/template env files meant to be committed to Git. */
export function isEnvTemplateFileName(fileName: string): boolean {
  const lower = fileName.toLowerCase();
  return (
    isDotEnvFileName(lower) &&
    /(?:\.(?:example|sample|template|defaults|schema|dist)|_(?:example|sample|template|defaults|schema|dist))$/i.test(
      lower
    )
  );
}

/** Returns true for real `.env` files that typically hold runtime configuration/secrets. */
export function isActiveEnvFileName(fileName: string): boolean {
  return isDotEnvFileName(fileName) && !isEnvTemplateFileName(fileName);
}

function isLockfile(fileName: string): boolean {
  return SKIPPED_LOCKFILES_LOWER.has(fileName.toLowerCase());
}

/** Parse a gitignore character class interior into a non-backtracking matcher spec. */
function parseCharClassToken(inner: string): GlobToken {
  if (inner.length === 0) {
    return { kind: 'char', value: '[' };
  }
  let idx = 0;
  let negated = false;
  if (inner[0] === '!' || inner[0] === '^') {
    negated = true;
    idx = 1;
  }
  const ranges: Array<readonly [number, number]> = [];
  const singles = new Set<string>();
  const readChar = (): string | null => {
    if (idx >= inner.length) {
      return null;
    }
    if (inner[idx] === '\\' && idx + 1 < inner.length) {
      const ch = inner[idx + 1];
      idx += 2;
      return ch;
    }
    const ch = inner[idx];
    idx += 1;
    return ch;
  };
  while (idx < inner.length) {
    const ch = readChar();
    if (ch === null) {
      break;
    }
    if (idx + 1 < inner.length && inner[idx] === '-') {
      idx += 1;
      const endCh = readChar();
      if (endCh !== null) {
        const lo = ch.charCodeAt(0);
        const hi = endCh.charCodeAt(0);
        if (lo <= hi) {
          ranges.push([lo, hi]);
        } else {
          ranges.push([hi, lo]);
        }
        continue;
      }
      singles.add('-');
    }
    if (ch !== '/') {
      singles.add(ch);
    }
  }
  return { kind: 'class', negated, ranges, singles };
}

function matchesCharClass(token: Extract<GlobToken, { kind: 'class' }>, ch: string): boolean {
  // Never match '/' inside gitignore character classes
  if (ch === '/') {
    return false;
  }
  const code = ch.charCodeAt(0);
  let hit = token.singles.has(ch);
  if (!hit) {
    for (let i = 0; i < token.ranges.length; i++) {
      const [lo, hi] = token.ranges[i];
      if (code >= lo && code <= hi) {
        hit = true;
        break;
      }
    }
  }
  return token.negated ? !hit : hit;
}

/**
 * Compile a gitignore glob body into non-backtracking tokens matched via O(m * n) DP.
 * Collapses adjacent `*` wildcards and supports `*`, `**`, `?`, and `[...]` classes.
 */
function tokenizeGlobBody(pattern: string, anchored: boolean): GlobToken[] {
  const tokens: GlobToken[] = [];
  if (!anchored) {
    tokens.push({ kind: 'globstarSlash' });
  }

  let i = 0;
  while (i < pattern.length) {
    const ch = pattern[i];

    // Escaped character
    if (ch === '\\' && i + 1 < pattern.length) {
      tokens.push({ kind: 'char', value: pattern[i + 1] });
      i += 2;
      continue;
    }

    // Handle double-star globstars
    if (ch === '*' && pattern[i + 1] === '*') {
      const prevIsStartOrSlash = i === 0 || pattern[i - 1] === '/';
      const nextIdx = i + 2;
      const nextIsEndOrSlash = nextIdx === pattern.length || pattern[nextIdx] === '/';

      if (prevIsStartOrSlash && nextIsEndOrSlash) {
        if (i === 0 && nextIdx === pattern.length) {
          tokens.push({ kind: 'globstar' });
          i += 2;
          continue;
        }
        if (i === 0 && pattern[nextIdx] === '/') {
          tokens.push({ kind: 'globstarSlash' });
          i += 3;
          while (pattern.slice(i, i + 3) === '**/') {
            i += 3;
          }
          continue;
        }
        if (i > 0 && pattern[i - 1] === '/' && nextIdx === pattern.length) {
          tokens.push({ kind: 'globstar' });
          i += 2;
          continue;
        }
      }

      // Any other '**' inside a path segment behaves like collapsed '*'
      if (tokens[tokens.length - 1]?.kind !== 'star') {
        tokens.push({ kind: 'star' });
      }
      i += 2;
      continue;
    }

    // Lookahead for '/**/' or trailing '/**'
    if (ch === '/' && pattern.slice(i, i + 4) === '/**/') {
      tokens.push({ kind: 'slashGlobstarSlash' });
      i += 4;
      while (pattern.slice(i, i + 3) === '**/') {
        i += 3;
      }
      continue;
    }

    if (ch === '/' && i + 3 === pattern.length && pattern.slice(i) === '/**') {
      tokens.push({ kind: 'slashGlobstar' });
      i += 3;
      continue;
    }

    if (ch === '*') {
      if (tokens[tokens.length - 1]?.kind !== 'star') {
        tokens.push({ kind: 'star' });
      }
      i += 1;
      continue;
    }

    if (ch === '?') {
      tokens.push({ kind: 'qmark' });
      i += 1;
      continue;
    }

    if (ch === '[') {
      const closingIdx = findClosingBracket(pattern, i + 1);
      if (closingIdx !== -1) {
        const inner = pattern.slice(i + 1, closingIdx);
        tokens.push(parseCharClassToken(inner));
        i = closingIdx + 1;
        continue;
      }
      tokens.push({ kind: 'char', value: '[' });
      i += 1;
      continue;
    }

    tokens.push({ kind: 'char', value: ch });
    i += 1;
  }

  return tokens;
}

/**
 * Deterministic, zero-backtracking O(m * n) DP glob matcher (ReDoS-proof).
 */
function matchGlobTokens(tokens: readonly GlobToken[], target: string): boolean {
  const tLen = target.length;
  let prev = new Uint8Array(tLen + 1);
  let curr = new Uint8Array(tLen + 1);
  prev[0] = 1;

  for (let ti = 0; ti < tokens.length; ti++) {
    const tok = tokens[ti];
    curr.fill(0);

    switch (tok.kind) {
      case 'char':
        for (let j = 1; j <= tLen; j++) {
          if (prev[j - 1] && target[j - 1] === tok.value) {
            curr[j] = 1;
          }
        }
        break;
      case 'qmark':
        for (let j = 1; j <= tLen; j++) {
          if (prev[j - 1] && target[j - 1] !== '/') {
            curr[j] = 1;
          }
        }
        break;
      case 'class':
        for (let j = 1; j <= tLen; j++) {
          if (prev[j - 1] && matchesCharClass(tok, target[j - 1])) {
            curr[j] = 1;
          }
        }
        break;
      case 'star': {
        let active = false;
        for (let j = 0; j <= tLen; j++) {
          if (prev[j]) {
            active = true;
          } else if (j > 0 && target[j - 1] === '/') {
            active = false;
          }
          if (active) {
            curr[j] = 1;
          }
        }
        break;
      }
      case 'globstar': {
        let seen = false;
        for (let j = 0; j <= tLen; j++) {
          if (prev[j]) {
            seen = true;
          }
          if (seen) {
            curr[j] = 1;
          }
        }
        break;
      }
      case 'globstarSlash': {
        let seen = false;
        for (let j = 0; j <= tLen; j++) {
          if (prev[j]) {
            seen = true;
          }
          if (prev[j] || (seen && j > 0 && target[j - 1] === '/')) {
            curr[j] = 1;
          }
        }
        break;
      }
      case 'slashGlobstarSlash': {
        let sawStartSlash = false;
        for (let j = 1; j <= tLen; j++) {
          if (target[j - 1] === '/') {
            if (sawStartSlash || prev[j - 1]) {
              curr[j] = 1;
            }
            if (prev[j - 1]) {
              sawStartSlash = true;
            }
          }
        }
        break;
      }
      case 'slashGlobstar': {
        let seen = false;
        for (let j = 1; j <= tLen; j++) {
          if (prev[j - 1] && target[j - 1] === '/') {
            seen = true;
          }
          if (seen) {
            curr[j] = 1;
          }
        }
        break;
      }
    }

    const swap = prev;
    prev = curr;
    curr = swap;
  }

  return prev[tLen] === 1;
}

function findClosingBracket(pattern: string, startIdx: number): number {
  let i = startIdx;
  if (i < pattern.length && (pattern[i] === '!' || pattern[i] === '^')) {
    i++;
  }
  if (i < pattern.length && pattern[i] === ']') {
    i++;
  }
  while (i < pattern.length) {
    if (pattern[i] === '\\' && i + 1 < pattern.length) {
      i += 2;
      continue;
    }
    if (pattern[i] === ']') {
      return i;
    }
    i++;
  }
  return -1;
}

/** Strip unescaped trailing spaces in a .gitignore pattern line. */
function stripUnescapedTrailingSpaces(line: string): string {
  let end = line.length;
  while (end > 0 && line[end - 1] === ' ') {
    let backslashCount = 0;
    let idx = end - 2;
    while (idx >= 0 && line[idx] === '\\') {
      backslashCount++;
      idx--;
    }
    if (backslashCount % 2 === 1) {
      break;
    }
    end--;
  }
  return line.slice(0, end);
}

/** Parse a `.gitignore` file's contents scoped to `baseDirRel` ('' for workspace root). */
export function parseGitIgnoreRules(content: string, baseDirRel = ''): GitIgnoreRule[] {
  const rules: GitIgnoreRule[] = [];
  const normalizedBase = baseDirRel.replace(/^\/+|\/+$/g, '');
  const lines = content.split(/\r?\n/);

  for (const rawLine of lines) {
    const lineWithoutCr = rawLine.endsWith('\r') ? rawLine.slice(0, -1) : rawLine;
    const trimmed = stripUnescapedTrailingSpaces(lineWithoutCr);

    if (trimmed.length === 0) {
      continue;
    }

    // Comments start with unescaped '#'
    if (trimmed.startsWith('#')) {
      continue;
    }

    let pattern = trimmed;
    let negated = false;

    if (pattern.startsWith('!')) {
      negated = true;
      pattern = pattern.slice(1);
    }

    if (pattern.length === 0) {
      continue;
    }

    // Trailing unescaped '/' means directory-only match
    let dirOnly = false;
    while (pattern.endsWith('/') && !pattern.endsWith('\\/')) {
      dirOnly = true;
      pattern = pattern.slice(0, -1);
    }

    if (pattern.length === 0) {
      continue;
    }

    // Leading '/' anchors the rule to baseDirRel; any internal '/' also anchors it.
    let anchored = false;
    if (pattern.startsWith('/')) {
      anchored = true;
      pattern = pattern.slice(1);
    } else if (pattern.includes('/')) {
      anchored = true;
    }

    if (pattern.length === 0) {
      continue;
    }

    rules.push({
      baseDirRel: normalizedBase,
      negated,
      dirOnly,
      tokens: tokenizeGlobBody(pattern, anchored),
    });
  }

  return rules;
}

/**
 * Zero-dependency `.gitignore` matcher supporting root and nested `.gitignore` files.
 */
export class GitIgnoreMatcher {
  private readonly rules: GitIgnoreRule[];

  constructor(initialRules: readonly GitIgnoreRule[] = []) {
    this.rules = [...initialRules];
  }

  /** Create a child matcher extending this matcher with rules from a nested `.gitignore`. */
  extend(content: string, baseDirRel: string): GitIgnoreMatcher {
    const nextRules = parseGitIgnoreRules(content, baseDirRel);
    if (nextRules.length === 0) {
      return this;
    }
    return new GitIgnoreMatcher([...this.rules, ...nextRules]);
  }

  /**
   * Evaluate whether `relPathFromRoot` (POSIX relative path) is ignored,
   * checking ancestor directories first (mirroring `git check-ignore`).
   */
  isIgnored(relPathFromRoot: string, isDirectory: boolean): boolean {
    if (this.rules.length === 0) {
      return false;
    }

    const cleanPath = relPathFromRoot.replace(/^\/+|\/+$/g, '');
    if (!cleanPath) {
      return false;
    }

    const segments = cleanPath.split('/');
    let prefix = '';

    for (let idx = 0; idx < segments.length; idx++) {
      prefix = idx === 0 ? segments[0] : `${prefix}/${segments[idx]}`;
      const prefixIsDir = idx < segments.length - 1 ? true : isDirectory;
      if (this.matchesExactTarget(prefix, prefixIsDir)) {
        return true;
      }
    }

    return false;
  }

  private matchesExactTarget(targetRelPath: string, isDirectory: boolean): boolean {
    let ignored = false;

    for (const rule of this.rules) {
      if (rule.dirOnly && !isDirectory) {
        continue;
      }

      let relToBase: string;
      if (rule.baseDirRel === '') {
        relToBase = targetRelPath;
      } else if (targetRelPath.startsWith(`${rule.baseDirRel}/`)) {
        relToBase = targetRelPath.slice(rule.baseDirRel.length + 1);
      } else {
        continue;
      }

      if (matchGlobTokens(rule.tokens, relToBase)) {
        ignored = !rule.negated;
      }
    }

    return ignored;
  }
}

async function loadPackageJsonMetadata(
  workspaceRoot: string
): Promise<{
  packageJson?: WorkspacePackageJson;
  packageDependencies: ReadonlySet<string>;
}> {
  const pkgPath = path.join(workspaceRoot, 'package.json');
  const deps = new Set<string>();

  try {
    const stat = await fs.stat(pkgPath);
    if (!stat.isFile() || stat.size > MAX_FILE_SIZE_BYTES) {
      return { packageDependencies: deps };
    }
    const raw = await fs.readFile(pkgPath, 'utf8');
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { packageDependencies: deps };
    }

    const record = parsed as Record<string, unknown>;
    const dependencies = extractStringMap(record.dependencies);
    const devDependencies = extractStringMap(record.devDependencies);

    if (dependencies) {
      for (const name of Object.keys(dependencies)) {
        deps.add(name);
      }
    }
    if (devDependencies) {
      for (const name of Object.keys(devDependencies)) {
        deps.add(name);
      }
    }

    return {
      packageJson: {
        name: typeof record.name === 'string' ? record.name : undefined,
        dependencies,
        devDependencies,
      },
      packageDependencies: deps,
    };
  } catch {
    return { packageDependencies: deps };
  }
}

function extractStringMap(value: unknown): Record<string, string> | undefined {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    return undefined;
  }
  const result: Record<string, string> = {};
  for (const [key, val] of Object.entries(value as Record<string, unknown>)) {
    if (typeof val === 'string') {
      result[key] = val;
    }
  }
  return result;
}

function isBinaryBuffer(buf: Buffer): boolean {
  const len = Math.min(buf.length, BINARY_CHECK_BYTES);
  return buf.subarray(0, len).includes(0);
}

function createWalkedFile(params: {
  absolutePath: string;
  relativePath: string;
  fileName: string;
  sizeBytes: number;
  content: string;
  isGitIgnored: boolean;
}): WalkedFile {
  const extension = path.extname(params.fileName).toLowerCase();
  return {
    absolutePath: params.absolutePath,
    relativePath: params.relativePath,
    fileName: params.fileName,
    extension,
    content: params.content,
    lines: params.content.split(/\r?\n/),
    sizeBytes: params.sizeBytes,
    isEnvFile: isActiveEnvFileName(params.fileName),
    isGitIgnored: params.isGitIgnored,
  };
}

async function runWithConcurrency<T>(
  items: readonly T[],
  limit: number,
  worker: (item: T) => Promise<void>
): Promise<void> {
  if (items.length === 0) {
    return;
  }
  let nextIndex = 0;
  const workerCount = Math.min(limit, items.length);
  const runners: Promise<void>[] = [];

  for (let i = 0; i < workerCount; i++) {
    runners.push(
      (async () => {
        while (nextIndex < items.length) {
          const currentIndex = nextIndex++;
          await worker(items[currentIndex]);
        }
      })()
    );
  }

  await Promise.all(runners);
}

/**
 * Walk a workspace directory asynchronously, skipping vendor/build dirs, lockfiles,
 * binaries, files > 500KB, and `.gitignore` entries — while ALWAYS inspecting `.env*`
 * files and annotating `isEnvFile` and `isGitIgnored`.
 */
export async function walkWorkspace(
  workspaceRoot: string,
  options: WalkOptions = {}
): Promise<WalkWorkspaceResult> {
  const resolvedRoot = path.resolve(workspaceRoot);
  const maxFileSizeBytes = options.maxFileSizeBytes ?? MAX_FILE_SIZE_BYTES;
  const skippedDirs = new Set(SKIPPED_DIRECTORIES);
  if (options.extraIgnoreDirs) {
    for (const dir of options.extraIgnoreDirs) {
      skippedDirs.add(dir);
    }
  }

  const [{ packageJson, packageDependencies }] = await Promise.all([
    loadPackageJsonMetadata(resolvedRoot),
  ]);

  const gitignorePaths: string[] = [];
  const files: WalkedFile[] = [];
  let filesSkipped = 0;
  const skipReasons: Partial<Record<SkippedFileReason, number>> = {};
  const recordSkip = (reason: SkippedFileReason): void => {
    filesSkipped++;
    skipReasons[reason] = (skipReasons[reason] ?? 0) + 1;
  };

  interface PendingFile {
    readonly absolutePath: string;
    readonly relativePath: string;
    readonly fileName: string;
    readonly isGitIgnored: boolean;
  }

  const pendingFiles: PendingFile[] = [];

  async function walkDir(
    dirAbsPath: string,
    dirRelPath: string,
    parentMatcher: GitIgnoreMatcher,
    parentShipsafeMatcher: GitIgnoreMatcher
  ): Promise<void> {
    let entries;
    try {
      entries = await fs.readdir(dirAbsPath, { withFileTypes: true });
    } catch {
      return;
    }

    let matcher = parentMatcher;
    let shipsafeMatcher = parentShipsafeMatcher;
    const hasLocalGitignore = entries.some(
      (entry) => entry.name === '.gitignore' && entry.isFile()
    );
    const hasLocalShipsafeIgnore = entries.some(
      (entry) => entry.name === '.shipsafeignore' && entry.isFile()
    );

    if (hasLocalGitignore) {
      const gitignoreAbsPath = path.join(dirAbsPath, '.gitignore');
      const gitignoreRelPath = dirRelPath ? `${dirRelPath}/.gitignore` : '.gitignore';
      try {
        const stat = await fs.stat(gitignoreAbsPath);
        if (stat.size <= maxFileSizeBytes) {
          const content = await fs.readFile(gitignoreAbsPath, 'utf8');
          matcher = parentMatcher.extend(content, dirRelPath);
          gitignorePaths.push(gitignoreRelPath);
        }
      } catch {
        // Ignore unreadable .gitignore
      }
    }

    if (hasLocalShipsafeIgnore) {
      const ssIgnoreAbsPath = path.join(dirAbsPath, '.shipsafeignore');
      try {
        const stat = await fs.stat(ssIgnoreAbsPath);
        if (stat.size <= maxFileSizeBytes) {
          const content = await fs.readFile(ssIgnoreAbsPath, 'utf8');
          shipsafeMatcher = parentShipsafeMatcher.extend(content, dirRelPath);
        }
      } catch {
        // Ignore unreadable .shipsafeignore
      }
    }

    const subdirs: Array<{ abs: string; rel: string }> = [];

    for (const entry of entries) {
      const name = entry.name;
      const entryAbs = path.join(dirAbsPath, name);
      const entryRel = dirRelPath ? `${dirRelPath}/${name}` : name;

      if (entry.isSymbolicLink()) {
        recordSkip('not-a-file');
        continue;
      }

      if (entry.isDirectory()) {
        if (skippedDirs.has(name)) {
          recordSkip('ignored-dir');
          continue;
        }
        if (shipsafeMatcher.isIgnored(entryRel, true)) {
          recordSkip('shipsafeignore');
          continue;
        }
        if (matcher.isIgnored(entryRel, true)) {
          recordSkip('gitignored');
          continue;
        }
        subdirs.push({ abs: entryAbs, rel: entryRel });
        continue;
      }

      if (!entry.isFile()) {
        continue;
      }

      if (shipsafeMatcher.isIgnored(entryRel, false)) {
        recordSkip('shipsafeignore');
        continue;
      }

      if (isLockfile(name)) {
        recordSkip('lockfile');
        continue;
      }

      const ext = path.extname(name).toLowerCase();
      if (BINARY_EXTENSIONS.has(ext)) {
        recordSkip('binary');
        continue;
      }

      const isDotEnv = isDotEnvFileName(name);
      const isGitIgnored = matcher.isIgnored(entryRel, false);

      // CRITICAL: Respect .gitignore, EXCEPT always inspect .env* files
      if (isGitIgnored && !isDotEnv) {
        recordSkip('gitignored');
        continue;
      }

      pendingFiles.push({
        absolutePath: entryAbs,
        relativePath: entryRel,
        fileName: name,
        isGitIgnored,
      });
    }

    if (subdirs.length > 0) {
      await runWithConcurrency(subdirs, 8, async (sub) => {
        await walkDir(sub.abs, sub.rel, matcher, shipsafeMatcher);
      });
    }
  }

  const rootShipsafeMatcher =
    options.extraIgnoreGlobs && options.extraIgnoreGlobs.length > 0
      ? new GitIgnoreMatcher(parseGitIgnoreRules(options.extraIgnoreGlobs.join('\n'), ''))
      : new GitIgnoreMatcher();

  await walkDir(resolvedRoot, '', new GitIgnoreMatcher(), rootShipsafeMatcher);

  await runWithConcurrency(pendingFiles, 32, async (candidate) => {
    try {
      const stat = await fs.stat(candidate.absolutePath);
      if (!stat.isFile()) {
        recordSkip('not-a-file');
        return;
      }
      if (stat.size > maxFileSizeBytes) {
        recordSkip('too-large');
        return;
      }

      const buf = await fs.readFile(candidate.absolutePath);
      if (isBinaryBuffer(buf)) {
        recordSkip('binary');
        return;
      }

      files.push(
        createWalkedFile({
          absolutePath: candidate.absolutePath,
          relativePath: candidate.relativePath,
          fileName: candidate.fileName,
          sizeBytes: stat.size,
          content: buf.toString('utf8'),
          isGitIgnored: candidate.isGitIgnored,
        })
      );
    } catch {
      recordSkip('not-found');
    }
  });

  files.sort((a, b) => (a.relativePath < b.relativePath ? -1 : a.relativePath > b.relativePath ? 1 : 0));
  gitignorePaths.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

  const workspace: WorkspaceContext = {
    rootPath: resolvedRoot,
    hasGitignore: gitignorePaths.length > 0,
    hasRootGitignore: gitignorePaths.includes('.gitignore'),
    gitignorePaths,
    packageDependencies,
    packageJson,
  };

  return {
    files,
    workspace,
    filesSkipped,
    skipReasons,
  };
}

/**
 * Infer the nearest workspace root containing `.git`, `.gitignore`, or `package.json`,
 * falling back to the file's parent directory.
 */
export async function inferWorkspaceRoot(filePath: string): Promise<string> {
  const startDir = path.dirname(path.resolve(filePath));
  let currentDir = startDir;

  while (true) {
    const markers = ['.git', '.gitignore', 'package.json'];
    for (const marker of markers) {
      try {
        await fs.access(path.join(currentDir, marker));
        return currentDir;
      } catch {
        // Marker not present at this level
      }
    }

    const parent = path.dirname(currentDir);
    if (parent === currentDir) {
      return startDir;
    }
    currentDir = parent;
  }
}

async function isRealPathWithinRoot(
  targetPath: string,
  realRootPath: string
): Promise<boolean> {
  try {
    const realTarget = await fs.realpath(targetPath);
    const normTarget = process.platform === 'win32' ? realTarget.toLowerCase() : realTarget;
    const normRoot = process.platform === 'win32' ? realRootPath.toLowerCase() : realRootPath;
    if (normTarget === normRoot) {
      return false;
    }
    const rootWithSep = normRoot.endsWith(path.sep) ? normRoot : `${normRoot}${path.sep}`;
    return normTarget.startsWith(rootWithSep);
  } catch {
    return false;
  }
}

async function loadIgnoreChainForFile(
  workspaceRoot: string,
  relativeDirPosix: string,
  maxFileSizeBytes: number,
  extraIgnoreGlobs?: readonly string[]
): Promise<{
  matcher: GitIgnoreMatcher;
  shipsafeMatcher: GitIgnoreMatcher;
  gitignorePaths: string[];
}> {
  let matcher = new GitIgnoreMatcher();
  let shipsafeMatcher =
    extraIgnoreGlobs && extraIgnoreGlobs.length > 0
      ? new GitIgnoreMatcher(parseGitIgnoreRules(extraIgnoreGlobs.join('\n'), ''))
      : new GitIgnoreMatcher();
  const gitignorePaths: string[] = [];

  let realRoot: string;
  try {
    realRoot = await fs.realpath(workspaceRoot);
  } catch {
    return { matcher, shipsafeMatcher, gitignorePaths };
  }

  const dirSegments = relativeDirPosix && relativeDirPosix !== '.'
    ? relativeDirPosix.split('/').filter(Boolean)
    : [];

  const dirsToCheck: Array<{ abs: string; rel: string }> = [{ abs: workspaceRoot, rel: '' }];
  let currentRel = '';
  let currentAbs = workspaceRoot;

  for (const segment of dirSegments) {
    currentRel = currentRel ? `${currentRel}/${segment}` : segment;
    currentAbs = path.join(currentAbs, segment);
    dirsToCheck.push({ abs: currentAbs, rel: currentRel });
  }

  for (const dir of dirsToCheck) {
    const gitignoreAbs = path.join(dir.abs, '.gitignore');
    try {
      const stat = await fs.lstat(gitignoreAbs);
      if (
        !stat.isSymbolicLink() &&
        stat.isFile() &&
        stat.size <= maxFileSizeBytes &&
        (await isRealPathWithinRoot(gitignoreAbs, realRoot))
      ) {
        const content = await fs.readFile(gitignoreAbs, 'utf8');
        matcher = matcher.extend(content, dir.rel);
        gitignorePaths.push(dir.rel ? `${dir.rel}/.gitignore` : '.gitignore');
      }
    } catch {
      // No .gitignore at this directory level
    }

    const ssIgnoreAbs = path.join(dir.abs, '.shipsafeignore');
    try {
      const stat = await fs.lstat(ssIgnoreAbs);
      if (
        !stat.isSymbolicLink() &&
        stat.isFile() &&
        stat.size <= maxFileSizeBytes &&
        (await isRealPathWithinRoot(ssIgnoreAbs, realRoot))
      ) {
        const content = await fs.readFile(ssIgnoreAbs, 'utf8');
        shipsafeMatcher = shipsafeMatcher.extend(content, dir.rel);
      }
    } catch {
      // No .shipsafeignore at this directory level
    }
  }

  return { matcher, shipsafeMatcher, gitignorePaths };
}

/**
 * Inspect a single file with full workspace `.gitignore` and `package.json` context.
 */
export async function readSingleFile(
  filePath: string,
  workspaceRoot?: string,
  options: WalkOptions = {}
): Promise<ReadSingleFileResult> {
  const resolvedFile = path.resolve(filePath);
  const resolvedRoot = workspaceRoot
    ? path.resolve(workspaceRoot)
    : await inferWorkspaceRoot(resolvedFile);

  const maxFileSizeBytes = options.maxFileSizeBytes ?? MAX_FILE_SIZE_BYTES;
  const skippedDirs = new Set(SKIPPED_DIRECTORIES);
  if (options.extraIgnoreDirs) {
    for (const dir of options.extraIgnoreDirs) {
      skippedDirs.add(dir);
    }
  }

  const rawRel = path.relative(resolvedRoot, resolvedFile);
  const isInsideWorkspace =
    rawRel !== '' && !rawRel.startsWith('..') && !path.isAbsolute(rawRel);
  const fileName = path.basename(resolvedFile);
  const relativePath = isInsideWorkspace ? toPosixPath(rawRel) : fileName;
  const relDirPosix = isInsideWorkspace ? toPosixPath(path.dirname(rawRel)) : '';

  const [{ packageJson, packageDependencies }, gitIgnoreInfo] = await Promise.all([
    loadPackageJsonMetadata(resolvedRoot),
    isInsideWorkspace
      ? loadIgnoreChainForFile(resolvedRoot, relDirPosix, maxFileSizeBytes, options.extraIgnoreGlobs)
      : loadIgnoreChainForFile(resolvedRoot, '', maxFileSizeBytes, options.extraIgnoreGlobs),
  ]);

  const workspace: WorkspaceContext = {
    rootPath: resolvedRoot,
    hasGitignore: gitIgnoreInfo.gitignorePaths.length > 0,
    hasRootGitignore: gitIgnoreInfo.gitignorePaths.includes('.gitignore'),
    gitignorePaths: gitIgnoreInfo.gitignorePaths,
    packageDependencies,
    packageJson,
  };

  // Check if any parent directory inside workspace is in SKIPPED_DIRECTORIES
  if (isInsideWorkspace) {
    const pathSegments = relativePath.split('/');
    for (let i = 0; i < pathSegments.length - 1; i++) {
      if (skippedDirs.has(pathSegments[i])) {
        return { file: null, workspace, skippedReason: 'ignored-dir' };
      }
    }
    if (gitIgnoreInfo.shipsafeMatcher.isIgnored(relativePath, false)) {
      return { file: null, workspace, skippedReason: 'shipsafeignore' };
    }
  }

  if (isLockfile(fileName)) {
    return { file: null, workspace, skippedReason: 'lockfile' };
  }

  const ext = path.extname(fileName).toLowerCase();
  if (BINARY_EXTENSIONS.has(ext)) {
    return { file: null, workspace, skippedReason: 'binary' };
  }

  const isDotEnv = isDotEnvFileName(fileName);
  const isGitIgnored = isInsideWorkspace
    ? gitIgnoreInfo.matcher.isIgnored(relativePath, false)
    : false;

  if (isGitIgnored && !isDotEnv) {
    return { file: null, workspace, skippedReason: 'gitignored' };
  }

  let stat;
  try {
    stat = await fs.lstat(resolvedFile);
  } catch {
    return { file: null, workspace, skippedReason: 'not-found' };
  }

  if (stat.isSymbolicLink() || !stat.isFile()) {
    return { file: null, workspace, skippedReason: 'not-a-file' };
  }

  // Enforce realpath workspace containment (blocks parent-directory symlinks escaping root)
  if (isInsideWorkspace) {
    try {
      const realRoot = await fs.realpath(resolvedRoot);
      if (!(await isRealPathWithinRoot(resolvedFile, realRoot))) {
        return { file: null, workspace, skippedReason: 'not-a-file' };
      }
    } catch {
      return { file: null, workspace, skippedReason: 'not-a-file' };
    }
  }

  if (stat.size > maxFileSizeBytes) {
    return { file: null, workspace, skippedReason: 'too-large' };
  }

  try {
    const buf = await fs.readFile(resolvedFile);
    if (isBinaryBuffer(buf)) {
      return { file: null, workspace, skippedReason: 'binary' };
    }

    return {
      file: createWalkedFile({
        absolutePath: resolvedFile,
        relativePath,
        fileName,
        sizeBytes: stat.size,
        content: buf.toString('utf8'),
        isGitIgnored,
      }),
      workspace,
    };
  } catch {
    return { file: null, workspace, skippedReason: 'not-found' };
  }
}
