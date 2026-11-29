import * as fs from 'node:fs/promises';
import * as path from 'node:path';

/** Canonical start marker for the ShipSafe-managed pre-commit hook block. */
export const SHIPSAFE_HOOK_START = '# >>> SHIPSAFE-GUARD-START';

/** Canonical end marker for the ShipSafe-managed pre-commit hook block. */
export const SHIPSAFE_HOOK_END = '# <<< SHIPSAFE-GUARD-END';

/** Result returned by {@link installPreCommitHook}. */
export interface InstallPreCommitHookResult {
  readonly installed: boolean;
  readonly hookPath?: string;
  readonly mode?: 'created' | 'appended' | 'updated';
  readonly reason?: 'not-git-repo' | 'io-error';
  readonly message: string;
}

const HOOK_NODE_SCRIPT_LINES: readonly string[] = [
  "'use strict';",
  "var cp = require('node:child_process');",
  "var path = require('node:path');",
  'var MAX_BYTES = 500 * 1024;',
  'var LOCKFILES = new Set([',
  "  'package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lockb', 'bun.lock',",
  "  'composer.lock', 'gemfile.lock', 'cargo.lock', 'poetry.lock', 'pipfile.lock'",
  ']);',
  'var PLACEHOLDER_RE = /(?:your[_-]|example|changeme|change[_-]?me|placeholder|dummy|sample|fake|redacted|insert[_-]|replace[_-]|put[_-]?your|enter[_-]?your|add[_-]?your|paste[_-]?your|test[_-]?key|mock[_-]?key|not[_-]?a[_-]?secret|do[_-]?not[_-]?use|x{4,})/i;',
  'var TEMPLATE_RE = /<[A-Za-z0-9_ .-]{1,48}>|\\$\\{[^}]+\\}|\\{\\{[^}]+\\}\\}/;',
  'var REPEAT_RE = /(.)\\1{5,}/;',
  "var SAFE_HOSTS = new Set(['localhost', '127.0.0.1', '0.0.0.0', '::1', 'example.com', 'example.org', 'example.net', 'host', 'hostname', 'db', 'postgres', 'mysql', 'mongo', 'mongodb']);",
  "var DOC_PASSWORDS = new Set(['password', 'pass', 'passwd', 'secret', '1234', '12345', '123456', '12345678', 'admin', 'root', 'postgres', 'mysql', 'mongo', 'test', 'dev', 'local', 'docker', 'user']);",
  'function isPlaceholder(val) {',
  '  if (!val) return true;',
  '  return PLACEHOLDER_RE.test(val) || TEMPLATE_RE.test(val) || REPEAT_RE.test(val);',
  '}',
  'function lineAt(text, offset) {',
  '  var line = 1;',
  '  for (var i = 0; i < offset && i < text.length; i++) {',
  '    if (text.charCodeAt(i) === 10) line++;',
  '  }',
  '  return line;',
  '}',
  'function decodeJwtRole(payloadSeg) {',
  '  try {',
  "    var norm = payloadSeg.replace(/-/g, '+').replace(/_/g, '/');",
  "    var pad = (4 - (norm.length % 4)) % 4;",
  "    var json = Buffer.from(norm + '='.repeat(pad), 'base64').toString('utf8');",
  '    var parsed = JSON.parse(json);',
  "    return parsed && typeof parsed.role === 'string' ? parsed.role : null;",
  '  } catch (_err) {',
  '    return null;',
  '  }',
  '}',
  'function hasRealPemMaterial(rawBody) {',
  '  var nl = rawBody.search(/\\r?\\n/);',
  '  var sameLine = (nl === -1 ? rawBody : rawBody.slice(0, nl)).trim();',
  '  var effective = nl !== -1 && /(?:^\\/|[\\x27"\\x60])[,;)\\]}]*$/.test(sameLine) ? sameLine : rawBody;',
  "  var lines = effective.replace(/\\\\r|\\\\n/g, '\\n').split(/\\r?\\n/).map(function (l) { return l.trim(); }).filter(function (l) {",
  '    return l.length > 0 && !/^(?:Proc-Type|DEK-Info|Version|Comment)\\s*:/i.test(l);',
  '  });',
  "  var compact = lines.join('');",
  '  if (compact.length < 16 || isPlaceholder(compact)) return false;',
  '  var b64 = lines.map(function (l) { return l.replace(/[\\x27"\\x60]?[;,]?$/, ""); }).filter(function (l) {',
  '    return /^[A-Za-z0-9+\\/]{16,}={0,2}$/.test(l);',
  '  });',
  '  if (b64.length === 0) return false;',
  "  return new Set(b64.join('')).size >= 6;",
  '}',
  'var rawList;',
  'try {',
  "  rawList = cp.execFileSync('git', ['diff', '--cached', '--name-only', '--diff-filter=ACM', '-z'], { encoding: 'buffer' });",
  '} catch (err) {',
  "  process.stderr.write('[ShipSafe] Failed to inspect staged files: ' + (err && err.message ? err.message : String(err)) + '\\n');",
  '  process.exit(1);',
  '}',
  "var stagedFiles = rawList.toString('utf8').split('\\0').filter(Boolean);",
  'if (stagedFiles.length === 0) process.exit(0);',
  'var rules = [',
  "  { id: 'SS-SEC-001', label: 'OpenAI API key', re: /(?<![A-Za-z0-9_-])(sk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_-]{12,}|(?!ant-|proj-|svcacct-|admin-|or-)[A-Za-z0-9]{20,}))(?![A-Za-z0-9_-])/g, redact: function (m) { return (m.indexOf('sk-proj-') === 0 ? 'sk-proj-' : 'sk-') + '***REDACTED***'; } },",
  "  { id: 'SS-SEC-002', label: 'Anthropic API key', re: /(?<![A-Za-z0-9_-])(sk-ant-(?:api\\d{2}-)?[A-Za-z0-9_-]{12,})(?![A-Za-z0-9_-])/g, redact: function () { return 'sk-ant-***REDACTED***'; } },",
  "  { id: 'SS-SEC-003', label: 'Stripe live key', re: /(?<![A-Za-z0-9_])((?:sk|rk)_live_[A-Za-z0-9]{12,})(?![A-Za-z0-9_])/g, redact: function (m) { return m.slice(0, 8) + '***REDACTED***'; } },",
  "  { id: 'SS-SEC-004', label: 'AWS access key', re: /(?<![A-Za-z0-9_])(AKIA[0-9A-Z]{16})(?![A-Za-z0-9_])/g, redact: function () { return 'AKIA***REDACTED***'; } },",
  "  { id: 'SS-SEC-007', label: 'GitHub token', re: /(?<![A-Za-z0-9_-])(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})(?![A-Za-z0-9_-])/g, redact: function (m) { return (m.indexOf('github_pat_') === 0 ? 'github_pat_' : m.slice(0, 4)) + '***REDACTED***'; } },",
  "  { id: 'SS-SEC-005', label: 'Supabase secret key', re: /(?<![A-Za-z0-9_-])((?:sb_secret_|sbp_)[A-Za-z0-9_-]{16,})(?![A-Za-z0-9_-])/g, redact: function (m) { return (m.indexOf('sb_secret_') === 0 ? 'sb_secret_' : 'sbp_') + '***REDACTED***'; } }",
  '];',
  'var jwtRe = /(?<![A-Za-z0-9_-])((eyJ[A-Za-z0-9_-]{6,})\\.(eyJ[A-Za-z0-9_-]{6,})\\.([A-Za-z0-9_-]{6,}))(?![A-Za-z0-9_-])/g;',
  'var pemRe = /-----BEGIN ((?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY)-----/g;',
  'var dbRe = /((?:postgres(?:ql)?|mysql|mongodb(?:\\+srv)?):\\/\\/([^:\\s\\/\\x27"\\x60<>]+):([^\\s\\/\\x27"\\x60]+)@([^@\\s\\x27"\\x60<>\\)\\],;]+))/gi;',
  'var violations = [];',
  'for (var f = 0; f < stagedFiles.length; f++) {',
  '  var file = stagedFiles[f];',
  "  var posixFile = file.replace(/\\\\/g, '/');",
  '  var base = path.posix.basename(posixFile);',
  "  var isEnv = base === '.env' || base.indexOf('.env.') === 0;",
  '  var isEnvTemplate = isEnv && /\\.(?:example|sample|template|defaults|schema)$/i.test(base);',
  '  if (isEnv && !isEnvTemplate) {',
  "    violations.push({ rule: 'SS-CFG-001', file: file, line: 1, label: 'Staged active environment file', preview: base });",
  '    continue;',
  '  }',
  '  if (LOCKFILES.has(base.toLowerCase())) continue;',
  '  var buf;',
  '  try {',
  "    buf = cp.execFileSync('git', ['show', ':' + file], { maxBuffer: MAX_BYTES + 16384 });",
  '  } catch (_err) {',
  '    continue;',
  '  }',
  '  if (!buf || buf.length > MAX_BYTES || buf.includes(0)) continue;',
  "  var text = buf.toString('utf8');",
  '  for (var r = 0; r < rules.length; r++) {',
  '    var rule = rules[r];',
  '    rule.re.lastIndex = 0;',
  '    var m;',
  '    while ((m = rule.re.exec(text)) !== null) {',
  '      var token = m[1] || m[0];',
  '      if (!isPlaceholder(token)) {',
  '        violations.push({ rule: rule.id, file: file, line: lineAt(text, m.index), label: rule.label, preview: rule.redact(token) });',
  '      }',
  '      if (m.index === rule.re.lastIndex) rule.re.lastIndex++;',
  '    }',
  '  }',
  '  jwtRe.lastIndex = 0;',
  '  var jm;',
  '  while ((jm = jwtRe.exec(text)) !== null) {',
  "    if (decodeJwtRole(jm[3]) === 'service_role' && !isPlaceholder(jm[1])) {",
  "      violations.push({ rule: 'SS-SEC-005', file: file, line: lineAt(text, jm.index), label: 'Supabase service_role JWT', preview: 'eyJ***REDACTED_JWT***' });",
  '    }',
  '    if (jm.index === jwtRe.lastIndex) jwtRe.lastIndex++;',
  '  }',
  '  pemRe.lastIndex = 0;',
  '  var pm;',
  '  while ((pm = pemRe.exec(text)) !== null) {',
  '    var afterStart = pm.index + pm[0].length;',
  '    var endMarker = text.indexOf("-----END ", afterStart);',
  '    var sliceEnd = endMarker !== -1 && endMarker - afterStart <= 16384 ? endMarker : Math.min(text.length, afterStart + 2048);',
  '    if (hasRealPemMaterial(text.slice(afterStart, sliceEnd))) {',
  "      violations.push({ rule: 'SS-SEC-009', file: file, line: lineAt(text, pm.index), label: 'Private key block', preview: '[REDACTED_PRIVATE_KEY]' });",
  '    }',
  '    if (pm.index === pemRe.lastIndex) pemRe.lastIndex++;',
  '  }',
  '  dbRe.lastIndex = 0;',
  '  var dm;',
  '  while ((dm = dbRe.exec(text)) !== null) {',
  '    var fullUri = dm[1];',
  '    var dbUser = dm[2];',
  '    var dbPass = dm[3];',
  '    var dbHostPart = dm[4];',
  "    var hostOnly = dbHostPart.split(':')[0].toLowerCase();",
  '    var safeHostDoc = SAFE_HOSTS.has(hostOnly) && DOC_PASSWORDS.has(dbPass.toLowerCase());',
  '    if (!safeHostDoc && !isPlaceholder(dbUser) && !isPlaceholder(dbPass) && !isPlaceholder(dbHostPart)) {',
  "      var scheme = fullUri.slice(0, fullUri.indexOf('://'));",
  "      violations.push({ rule: 'SS-SEC-008', file: file, line: lineAt(text, dm.index), label: 'Database URI with embedded password', preview: scheme + '://' + dbUser + ':***REDACTED***@' + dbHostPart });",
  '    }',
  '    if (dm.index === dbRe.lastIndex) dbRe.lastIndex++;',
  '  }',
  '}',
  'if (violations.length > 0) {',
  "  process.stderr.write('\\n[ShipSafe] Commit blocked: ' + violations.length + ' critical security issue(s) detected in staged files:\\n');",
  '  for (var v = 0; v < violations.length; v++) {',
  '    var item = violations[v];',
  "    process.stderr.write('  - [' + item.rule + '] ' + item.file + ':' + item.line + ' — ' + item.label + ' (' + item.preview + ')\\n');",
  '  }',
  "  process.stderr.write('Remove secrets or add .env files to .gitignore before committing.\\n\\n');",
  '  process.exit(1);',
  '}',
  'process.exit(0);',
];

/**
 * Build the marker-delimited shell block installed into `.git/hooks/pre-commit`.
 */
export function buildPreCommitHookBlock(): string {
  return [
    SHIPSAFE_HOOK_START,
    'if command -v node >/dev/null 2>&1; then',
    "  node <<'SHIPSAFE_EOF'",
    ...HOOK_NODE_SCRIPT_LINES,
    'SHIPSAFE_EOF',
    '  shipsafe_hook_status=$?',
    '  if [ "$shipsafe_hook_status" -ne 0 ]; then',
    '    exit "$shipsafe_hook_status"',
    '  fi',
    'fi',
    SHIPSAFE_HOOK_END,
  ].join('\n');
}

async function resolveGitDir(workspaceRoot: string): Promise<string | null> {
  const dotGitPath = path.join(workspaceRoot, '.git');
  let stat;
  try {
    stat = await fs.stat(dotGitPath);
  } catch {
    return null;
  }

  if (stat.isDirectory()) {
    return dotGitPath;
  }

  if (!stat.isFile()) {
    return null;
  }

  try {
    const content = await fs.readFile(dotGitPath, 'utf8');
    const match = content.match(/^gitdir:\s*(.+)$/im);
    if (!match) {
      return null;
    }
    const rawTarget = match[1].trim();
    if (!rawTarget) {
      return null;
    }
    const resolved = path.isAbsolute(rawTarget)
      ? rawTarget
      : path.resolve(workspaceRoot, rawTarget);
    const targetStat = await fs.stat(resolved);
    return targetStat.isDirectory() ? resolved : null;
  } catch {
    return null;
  }
}

function mergeHookContent(
  existing: string | null,
  managedBlock: string
): { content: string; mode: 'created' | 'appended' | 'updated' } {
  if (existing === null) {
    return {
      content: `#!/bin/sh\n\n${managedBlock}\n`,
      mode: 'created',
    };
  }

  const startIdx = existing.indexOf(SHIPSAFE_HOOK_START);
  const endMarkerIdx =
    startIdx !== -1 ? existing.indexOf(SHIPSAFE_HOOK_END, startIdx) : -1;

  if (startIdx !== -1 && endMarkerIdx !== -1) {
    const endIdx = endMarkerIdx + SHIPSAFE_HOOK_END.length;
    const before = existing.slice(0, startIdx);
    const after = existing.slice(endIdx);
    const merged = `${before}${managedBlock}${after}`;
    return {
      content: merged.endsWith('\n') ? merged : `${merged}\n`,
      mode: 'updated',
    };
  }

  const hasShebang = existing.startsWith('#!');
  const normalizedBase = hasShebang ? existing : `#!/bin/sh\n\n${existing}`;
  const separator =
    normalizedBase.length === 0
      ? ''
      : normalizedBase.endsWith('\n\n')
        ? ''
        : normalizedBase.endsWith('\n')
          ? '\n'
          : '\n\n';

  return {
    content: `${normalizedBase}${separator}${managedBlock}\n`,
    mode: 'appended',
  };
}

/**
 * Install or idempotently update ShipSafe's local Git pre-commit guard inside
 * `.git/hooks/pre-commit`, preserving any existing user hook content.
 */
export async function installPreCommitHook(
  workspaceRoot: string
): Promise<InstallPreCommitHookResult> {
  const gitDir = await resolveGitDir(workspaceRoot);
  if (!gitDir) {
    return {
      installed: false,
      reason: 'not-git-repo',
      message: 'Workspace root is not a Git repository (.git not found).',
    };
  }

  const hooksDir = path.join(gitDir, 'hooks');
  const hookPath = path.join(hooksDir, 'pre-commit');

  try {
    await fs.mkdir(hooksDir, { recursive: true });

    let existing: string | null = null;
    try {
      existing = await fs.readFile(hookPath, 'utf8');
    } catch (err: unknown) {
      const code = (err as NodeJS.ErrnoException | undefined)?.code;
      if (code !== 'ENOENT') {
        throw err;
      }
    }

    const managedBlock = buildPreCommitHookBlock();
    const merged = mergeHookContent(existing, managedBlock);

    await fs.writeFile(hookPath, merged.content, 'utf8');
    await fs.chmod(hookPath, 0o755);

    const actionVerb =
      merged.mode === 'created'
        ? 'Installed'
        : merged.mode === 'updated'
          ? 'Updated'
          : 'Appended';

    return {
      installed: true,
      hookPath,
      mode: merged.mode,
      message: `${actionVerb} ShipSafe pre-commit security guard at ${hookPath}.`,
    };
  } catch (err: unknown) {
    const detail = err instanceof Error ? err.message : String(err);
    return {
      installed: false,
      hookPath,
      reason: 'io-error',
      message: `Failed to install pre-commit security guard: ${detail}`,
    };
  }
}
