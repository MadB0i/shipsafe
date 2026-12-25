import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import {
  ANTHROPIC_KEY_SOURCE,
  AWS_KEY_SOURCE,
  AWS_SECRET_KEY_ASSIGN_SOURCE,
  DB_URI_SCHEMES_SOURCE,
  DISCORD_WEBHOOK_SOURCE,
  GITHUB_PAT_SOURCE,
  GOOGLE_API_KEY_SOURCE,
  HUGGINGFACE_TOKEN_SOURCE,
  JWT_SOURCE,
  OPENAI_KEY_SOURCE,
  PLATFORM_TOKEN_SPECS,
  SENSITIVE_QUERY_PARAM_SOURCE,
  SLACK_TOKEN_SOURCE,
  SLACK_WEBHOOK_SOURCE,
  STRIPE_KEY_SOURCE,
  SUPABASE_OPAQUE_SOURCE,
} from '../rules/patterns';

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

interface SerializedHookRule {
  readonly id: string;
  readonly label: string;
  readonly source: string;
  readonly flags: string;
  readonly prefix: string;
}

function buildCanonicalHookRules(): SerializedHookRule[] {
  return [
    { id: 'SS-SEC-001', label: 'OpenAI API key', source: OPENAI_KEY_SOURCE, flags: 'g', prefix: 'sk-' },
    { id: 'SS-SEC-002', label: 'Anthropic API key', source: ANTHROPIC_KEY_SOURCE, flags: 'g', prefix: 'sk-ant-' },
    { id: 'SS-SEC-003', label: 'Stripe live key', source: STRIPE_KEY_SOURCE, flags: 'g', prefix: 'sk_live_' },
    { id: 'SS-SEC-004', label: 'AWS access key', source: AWS_KEY_SOURCE, flags: 'g', prefix: 'AKIA' },
    { id: 'SS-SEC-005', label: 'Supabase secret key', source: SUPABASE_OPAQUE_SOURCE, flags: 'g', prefix: 'sb_secret_' },
    { id: 'SS-SEC-006', label: 'Google / Gemini / Firebase API key', source: GOOGLE_API_KEY_SOURCE, flags: 'g', prefix: 'AIza' },
    { id: 'SS-SEC-007', label: 'GitHub token', source: GITHUB_PAT_SOURCE, flags: 'g', prefix: 'ghp_' },
    { id: 'SS-SEC-010', label: 'Slack token', source: SLACK_TOKEN_SOURCE, flags: 'g', prefix: 'xox' },
    { id: 'SS-SEC-010', label: 'Slack webhook', source: SLACK_WEBHOOK_SOURCE, flags: 'gi', prefix: 'https://hooks.slack.com/services/' },
    { id: 'SS-SEC-010', label: 'Discord webhook', source: DISCORD_WEBHOOK_SOURCE, flags: 'gi', prefix: 'https://discord.com/api/webhooks/' },
    { id: 'SS-SEC-011', label: 'Hugging Face token', source: HUGGINGFACE_TOKEN_SOURCE, flags: 'g', prefix: 'hf_' },
    { id: 'SS-SEC-012', label: 'AWS secret access key', source: AWS_SECRET_KEY_ASSIGN_SOURCE, flags: 'g', prefix: '***' },
    ...PLATFORM_TOKEN_SPECS.map((spec) => ({
      id: 'SS-SEC-013',
      label: spec.label,
      source: spec.source,
      flags: 'g',
      prefix: spec.prefix,
    })),
  ];
}

function buildHookNodeScriptLines(): string[] {
  const rulesJson = JSON.stringify(buildCanonicalHookRules());
  const jwtJson = JSON.stringify(JWT_SOURCE);
  const dbSchemesJson = JSON.stringify(DB_URI_SCHEMES_SOURCE);
  const querySecretParamsJson = JSON.stringify(SENSITIVE_QUERY_PARAM_SOURCE);

  return [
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
    `var RAW_RULES = ${rulesJson};`,
    `var jwtRe = new RegExp(${jwtJson}, 'g');`,
    `var dbSchemeRe = new RegExp('(?:^|[^A-Za-z0-9+.-])(' + ${dbSchemesJson} + ')://', 'gi');`,
    `var querySecretRe = new RegExp('([?&](?:' + ${querySecretParamsJson} + ')=)([^&#\\\\s\\x27"\\x60<>\\\\)\\\\],;]+)', 'gi');`,
    "var pemRe = /-----BEGIN ((?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY)-----/g;",
    'var rules = RAW_RULES.map(function (r) { return { id: r.id, label: r.label, re: new RegExp(r.source, r.flags), prefix: r.prefix }; });',
    'function isPlaceholder(val) {',
    '  if (!val) return true;',
    '  return PLACEHOLDER_RE.test(val) || TEMPLATE_RE.test(val) || REPEAT_RE.test(val);',
    '}',
    'function isSuppressed(lines, lineNum, ruleId) {',
    '  var isWs = function (c) { return c === " " || c === "\\t"; };',
    '  var isSpecCh = function (c) { return (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95 || c === 44 || c === 45 || c === 32 || c === 9; };',
    '  var check = function (ln, nextOnly) {',
    "    if (!ln) return false; var low = ln.toLowerCase(); var kw = 'shipsafe-ignore'; if (low.indexOf(kw) === -1) return false; var cur = 0;",
    '    while (cur < low.length) {',
    '      var idx = low.indexOf(kw, cur); if (idx === -1) break; cur = idx + kw.length;',
    '      var i = idx - 1; while (i >= 0 && isWs(ln[i])) i--; if (i < 0) continue;',
    "      var kind = ln[i] === '#' ? 'line' : (i >= 3 && ln.slice(i - 3, i + 1) === '<!--' ? '<!--' : (i >= 1 && (ln.slice(i - 1, i + 1) === '//' || ln.slice(i - 1, i + 1) === '--') ? 'line' : (i >= 1 && ln.slice(i - 1, i + 1) === '/*' ? '/*' : '')));",
    '      if (!kind) continue;',
    "      var pos = idx + kw.length; var isNext = low.indexOf('-next-line', pos) === pos; if (isNext) pos += 10; if (isNext !== nextOnly) continue;",
    "      var end = kind === '<!--' ? ln.indexOf('-->', pos) : (kind === '/*' ? ln.indexOf('*/', pos) : ln.length); if (end === -1) end = ln.length;",
    '      while (end > pos && (isWs(ln[end - 1]) || ln[end - 1] === "\\r")) end--;',
    '      if (pos >= end) return true;',
    '      if (ln[pos] !== ":" && !isWs(ln[pos])) continue; pos++; while (pos < end && isWs(ln[pos])) pos++;',
    '      var ok = true; for (var k = pos; k < end; k++) { if (!isSpecCh(ln.charCodeAt(k))) { ok = false; break; } } if (!ok) continue;',
    '      var ids = ln.slice(pos, end).match(/\\bSS-(?:SEC|CFG)-\\d{3}\\b/gi);',
    '      if (!ids || ids.some(function (t) { return t.toUpperCase() === ruleId; })) return true;',
    '    }',
    '    return false;',
    '  };',
    '  return check(lines[lineNum - 1], false) || check(lines[lineNum - 2], true);',
    '}',
    'function redactQuerySecrets(hostPart) {',
    '  var q = hostPart.indexOf("?"); if (q === -1) return hostPart;',
    '  var head = hostPart.slice(0, q); var tail = hostPart.slice(q);',
    '  var h = tail.indexOf("#"); var qs = h === -1 ? tail : tail.slice(0, h); var frag = h === -1 ? "" : tail.slice(h);',
    '  return head + qs.replace(querySecretRe, function (full, pre, val) { return val === "***REDACTED***" ? full : pre + "***REDACTED***"; }) + frag;',
    '}',
    'function redactPreview(rule, token) {',
    "  if (rule.id === 'SS-SEC-012') return '***REDACTED***';",
    "  var safePrefixes = ['sk-ant-api03-', 'sk-ant-', 'sk-svcacct-', 'sk-proj-', 'sk-admin-', 'sk-or-v1-', 'sk_live_', 'rk_live_', 'github_pat_', 'sb_secret_', 'sbp_', 'whsec_', 'vercel_', 'vca_', 'vcp_', 'xoxb-', 'xoxp-', 'xoxa-', 'xoxr-', 'xoxs-', 're_', 'r8_', 'gsk_', 'SG.', 'npm_', 'hf_', 'AIza', 'AKIA', 'sk-'];",
    '  for (var i = 0; i < safePrefixes.length; i++) {',
    '    if (token.indexOf(safePrefixes[i]) === 0) return safePrefixes[i] + "***REDACTED***";',
    '  }',
    "  if (/^gh[pousr]_/.test(token)) return token.slice(0, 4) + '***REDACTED***';",
    '  return rule.prefix + "***REDACTED***";',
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
    '    var pad = (4 - (norm.length % 4)) % 4;',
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
    'function isUriStop(ch) {',
    '  return ch === " " || ch === "\\t" || ch === "\\r" || ch === "\\n" || ch === "\\"" || ch === "\\x27" || ch === "\\x60" || ch === "<" || ch === ">" || ch === ")" || ch === "]" || ch === "," || ch === ";";',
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
    'var violations = [];',
    'var skippedLarge = [];',
    'var BINARY_CHECK_BYTES = 8 * 1024;',
    'var MCP_FILE_RE = /(?:^|\\/)(?:\\.cursor\\/mcp\\.json|\\.vscode\\/mcp\\.json|mcp\\.json|claude_desktop_config\\.json)$/i;',
    'var MCP_KEY_RE = /(?:API_?KEY|SECRET|TOKEN|PASSWORD|PASSWD|AUTH|CREDENTIAL|DATABASE_URL|CONN)/i;',
    'var MCP_ENV_REF_RE = /^(?:\\$\\{[^}]+\\}|\\$[A-Za-z_][A-Za-z0-9_]*|<[^>]+>|\\{\\{[^}]+\\}\\})$/;',
    'function collectJoinedChunks(out, raw) {',
    '  if (!Array.isArray(raw) || raw.length <= 1) return;',
    '  var strs = raw.filter(function (x) { return typeof x === "string"; });',
    '  if (strs.length <= 1) return;',
    '  var joined = strs.join("");',
    '  if (joined.trim()) out.push(joined);',
    '}',
    'function scanText(text, textLines, file, lineOffset) {',
    '  for (var r = 0; r < rules.length; r++) {',
    '    var rule = rules[r];',
    '    rule.re.lastIndex = 0;',
    '    var m;',
    '    while ((m = rule.re.exec(text)) !== null) {',
    '      var token = rule.id === "SS-SEC-012" ? (m[3] || m[4] || "") : (m[1] || m[0]);',
    '      var placeholderTarget = rule.label === "Slack webhook" ? (m[3] || token) : (rule.label === "Discord webhook" ? (m[2] || token) : token);',
    '      var ln = lineOffset + lineAt(text, m.index);',
    '      if (token && token !== "AKIAIOSFODNN7EXAMPLE" && token !== "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" && !isPlaceholder(placeholderTarget) && !isSuppressed(textLines, ln, rule.id)) {',
    '        violations.push({ rule: rule.id, file: file, line: ln, label: rule.label, preview: redactPreview(rule, token) });',
    '      }',
    '      if (m.index === rule.re.lastIndex) rule.re.lastIndex++;',
    '    }',
    '  }',
    '  jwtRe.lastIndex = 0;',
    '  var jm;',
    '  while ((jm = jwtRe.exec(text)) !== null) {',
    '    var jln = lineOffset + lineAt(text, jm.index);',
    "    if (decodeJwtRole(jm[3]) === 'service_role' && !isPlaceholder(jm[1]) && !isSuppressed(textLines, jln, 'SS-SEC-005')) {",
    "      violations.push({ rule: 'SS-SEC-005', file: file, line: jln, label: 'Supabase service_role JWT', preview: 'eyJ***REDACTED_JWT***' });",
    '    }',
    '    if (jm.index === jwtRe.lastIndex) jwtRe.lastIndex++;',
    '  }',
    '  pemRe.lastIndex = 0;',
    '  var pm;',
    '  while ((pm = pemRe.exec(text)) !== null) {',
    '    var pln = lineOffset + lineAt(text, pm.index);',
    '    var afterStart = pm.index + pm[0].length;',
    '    var endMarker = text.indexOf("-----END ", afterStart);',
    '    var sliceEnd = endMarker !== -1 ? endMarker : Math.min(text.length, afterStart + 4096);',
    "    if (hasRealPemMaterial(text.slice(afterStart, sliceEnd)) && !isSuppressed(textLines, pln, 'SS-SEC-009')) {",
    "      violations.push({ rule: 'SS-SEC-009', file: file, line: pln, label: 'Private key block', preview: '[REDACTED_PRIVATE_KEY]' });",
    '    }',
    '    if (pm.index === pemRe.lastIndex) pemRe.lastIndex++;',
    '  }',
    '  dbSchemeRe.lastIndex = 0;',
    '  var dm;',
    '  var dbRunEnd = -1;',
    '  while ((dm = dbSchemeRe.exec(text)) !== null) {',
    '    var scheme = dm[1];',
    '    var uriStart = dm.index + (dm[0].length - scheme.length - 3);',
    '    if (uriStart < dbRunEnd) continue;',
    '    var afterScheme = uriStart + scheme.length + 3;',
    '    var endIdx = afterScheme;',
    '    while (endIdx < text.length && !isUriStop(text[endIdx])) endIdx++;',
    '    dbRunEnd = endIdx;',
    '    var rest = text.slice(afterScheme, Math.min(endIdx, afterScheme + 2048));',
    '    var qIdx = rest.indexOf("?"); var hIdx = rest.indexOf("#");',
    '    var authEnd = rest.length;',
    '    if (qIdx !== -1 && qIdx < authEnd) authEnd = qIdx;',
    '    if (hIdx !== -1 && hIdx < authEnd) authEnd = hIdx;',
    '    var atIdx = rest.slice(0, authEnd).lastIndexOf("@");',
    '    if (atIdx > 0) {',
    '      var userInfo = rest.slice(0, atIdx);',
    '      var cIdx = userInfo.indexOf(":");',
    '      if (cIdx > 0 && cIdx < userInfo.length - 1) {',
    '        var dbUser = userInfo.slice(0, cIdx);',
    '        var dbPass = userInfo.slice(cIdx + 1);',
    '        var dbHostPart = rest.slice(atIdx + 1);',
    '        var hostOnly = dbHostPart.split(/[/:?#]/)[0].toLowerCase();',
    '        var safeHostDoc = SAFE_HOSTS.has(hostOnly) && DOC_PASSWORDS.has(dbPass.toLowerCase());',
    '        var dln = lineOffset + lineAt(text, uriStart);',
    '        if (dbUser.indexOf("/") === -1 && !safeHostDoc && !isPlaceholder(dbUser) && !isPlaceholder(dbPass) && !isPlaceholder(hostOnly) && !isSuppressed(textLines, dln, "SS-SEC-008")) {',
    "          violations.push({ rule: 'SS-SEC-008', file: file, line: dln, label: 'Database URI with embedded password', preview: scheme + '://' + dbUser + ':***REDACTED***@' + redactQuerySecrets(dbHostPart) });",
    '        }',
    '      }',
    '    }',
    '    if (dm.index === dbSchemeRe.lastIndex) dbSchemeRe.lastIndex++;',
    '  }',
    '}',
    'function scanMcpJson(text, textLines, file) {',
    '  var parsed; try { parsed = JSON.parse(text); } catch (_e) { return; }',
    '  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return;',
    '  var servers = parsed.mcpServers || parsed.servers;',
    '  if (!servers || typeof servers !== "object" || Array.isArray(servers)) return;',
    '  var names = Object.keys(servers);',
    '  for (var si = 0; si < names.length; si++) {',
    '    var cfg = servers[names[si]];',
    '    if (!cfg || typeof cfg !== "object" || Array.isArray(cfg)) continue;',
    '    var envObj = cfg.env; if (!envObj || typeof envObj !== "object" || Array.isArray(envObj)) continue;',
    '    var ekeys = Object.keys(envObj);',
    '    for (var ki = 0; ki < ekeys.length; ki++) {',
    '      var ek = ekeys[ki]; var ev = envObj[ek];',
    '      if (typeof ev !== "string") continue;',
    '      var tr = ev.trim();',
    '      if (tr.length < 12 || !MCP_KEY_RE.test(ek) || MCP_ENV_REF_RE.test(tr) || isPlaceholder(tr)) continue;',
    '      var kPos = text.indexOf(JSON.stringify(ek)); var vPos = kPos !== -1 ? text.indexOf(JSON.stringify(ev), kPos) : text.indexOf(JSON.stringify(ev));',
    '      var ln = lineAt(text, vPos !== -1 ? vPos : Math.max(0, kPos));',
    '      if (!isSuppressed(textLines, ln, "SS-SEC-014")) {',
    '        violations.push({ rule: "SS-SEC-014", file: file, line: ln, label: "Hardcoded MCP env credential", preview: ek + "=***REDACTED***" });',
    '      }',
    '    }',
    '  }',
    '}',
    'function scanNotebookChunks(text, textLines, file) {',
    '  var parsed; try { parsed = JSON.parse(text); } catch (_e) { return; }',
    '  if (!parsed || typeof parsed !== "object" || !Array.isArray(parsed.cells)) return;',
    '  var chunks = [];',
    '  for (var ci = 0; ci < parsed.cells.length; ci++) {',
    '    var cell = parsed.cells[ci]; if (!cell || typeof cell !== "object") continue;',
    '    collectJoinedChunks(chunks, cell.source);',
    '    if (!Array.isArray(cell.outputs)) continue;',
    '    for (var oi = 0; oi < cell.outputs.length; oi++) {',
    '      var out = cell.outputs[oi]; if (!out || typeof out !== "object") continue;',
    '      collectJoinedChunks(chunks, out.text); collectJoinedChunks(chunks, out.traceback);',
    '      if (out.data && typeof out.data === "object" && !Array.isArray(out.data)) {',
    '        var dkeys = Object.keys(out.data);',
    '        for (var di = 0; di < dkeys.length; di++) collectJoinedChunks(chunks, out.data[dkeys[di]]);',
    '      }',
    '    }',
    '  }',
    '  var seenCount = violations.length;',
    '  for (var bi = 0; bi < chunks.length; bi++) {',
    '    scanText(chunks[bi], [], file, 0);',
    '  }',
    '  // Dedupe virtual chunk hits sharing same rule+preview already caught in raw JSON',
    '  var rawKeys = new Set();',
    '  for (var x = 0; x < seenCount; x++) rawKeys.add(violations[x].rule + "\\0" + violations[x].file + "\\0" + violations[x].preview);',
    '  var kept = violations.slice(0, seenCount);',
    '  for (var y = seenCount; y < violations.length; y++) {',
    '    var vKey = violations[y].rule + "\\0" + violations[y].file + "\\0" + violations[y].preview;',
    '    if (!rawKeys.has(vKey)) { rawKeys.add(vKey); kept.push(violations[y]); }',
    '  }',
    '  violations = kept;',
    '}',
    'for (var f = 0; f < stagedFiles.length; f++) {',
    '  var file = stagedFiles[f];',
    "  var posixFile = file.replace(/\\\\/g, '/');",
    '  var base = path.posix.basename(posixFile);',
    '  var baseLower = base.toLowerCase();',
    "  var isEnv = baseLower === '.env' || baseLower.indexOf('.env.') === 0 || baseLower.indexOf('.env_') === 0 || (baseLower.slice(-4) === '.env' && baseLower.length > 4);",
    '  var isEnvTemplate = isEnv && /(?:\\.(?:example|sample|template|defaults|schema|dist)|_(?:example|sample|template|defaults|schema|dist))$/i.test(baseLower);',
    '  if (isEnv && !isEnvTemplate) {',
    "    violations.push({ rule: 'SS-CFG-001', file: file, line: 1, label: 'Staged active environment file', preview: base });",
    '    continue;',
    '  }',
    '  if (isEnvTemplate || LOCKFILES.has(baseLower)) continue;',
    '  try {',
    "    var szOut = cp.execFileSync('git', ['cat-file', '-s', ':' + file], { encoding: 'utf8' });",
    '    var byteSize = parseInt(String(szOut).trim(), 10);',
    '    if (Number.isFinite(byteSize) && byteSize > MAX_BYTES) { skippedLarge.push(file); continue; }',
    '  } catch (_err) {',
    '    continue;',
    '  }',
    '  var buf;',
    '  try {',
    "    buf = cp.execFileSync('git', ['show', ':' + file], { maxBuffer: MAX_BYTES + 16384 });",
    '  } catch (_err) {',
    '    continue;',
    '  }',
    '  if (!buf) continue;',
    '  if (buf.length > MAX_BYTES) { skippedLarge.push(file); continue; }',
    '  if (buf.subarray(0, Math.min(buf.length, BINARY_CHECK_BYTES)).includes(0)) continue;',
    "  var text = buf.toString('utf8');",
    '  var textLines = text.split(/\\r?\\n/);',
    '  scanText(text, textLines, file, 0);',
    '  if (baseLower.slice(-6) === ".ipynb") scanNotebookChunks(text, textLines, file);',
    '  if (MCP_FILE_RE.test(posixFile)) scanMcpJson(text, textLines, file);',
    '}',
    'if (skippedLarge.length > 0) {',
    "  process.stderr.write('\\n[ShipSafe] WARNING: Skipped ' + skippedLarge.length + ' staged file(s) exceeding 500 KB (not scanned): ' + skippedLarge.join(', ') + '\\n');",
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
}

/**
 * Build the marker-delimited shell block installed into `.git/hooks/pre-commit`.
 * Emits a visible warning to stderr if `node` is unavailable on Git's PATH instead
 * of failing silently.
 */
export function buildPreCommitHookBlock(): string {
  return [
    SHIPSAFE_HOOK_START,
    'if command -v node >/dev/null 2>&1; then',
    "  node <<'SHIPSAFE_EOF'",
    ...buildHookNodeScriptLines(),
    'SHIPSAFE_EOF',
    '  shipsafe_hook_status=$?',
    '  if [ "$shipsafe_hook_status" -ne 0 ]; then',
    '    exit "$shipsafe_hook_status"',
    '  fi',
    'else',
    '  printf "\\n[ShipSafe] WARNING: node not found in PATH — pre-commit security scan was SKIPPED.\\n" >&2',
    '  printf "[ShipSafe] Ensure Node.js is on your shell PATH for Git commits.\\n\\n" >&2',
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
