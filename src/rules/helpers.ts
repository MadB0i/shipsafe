import { isDotEnvFileName, isEnvTemplateFileName } from '../scanner/fileWalker';
import type { RuleMatch, WalkedFile } from '../types';

export interface TextLocation {
  readonly line: number;
  readonly column: number;
  readonly endLine: number;
  readonly endColumn: number;
}

interface FileAnalysisCache {
  lineStarts?: number[];
  commentMasked?: string;
  codeOnlyMasked?: string;
}

const FILE_CACHE = new WeakMap<WalkedFile, FileAnalysisCache>();

const MARKDOWN_DOC_EXTENSIONS: ReadonlySet<string> = new Set([
  '.md',
  '.mdx',
  '.rst',
]);

const HASH_COMMENT_EXTENSIONS: ReadonlySet<string> = new Set([
  '.py',
  '.pyw',
  '.sh',
  '.bash',
  '.zsh',
  '.fish',
  '.yml',
  '.yaml',
  '.toml',
  '.rb',
  '.pl',
  '.r',
  '.ini',
  '.conf',
  '.cfg',
  '.properties',
]);

const HASH_COMMENT_FILENAMES: ReadonlySet<string> = new Set([
  'dockerfile',
  'makefile',
  'procfile',
  '.gitignore',
  '.dockerignore',
  '.npmrc',
]);

const HTML_STYLE_EXTENSIONS: ReadonlySet<string> = new Set([
  '.html',
  '.htm',
  '.xml',
  '.svg',
  '.xhtml',
]);

const JS_REGEX_EXTENSIONS: ReadonlySet<string> = new Set([
  '.js',
  '.jsx',
  '.ts',
  '.tsx',
  '.mjs',
  '.cjs',
  '.mts',
  '.cts',
  '.vue',
  '.svelte',
  '.astro',
]);

const REGEX_PRECEDING_KEYWORDS: ReadonlySet<string> = new Set([
  'return',
  'throw',
  'case',
  'default',
  'delete',
  'void',
  'typeof',
  'in',
  'instanceof',
  'new',
  'await',
  'yield',
  'of',
  'else',
  'do',
  'export',
]);

const REGEX_PRECEDING_CHARS: ReadonlySet<string> = new Set([
  '(',
  '[',
  '{',
  ',',
  ';',
  ':',
  '=',
  '!',
  '&',
  '|',
  '^',
  '~',
  '?',
  '+',
  '-',
  '*',
  '%',
]);

const PLACEHOLDER_SUBSTRINGS_RE =
  /(?:your[_-]?(?:api[_-]?key|key|secret|token|pass(?:word)?|project|webhook|client[_-]?secret|access[_-]?key|service[_-]?role)|your[_-][A-Za-z0-9_-]{1,20}[_-](?:api[_-]?key|key|secret|token|pass(?:word)?|here)|insert[_-]|replace[_-]?(?:with|me)|put[_-]?your|enter[_-]?your|add[_-]?your|paste[_-]?your|changeme|change[_-]?me|placeholder|dummy|sample|fake|redacted|example|test[_-]?key|mock[_-]?key|not[_-]?a[_-]?secret|do[_-]?not[_-]?use|x{4,})/i;

const TEMPLATE_BRACKET_RE = /<[A-Za-z0-9_ .-]{1,48}>|\$\{[^}]+\}|\{\{[^}]+\}\}/;
const REPEATED_CHAR_RUN_RE = /(.)\1{5,}/;

const LOCAL_OR_EXAMPLE_HOSTS: ReadonlySet<string> = new Set([
  'localhost',
  '127.0.0.1',
  '0.0.0.0',
  '::1',
  'example.com',
  'example.org',
  'example.net',
  'host',
  'hostname',
  'db',
  'postgres',
  'mysql',
  'mongo',
  'mongodb',
]);

const DOC_DEFAULT_PASSWORDS: ReadonlySet<string> = new Set([
  'password',
  'pass',
  'passwd',
  'secret',
  '1234',
  '12345',
  '123456',
  '12345678',
  'admin',
  'root',
  'postgres',
  'mysql',
  'mongo',
  'test',
  'dev',
  'local',
  'docker',
  'user',
]);

function getCache(file: WalkedFile): FileAnalysisCache {
  let entry = FILE_CACHE.get(file);
  if (!entry) {
    entry = {};
    FILE_CACHE.set(file, entry);
  }
  return entry;
}

/** True for markdown / reStructuredText documentation files skipped by code misconfig rules. */
export function isMarkdownDocFile(file: WalkedFile): boolean {
  return MARKDOWN_DOC_EXTENSIONS.has(file.extension);
}

/** True for any `.env` or `.env.*` file (active or template). */
export function isDotEnvFile(file: WalkedFile): boolean {
  return isDotEnvFileName(file.fileName);
}

/**
 * Active `.env` files that ARE properly covered by `.gitignore`, as well as
 * sample/template env files (`.env.example`, `.env.sample`, `.env.template`),
 * should be skipped by secret rules to prevent false positives.
 */
export function shouldSkipSecretRule(file: WalkedFile): boolean {
  if (isEnvTemplateFileName(file.fileName)) {
    return true;
  }
  return file.isEnvFile && file.isGitIgnored;
}

/** True for SQL migration / schema files. */
export function isSqlFile(file: WalkedFile): boolean {
  return file.extension === '.sql';
}

/** Compute 0-based character offsets for the start of each line in `file.content`. */
export function getLineStarts(file: WalkedFile): number[] {
  const cache = getCache(file);
  if (cache.lineStarts) {
    return cache.lineStarts;
  }

  const starts = [0];
  const { content } = file;
  for (let i = 0; i < content.length; i++) {
    if (content.charCodeAt(i) === 10 /* \n */) {
      starts.push(i + 1);
    }
  }

  cache.lineStarts = starts;
  return starts;
}

function findLineIndex(lineStarts: readonly number[], offset: number): number {
  let low = 0;
  let high = lineStarts.length - 1;
  while (low <= high) {
    const mid = (low + high) >> 1;
    if (lineStarts[mid] <= offset) {
      low = mid + 1;
    } else {
      high = mid - 1;
    }
  }
  return Math.max(0, high);
}

/** Convert `[startOffset, endOffset)` in `file.content` to 1-based line and column coordinates. */
export function offsetRangeToLocation(
  file: WalkedFile,
  startOffset: number,
  endOffset: number
): TextLocation {
  const lineStarts = getLineStarts(file);
  const clampedStart = Math.max(0, Math.min(startOffset, file.content.length));
  const clampedEnd = Math.max(clampedStart, Math.min(endOffset, file.content.length));

  const startLineIdx = findLineIndex(lineStarts, clampedStart);
  const line = startLineIdx + 1;
  const column = clampedStart - lineStarts[startLineIdx] + 1;

  if (clampedEnd <= clampedStart) {
    return { line, column, endLine: line, endColumn: column };
  }

  let effectiveEnd = clampedEnd;
  while (
    effectiveEnd > clampedStart &&
    (file.content[effectiveEnd - 1] === '\n' || file.content[effectiveEnd - 1] === '\r')
  ) {
    effectiveEnd--;
  }

  if (effectiveEnd <= clampedStart) {
    return { line, column, endLine: line, endColumn: column };
  }

  const endLineIdx = findLineIndex(lineStarts, effectiveEnd - 1);
  const endLine = endLineIdx + 1;
  const endColumn = effectiveEnd - lineStarts[endLineIdx] + 1;

  return { line, column, endLine, endColumn };
}

function isIdentChar(ch: string): boolean {
  return /[A-Za-z0-9_$]/.test(ch);
}

function canRegexFollow(
  content: string,
  slashIdx: number,
  lastNonWsIdx: number
): boolean {
  if (lastNonWsIdx < 0) {
    return true;
  }

  // Never treat JSX closing `</Tag>` or self-closing `<Tag />` as a regex
  if (content[lastNonWsIdx] === '<' || content[slashIdx + 1] === '>') {
    return false;
  }

  const ch = content[lastNonWsIdx];
  if (REGEX_PRECEDING_CHARS.has(ch)) {
    return true;
  }

  if (isIdentChar(ch)) {
    let start = lastNonWsIdx;
    while (start > 0 && isIdentChar(content[start - 1])) {
      start--;
    }
    const word = content.slice(start, lastNonWsIdx + 1);
    return REGEX_PRECEDING_KEYWORDS.has(word);
  }

  return false;
}

function lexAndMask(file: WalkedFile): { commentMasked: string; codeOnlyMasked: string } {
  const { content, extension, fileName } = file;
  const len = content.length;
  const commentOut: string[] = new Array(len);
  const codeOut: string[] = new Array(len);

  const isEnv = isDotEnvFileName(fileName);
  const isSql = extension === '.sql';
  const isHashLang =
    isEnv ||
    HASH_COMMENT_EXTENSIONS.has(extension) ||
    HASH_COMMENT_FILENAMES.has(fileName.toLowerCase());
  const isPython = extension === '.py' || extension === '.pyw';
  const isHtmlStyle =
    HTML_STYLE_EXTENSIONS.has(extension) ||
    extension === '.vue' ||
    extension === '.svelte';
  const allowSlashComments = !isEnv && !isHashLang && !HTML_STYLE_EXTENSIONS.has(extension);
  const allowSlashStarComments =
    !isEnv && !isHashLang && !HTML_STYLE_EXTENSIONS.has(extension);
  const allowJsRegex = JS_REGEX_EXTENSIONS.has(extension);
  const allowTemplateLiterals = !isEnv && !isSql && !isHashLang;

  // Stack for template literals: stores brace depth of active `${ ... }` blocks
  const templateExprBraceDepths: number[] = [];
  let inTemplateText = false;
  let lastNonWsCodeIdx = -1;

  let i = 0;
  while (i < len) {
    const ch = content[i];
    const next = i + 1 < len ? content[i + 1] : '';

    // Inside template literal text (`...${...}...`)
    if (inTemplateText) {
      if (ch === '\\' && i + 1 < len) {
        commentOut[i] = ch;
        commentOut[i + 1] = content[i + 1];
        codeOut[i] = ' ';
        codeOut[i + 1] = content[i + 1] === '\n' || content[i + 1] === '\r' ? content[i + 1] : ' ';
        i += 2;
        continue;
      }

      if (ch === '`') {
        commentOut[i] = '`';
        codeOut[i] = '`';
        inTemplateText = false;
        lastNonWsCodeIdx = i;
        i++;
        continue;
      }

      if (ch === '$' && next === '{') {
        commentOut[i] = '$';
        commentOut[i + 1] = '{';
        codeOut[i] = '$';
        codeOut[i + 1] = '{';
        inTemplateText = false;
        templateExprBraceDepths.push(1);
        lastNonWsCodeIdx = i + 1;
        i += 2;
        continue;
      }

      commentOut[i] = ch;
      codeOut[i] = ch === '\n' || ch === '\r' ? ch : ' ';
      i++;
      continue;
    }

    // Check closing brace of active template `${...}` expression
    if (templateExprBraceDepths.length > 0) {
      if (ch === '{') {
        templateExprBraceDepths[templateExprBraceDepths.length - 1]++;
      } else if (ch === '}') {
        templateExprBraceDepths[templateExprBraceDepths.length - 1]--;
        if (templateExprBraceDepths[templateExprBraceDepths.length - 1] === 0) {
          templateExprBraceDepths.pop();
          commentOut[i] = '}';
          codeOut[i] = '}';
          inTemplateText = true;
          i++;
          continue;
        }
      }
    }

    // HTML / Vue / Svelte / XML comments: <!-- ... -->
    if (isHtmlStyle && ch === '<' && content.startsWith('<!--', i)) {
      const endComment = content.indexOf('-->', i + 4);
      const stop = endComment === -1 ? len : endComment + 3;
      while (i < stop) {
        const c = content[i];
        const masked = c === '\n' || c === '\r' ? c : ' ';
        commentOut[i] = masked;
        codeOut[i] = masked;
        i++;
      }
      continue;
    }

    // SQL line comment: -- ...
    if (isSql && ch === '-' && next === '-') {
      while (i < len && content[i] !== '\n' && content[i] !== '\r') {
        commentOut[i] = ' ';
        codeOut[i] = ' ';
        i++;
      }
      continue;
    }

    // Hash line comment (#...)
    if (isHashLang && ch === '#') {
      const isEnvComment =
        !isEnv ||
        i === 0 ||
        content[i - 1] === '\n' ||
        content[i - 1] === '\r' ||
        content[i - 1] === ' ' ||
        content[i - 1] === '\t';
      if (isEnvComment) {
        while (i < len && content[i] !== '\n' && content[i] !== '\r') {
          commentOut[i] = ' ';
          codeOut[i] = ' ';
          i++;
        }
        continue;
      }
    }

    // C-style line comment: // ... (avoid matching `://` URLs inside markup/JSX text)
    const isMarkupProtocolSlash =
      i > 0 &&
      content[i - 1] === ':' &&
      ((extension === '.vue' || extension === '.svelte') ||
        ((extension === '.tsx' || extension === '.jsx' || extension === '.astro') &&
          /(?:https?|wss?|ftp):$/i.test(content.slice(Math.max(0, i - 6), i))));

    if (allowSlashComments && ch === '/' && next === '/' && !isMarkupProtocolSlash) {
      while (i < len && content[i] !== '\n' && content[i] !== '\r') {
        commentOut[i] = ' ';
        codeOut[i] = ' ';
        i++;
      }
      continue;
    }

    // Block comment: /* ... */ (supports nesting in SQL)
    if (allowSlashStarComments && ch === '/' && next === '*') {
      let depth = 1;
      commentOut[i] = ' ';
      commentOut[i + 1] = ' ';
      codeOut[i] = ' ';
      codeOut[i + 1] = ' ';
      i += 2;

      while (i < len && depth > 0) {
        if (isSql && content[i] === '/' && content[i + 1] === '*') {
          depth++;
          commentOut[i] = ' ';
          commentOut[i + 1] = ' ';
          codeOut[i] = ' ';
          codeOut[i + 1] = ' ';
          i += 2;
          continue;
        }
        if (content[i] === '*' && content[i + 1] === '/') {
          depth--;
          commentOut[i] = ' ';
          commentOut[i + 1] = ' ';
          codeOut[i] = ' ';
          codeOut[i + 1] = ' ';
          i += 2;
          continue;
        }
        const masked = content[i] === '\n' || content[i] === '\r' ? content[i] : ' ';
        commentOut[i] = masked;
        codeOut[i] = masked;
        i++;
      }
      continue;
    }

    // Python triple-quoted strings ('''...''' or """...""")
    if (
      isPython &&
      (ch === "'" || ch === '"') &&
      content[i + 1] === ch &&
      content[i + 2] === ch
    ) {
      const quote = ch;
      for (let k = 0; k < 3; k++) {
        commentOut[i + k] = quote;
        codeOut[i + k] = quote;
      }
      i += 3;
      while (i < len) {
        if (content[i] === '\\' && i + 1 < len) {
          commentOut[i] = content[i];
          commentOut[i + 1] = content[i + 1];
          codeOut[i] = content[i] === '\n' || content[i] === '\r' ? content[i] : ' ';
          codeOut[i + 1] =
            content[i + 1] === '\n' || content[i + 1] === '\r' ? content[i + 1] : ' ';
          i += 2;
          continue;
        }
        if (
          content[i] === quote &&
          content[i + 1] === quote &&
          content[i + 2] === quote
        ) {
          for (let k = 0; k < 3; k++) {
            commentOut[i + k] = quote;
            codeOut[i + k] = quote;
          }
          lastNonWsCodeIdx = i + 2;
          i += 3;
          break;
        }
        commentOut[i] = content[i];
        codeOut[i] = content[i] === '\n' || content[i] === '\r' ? content[i] : ' ';
        i++;
      }
      continue;
    }

    // Template literal start (`...`)
    if (allowTemplateLiterals && ch === '`') {
      commentOut[i] = '`';
      codeOut[i] = '`';
      inTemplateText = true;
      i++;
      continue;
    }

    // Single- or double-quoted strings
    if (ch === "'" || ch === '"') {
      const quote = ch;
      commentOut[i] = quote;
      codeOut[i] = quote;
      i++;

      while (i < len) {
        const sc = content[i];
        if (sc === '\\' && i + 1 < len && !isSql) {
          commentOut[i] = sc;
          commentOut[i + 1] = content[i + 1];
          codeOut[i] = ' ';
          codeOut[i + 1] =
            content[i + 1] === '\n' || content[i + 1] === '\r' ? content[i + 1] : ' ';
          i += 2;
          continue;
        }

        if (isSql && sc === quote && content[i + 1] === quote) {
          commentOut[i] = quote;
          commentOut[i + 1] = quote;
          codeOut[i] = ' ';
          codeOut[i + 1] = ' ';
          i += 2;
          continue;
        }

        if (sc === quote) {
          commentOut[i] = quote;
          codeOut[i] = quote;
          lastNonWsCodeIdx = i;
          i++;
          break;
        }

        // Unterminated single/double-quoted string on newline in JS/env
        if ((sc === '\n' || sc === '\r') && !isSql) {
          commentOut[i] = sc;
          codeOut[i] = sc;
          i++;
          break;
        }

        commentOut[i] = sc;
        codeOut[i] = sc === '\n' || sc === '\r' ? sc : ' ';
        i++;
      }
      continue;
    }

    // JS/TS Regex literal: /pattern/flags
    if (allowJsRegex && ch === '/' && next !== '/' && next !== '*' && canRegexFollow(content, i, lastNonWsCodeIdx)) {
      commentOut[i] = '/';
      codeOut[i] = '/';
      i++;
      let inCharClass = false;
      while (i < len) {
        const rc = content[i];
        if (rc === '\\' && i + 1 < len && content[i + 1] !== '\n' && content[i + 1] !== '\r') {
          commentOut[i] = rc;
          commentOut[i + 1] = content[i + 1];
          codeOut[i] = ' ';
          codeOut[i + 1] = ' ';
          i += 2;
          continue;
        }
        if (rc === '[') {
          inCharClass = true;
        } else if (rc === ']' && inCharClass) {
          inCharClass = false;
        } else if (rc === '/' && !inCharClass) {
          commentOut[i] = '/';
          codeOut[i] = '/';
          lastNonWsCodeIdx = i;
          i++;
          break;
        } else if (rc === '\n' || rc === '\r') {
          commentOut[i] = rc;
          codeOut[i] = rc;
          i++;
          break;
        }
        commentOut[i] = rc;
        codeOut[i] = ' ';
        i++;
      }
      continue;
    }

    commentOut[i] = ch;
    codeOut[i] = ch;
    if (ch !== ' ' && ch !== '\t' && ch !== '\n' && ch !== '\r') {
      lastNonWsCodeIdx = i;
    }
    i++;
  }

  return {
    commentMasked: commentOut.join(''),
    codeOnlyMasked: codeOut.join(''),
  };
}

/**
 * Return `file.content` with comments replaced by spaces while preserving exact
 * string length and `\r`/`\n` positions so 1-based lines and columns stay exact.
 */
export function getCommentMaskedContent(file: WalkedFile): string {
  const cache = getCache(file);
  if (cache.commentMasked !== undefined) {
    return cache.commentMasked;
  }
  const { commentMasked, codeOnlyMasked } = lexAndMask(file);
  cache.commentMasked = commentMasked;
  cache.codeOnlyMasked = codeOnlyMasked;
  return commentMasked;
}

/**
 * Return `file.content` with comments, regex literals, and string contents replaced
 * by spaces (while keeping `${...}` expressions inside template literals intact).
 */
export function getCodeOnlyMaskedContent(file: WalkedFile): string {
  const cache = getCache(file);
  if (cache.codeOnlyMasked !== undefined) {
    return cache.codeOnlyMasked;
  }
  const { commentMasked, codeOnlyMasked } = lexAndMask(file);
  cache.commentMasked = commentMasked;
  cache.codeOnlyMasked = codeOnlyMasked;
  return codeOnlyMasked;
}

/**
 * True if `value` is an obvious placeholder, decoy, example, redaction marker,
 * template interpolation, or low-entropy repeated character run.
 */
export function isPlaceholderSecret(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed) {
    return true;
  }

  if (trimmed.includes('***REDACTED***') || trimmed.includes('[REDACTED')) {
    return true;
  }

  if (TEMPLATE_BRACKET_RE.test(trimmed)) {
    return true;
  }

  if (PLACEHOLDER_SUBSTRINGS_RE.test(trimmed)) {
    return true;
  }

  if (REPEATED_CHAR_RUN_RE.test(trimmed)) {
    return true;
  }

  if (trimmed.length >= 8) {
    const uniqueChars = new Set(trimmed.toLowerCase());
    if (uniqueChars.size <= 2) {
      return true;
    }
  }

  return false;
}

/** True for local development or RFC 2606 example hostnames. */
export function isLocalOrExampleHost(host: string): boolean {
  const normalized = host.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!normalized) {
    return false;
  }
  if (LOCAL_OR_EXAMPLE_HOSTS.has(normalized)) {
    return true;
  }
  return (
    normalized.endsWith('.example.com') ||
    normalized.endsWith('.example.org') ||
    normalized.endsWith('.example.net') ||
    normalized.endsWith('.localhost') ||
    normalized.endsWith('.local')
  );
}

/** True when a database URI password is an obvious local/example doc password. */
export function isDocDbPasswordOnSafeHost(password: string, host: string): boolean {
  return isLocalOrExampleHost(host) && DOC_DEFAULT_PASSWORDS.has(password.trim().toLowerCase());
}

/**
 * Extract a balanced `( ... )`, `{ ... }`, or `[ ... ]` block starting at `openIndex`
 * while respecting nested strings, template literals, and comments.
 */
export function extractBalancedBlock(
  text: string,
  openIndex: number,
  openChar: string,
  closeChar: string
): { content: string; endIndex: number } | null {
  if (openIndex < 0 || openIndex >= text.length || text[openIndex] !== openChar) {
    return null;
  }

  let depth = 0;
  let i = openIndex;

  while (i < text.length) {
    const ch = text[i];

    if (ch === "'" || ch === '"' || ch === '`') {
      i = skipStringLikeLiteral(text, i);
      continue;
    }

    if (ch === '/' && text[i + 1] === '/') {
      const nl = text.indexOf('\n', i + 2);
      i = nl === -1 ? text.length : nl + 1;
      continue;
    }

    if (ch === '/' && text[i + 1] === '*') {
      const close = text.indexOf('*/', i + 2);
      i = close === -1 ? text.length : close + 2;
      continue;
    }

    if (ch === openChar) {
      depth++;
    } else if (ch === closeChar) {
      depth--;
      if (depth === 0) {
        return {
          content: text.slice(openIndex + 1, i),
          endIndex: i,
        };
      }
    }

    i++;
  }

  return null;
}

function skipStringLikeLiteral(text: string, startIdx: number): number {
  const quote = text[startIdx];
  let i = startIdx + 1;

  while (i < text.length) {
    const ch = text[i];
    if (ch === '\\' && i + 1 < text.length) {
      i += 2;
      continue;
    }
    if (quote === '`' && ch === '$' && text[i + 1] === '{') {
      const block = extractBalancedBlock(text, i + 1, '{', '}');
      if (block) {
        i = block.endIndex + 1;
        continue;
      }
    }
    if (ch === quote) {
      return i + 1;
    }
    i++;
  }

  return text.length;
}

/** Split comma-separated arguments/elements respecting nested parens, brackets, braces, and strings. */
export function splitTopLevelCommaList(text: string): string[] {
  const items: string[] = [];
  let parenDepth = 0;
  let bracketDepth = 0;
  let braceDepth = 0;
  let start = 0;
  let i = 0;

  while (i < text.length) {
    const ch = text[i];

    if (ch === "'" || ch === '"' || ch === '`') {
      i = skipStringLikeLiteral(text, i);
      continue;
    }

    if (ch === '/' && text[i + 1] === '/') {
      const nl = text.indexOf('\n', i + 2);
      i = nl === -1 ? text.length : nl + 1;
      continue;
    }

    if (ch === '/' && text[i + 1] === '*') {
      const close = text.indexOf('*/', i + 2);
      i = close === -1 ? text.length : close + 2;
      continue;
    }

    if (ch === '(') parenDepth++;
    else if (ch === ')') parenDepth = Math.max(0, parenDepth - 1);
    else if (ch === '[') bracketDepth++;
    else if (ch === ']') bracketDepth = Math.max(0, bracketDepth - 1);
    else if (ch === '{') braceDepth++;
    else if (ch === '}') braceDepth = Math.max(0, braceDepth - 1);
    else if (ch === ',' && parenDepth === 0 && bracketDepth === 0 && braceDepth === 0) {
      items.push(text.slice(start, i));
      start = i + 1;
    }

    i++;
  }

  if (start <= text.length) {
    const tail = text.slice(start);
    if (tail.trim().length > 0 || items.length > 0) {
      items.push(tail);
    }
  }

  return items;
}

/**
 * If `expr` (after trimming) is a single static `'...'`, `"..."`, or interpolation-free `` `...` ``
 * string literal, returns its unquoted interior text; otherwise returns `null`.
 */
export function extractStaticStringLiteral(expr: string): string | null {
  const trimmed = expr.trim();
  if (trimmed.length < 2) {
    return null;
  }

  const quote = trimmed[0];
  if (quote !== "'" && quote !== '"' && quote !== '`') {
    return null;
  }

  const endIdx = skipStringLikeLiteral(trimmed, 0);
  if (endIdx !== trimmed.length || trimmed[trimmed.length - 1] !== quote) {
    return null;
  }

  const inner = trimmed.slice(1, -1);
  if (quote === '`' && hasUnescapedTemplateInterpolation(inner)) {
    return null;
  }

  return inner;
}

/** True if a template literal body contains `${...}` interpolation. */
export function hasUnescapedTemplateInterpolation(templateBody: string): boolean {
  for (let i = 0; i < templateBody.length; i++) {
    if (templateBody[i] === '\\') {
      i++;
      continue;
    }
    if (templateBody[i] === '$' && templateBody[i + 1] === '{') {
      return true;
    }
  }
  return false;
}

/**
 * True if an expression contains a template literal with `${...}` or top-level `+`
 * string concatenation involving a non-static expression.
 */
export function hasDynamicTemplateOrConcat(expr: string): boolean {
  const trimmed = expr.trim();
  if (!trimmed) {
    return false;
  }

  if (trimmed.startsWith('`') && skipStringLikeLiteral(trimmed, 0) === trimmed.length) {
    return hasUnescapedTemplateInterpolation(trimmed.slice(1, -1));
  }

  // Scan top-level `+` operators and embedded interpolated template literals
  let parenDepth = 0;
  let bracketDepth = 0;
  let braceDepth = 0;
  let hasTopLevelPlus = false;
  let allPartsStaticStrings = true;
  let partStart = 0;
  let i = 0;

  while (i < trimmed.length) {
    const ch = trimmed[i];
    if (ch === "'" || ch === '"' || ch === '`') {
      const end = skipStringLikeLiteral(trimmed, i);
      if (ch === '`') {
        const body = trimmed.slice(i + 1, end - 1);
        if (hasUnescapedTemplateInterpolation(body)) {
          return true;
        }
      }
      i = end;
      continue;
    }

    if (ch === '(') parenDepth++;
    else if (ch === ')') parenDepth = Math.max(0, parenDepth - 1);
    else if (ch === '[') bracketDepth++;
    else if (ch === ']') bracketDepth = Math.max(0, bracketDepth - 1);
    else if (ch === '{') braceDepth++;
    else if (ch === '}') braceDepth = Math.max(0, braceDepth - 1);
    else if (
      ch === '+' &&
      trimmed[i + 1] !== '+' &&
      (i === 0 || trimmed[i - 1] !== '+') &&
      parenDepth === 0 &&
      bracketDepth === 0 &&
      braceDepth === 0
    ) {
      hasTopLevelPlus = true;
      const piece = trimmed.slice(partStart, i);
      if (extractStaticStringLiteral(piece) === null) {
        allPartsStaticStrings = false;
      }
      partStart = i + 1;
    }

    i++;
  }

  if (!hasTopLevelPlus) {
    return false;
  }

  const tail = trimmed.slice(partStart);
  if (extractStaticStringLiteral(tail) === null) {
    allPartsStaticStrings = false;
  }

  return !allPartsStaticStrings;
}

/** Collect all matches of a global `RegExp` safely (resetting `lastIndex` and guarding zero-length loops). */
export function matchAllSafe(text: string, pattern: RegExp): RegExpExecArray[] {
  const flags = pattern.flags.includes('g') ? pattern.flags : `${pattern.flags}g`;
  const regex = new RegExp(pattern.source, flags);
  const results: RegExpExecArray[] = [];
  let match: RegExpExecArray | null;

  while ((match = regex.exec(text)) !== null) {
    results.push(match);
    if (match[0].length === 0) {
      regex.lastIndex++;
    }
  }

  return results;
}

/** Return the trailing non-whitespace character before `offset`, or empty string. */
export function prevNonWhitespaceChar(text: string, offset: number): string {
  for (let i = offset - 1; i >= 0; i--) {
    const ch = text[i];
    if (ch !== ' ' && ch !== '\t' && ch !== '\n' && ch !== '\r') {
      return ch;
    }
  }
  return '';
}

/** Deterministically sort raw rule matches by 1-based line, then 1-based column. */
export function sortRuleMatches(matches: RuleMatch[]): RuleMatch[] {
  return matches.sort((a, b) => a.line - b.line || (a.column ?? 1) - (b.column ?? 1));
}
