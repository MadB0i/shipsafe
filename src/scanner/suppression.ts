import type { RuleMatch } from '../types';

/** Parsed inline ShipSafe suppression directive found in a source line. */
interface SuppressionDirective {
  readonly scope: 'same-line' | 'next-line';
  /** Empty set means suppress ALL rules on target line; otherwise only listed rule IDs. */
  readonly ruleIds: ReadonlySet<string>;
}

const KEYWORD = 'shipsafe-ignore';
const NEXT_LINE_SUFFIX = '-next-line';
const RULE_ID_TOKEN_RE = /\bSS-(?:SEC|CFG)-\d{3}\b/gi;

function isHorizontalWs(ch: string): boolean {
  return ch === ' ' || ch === '\t';
}

function isValidRuleSpecChar(code: number): boolean {
  return (
    (code >= 48 && code <= 57) || // 0-9
    (code >= 65 && code <= 90) || // A-Z
    (code >= 97 && code <= 122) || // a-z
    code === 95 || // _
    code === 44 || // ,
    code === 45 || // -
    code === 32 || // space
    code === 9 // tab
  );
}

function detectCommentPrefix(line: string, keywordIdx: number): '<!--' | '/*' | 'line' | null {
  let i = keywordIdx - 1;
  while (i >= 0 && isHorizontalWs(line[i])) {
    i--;
  }
  if (i < 0) {
    return null;
  }
  if (line[i] === '#') {
    return 'line';
  }
  if (i >= 3 && line.slice(i - 3, i + 1) === '<!--') {
    return '<!--';
  }
  if (i >= 1) {
    const two = line.slice(i - 1, i + 1);
    if (two === '//' || two === '--') {
      return 'line';
    }
    if (two === '/*') {
      return '/*';
    }
  }
  return null;
}

/**
 * Linear-time inline suppression parser (ReDoS-free).
 * Handles `//`, `#`, `--`, `/* ... *\/`, and `<!-- ... -->` forms across
 * arbitrarily long whitespace-padded lines in O(n).
 */
function parseDirectivesOnLine(line: string): SuppressionDirective[] {
  if (!line) {
    return [];
  }
  const lower = line.toLowerCase();
  if (!lower.includes(KEYWORD)) {
    return [];
  }

  const directives: SuppressionDirective[] = [];
  let cursor = 0;

  while (cursor < lower.length) {
    const kwIdx = lower.indexOf(KEYWORD, cursor);
    if (kwIdx === -1) {
      break;
    }
    cursor = kwIdx + KEYWORD.length;

    const prefixKind = detectCommentPrefix(line, kwIdx);
    if (!prefixKind) {
      continue;
    }

    let pos = kwIdx + KEYWORD.length;
    let scope: 'same-line' | 'next-line' = 'same-line';
    if (lower.startsWith(NEXT_LINE_SUFFIX, pos)) {
      scope = 'next-line';
      pos += NEXT_LINE_SUFFIX.length;
    }

    // Locate end of the directive on this line (stop at matching close delimiter for block comments).
    let specEnd = line.length;
    if (prefixKind === '<!--') {
      const closeIdx = line.indexOf('-->', pos);
      specEnd = closeIdx === -1 ? line.length : closeIdx;
    } else if (prefixKind === '/*') {
      const closeIdx = line.indexOf('*/', pos);
      specEnd = closeIdx === -1 ? line.length : closeIdx;
    }

    // Strip trailing CR/whitespace inside bounded slice
    while (specEnd > pos && (isHorizontalWs(line[specEnd - 1]) || line[specEnd - 1] === '\r')) {
      specEnd--;
    }

    if (pos >= specEnd) {
      directives.push({ scope, ruleIds: new Set<string>() });
      continue;
    }

    const sep = line[pos];
    if (sep !== ':' && !isHorizontalWs(sep)) {
      continue;
    }
    pos++;
    while (pos < specEnd && isHorizontalWs(line[pos])) {
      pos++;
    }

    let valid = true;
    for (let i = pos; i < specEnd; i++) {
      if (!isValidRuleSpecChar(line.charCodeAt(i))) {
        valid = false;
        break;
      }
    }
    if (!valid) {
      continue;
    }

    const rawRuleSpec = line.slice(pos, specEnd);
    const ruleIds = new Set<string>();
    RULE_ID_TOKEN_RE.lastIndex = 0;
    let rm: RegExpExecArray | null;
    while ((rm = RULE_ID_TOKEN_RE.exec(rawRuleSpec)) !== null) {
      ruleIds.add(rm[0].toUpperCase());
    }
    directives.push({ scope, ruleIds });
  }

  return directives;
}

/**
 * Determine whether a finding on 1-based `lineNumber` for `ruleId` is suppressed
 * by a `shipsafe-ignore` comment on the same line or `shipsafe-ignore-next-line`
 * comment on the immediately preceding line.
 */
export function isMatchSuppressedByComment(
  lines: readonly string[],
  lineNumber: number,
  ruleId: string
): boolean {
  const normalizedRule = ruleId.toUpperCase();
  const idx = lineNumber - 1;

  if (idx >= 0 && idx < lines.length) {
    const sameLineDirs = parseDirectivesOnLine(lines[idx]);
    for (const dir of sameLineDirs) {
      if (dir.scope === 'same-line' && (dir.ruleIds.size === 0 || dir.ruleIds.has(normalizedRule))) {
        return true;
      }
    }
  }

  const prevIdx = idx - 1;
  if (prevIdx >= 0 && prevIdx < lines.length) {
    const prevLineDirs = parseDirectivesOnLine(lines[prevIdx]);
    for (const dir of prevLineDirs) {
      if (dir.scope === 'next-line' && (dir.ruleIds.size === 0 || dir.ruleIds.has(normalizedRule))) {
        return true;
      }
    }
  }

  return false;
}

/**
 * Filter raw rule matches against inline suppression comments, returning kept
 * matches and how many were suppressed.
 */
export function applyInlineSuppressions(
  lines: readonly string[],
  ruleId: string,
  matches: readonly RuleMatch[]
): { readonly active: RuleMatch[]; readonly ignoredCount: number } {
  if (matches.length === 0) {
    return { active: [], ignoredCount: 0 };
  }

  const active: RuleMatch[] = [];
  let ignoredCount = 0;

  for (const match of matches) {
    if (isMatchSuppressedByComment(lines, match.line, ruleId)) {
      ignoredCount++;
    } else {
      active.push(match);
    }
  }

  return { active, ignoredCount };
}

/**
 * Build a language-appropriate inline `shipsafe-ignore` comment string.
 */
export function formatIgnoreComment(languageId: string, ruleId: string): string {
  const id = languageId.toLowerCase();
  if (
    id === 'python' ||
    id === 'shellscript' ||
    id === 'bash' ||
    id === 'sh' ||
    id === 'yaml' ||
    id === 'toml' ||
    id === 'dotenv' ||
    id === 'properties' ||
    id === 'ini' ||
    id === 'ruby' ||
    id === 'perl' ||
    id === 'dockerfile' ||
    id === 'makefile' ||
    id === 'r'
  ) {
    return `# shipsafe-ignore ${ruleId}`;
  }
  if (id === 'sql') {
    return `-- shipsafe-ignore ${ruleId}`;
  }
  if (id === 'html' || id === 'xml' || id === 'markdown' || id === 'svg') {
    return `<!-- shipsafe-ignore ${ruleId} -->`;
  }
  return `// shipsafe-ignore ${ruleId}`;
}
