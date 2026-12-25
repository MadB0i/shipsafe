import type { RuleMatch } from '../types';

/** Parsed inline ShipSafe suppression directive found in a source line. */
interface SuppressionDirective {
  readonly scope: 'same-line' | 'next-line';
  /** Empty set means suppress ALL rules on target line; otherwise only listed rule IDs. */
  readonly ruleIds: ReadonlySet<string>;
}

const DIRECTIVE_RE =
  /(?:\/\/|#|<!--|--|\/\*)\s*shipsafe-ignore(-next-line)?(?:\s*[:\s]\s*([A-Za-z0-9_,\s-]+?))?(?=\s*(?:-->|\*\/|$|\r?\n))/gi;

const RULE_ID_TOKEN_RE = /\bSS-(?:SEC|CFG)-\d{3}\b/gi;

function parseDirectivesOnLine(line: string): SuppressionDirective[] {
  if (!line || !line.toLowerCase().includes('shipsafe-ignore')) {
    return [];
  }

  const directives: SuppressionDirective[] = [];
  DIRECTIVE_RE.lastIndex = 0;

  let m: RegExpExecArray | null;
  while ((m = DIRECTIVE_RE.exec(line)) !== null) {
    const scope = m[1] ? 'next-line' : 'same-line';
    const rawRuleSpec = m[2] ?? '';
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
