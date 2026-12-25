import {
  ANTHROPIC_KEY_SOURCE,
  AWS_KEY_SOURCE,
  DB_URI_SCHEMES_SOURCE,
  DISCORD_BOT_TOKEN_SOURCE,
  GOOGLE_API_KEY_SOURCE,
  HUGGINGFACE_TOKEN_SOURCE,
  JWT_SOURCE,
  OPENAI_KEY_SOURCE,
  PLATFORM_TOKEN_SPECS,
  SLACK_TOKEN_SOURCE,
  SLACK_WEBHOOK_SOURCE,
  STRIPE_REDACT_SOURCE,
  redactUriQuerySecrets,
  scanDbUris,
} from '../rules/patterns';
import { getRuleById } from '../rules';
import {
  formatIncompleteCoverageText,
  formatUnassessedCoverageText,
  getScoreVerdict,
} from '../scanner/coverage';
import type { Finding, Rule, ScanResult, Severity } from '../types';

/** Parameters required to construct a redacted, ready-to-paste AI fix prompt. */
export interface BuildFixPromptParams {
  readonly rule: Rule;
  readonly relativePath: string;
  readonly line: number;
  readonly snippet: string;
  readonly explicitSecrets?: readonly string[];
  readonly extraContext?: string;
  readonly explanationOverride?: string;
  readonly fixPromptTemplateOverride?: string;
}

const KNOWN_SAFE_PREFIXES: readonly string[] = [
  'sk-ant-api03-',
  'sk-ant-',
  'sk-svcacct-',
  'sk-proj-',
  'sk-admin-',
  'sk_live_',
  'sk_test_',
  'rk_live_',
  'rk_test_',
  'whsec_',
  'github_pat_',
  'ghp_',
  'gho_',
  'ghu_',
  'ghs_',
  'ghr_',
  'xoxb-',
  'xoxp-',
  'xoxa-',
  'xoxr-',
  'xoxs-',
  'sb_secret_',
  'sbp_',
  'npm_',
  'hf_',
  're_',
  'r8_',
  'gsk_',
  'sk-or-v1-',
  'vca_',
  'vcp_',
  'vercel_',
  'SG.',
  'AIza',
  'AKIA',
  'ASIA',
  'AROA',
  'AIDA',
  'sk-',
];

const SLACK_WEBHOOK_REGEX = new RegExp(SLACK_WEBHOOK_SOURCE, 'gi');

const DISCORD_WEBHOOK_REGEX = new RegExp(
  '(https:\\/\\/(?:ptb\\.|canary\\.)?discord(?:app)?\\.com\\/api\\/webhooks\\/)\\d+\\/[A-Za-z0-9_-]+(?:\\?[^\\s\'"`<>\\)\\],;]*)?',
  'gi'
);

const MULTILINE_DB_URI_CONCAT_REGEX =
  /((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?|amqps?|mssql|cockroachdb):\/\/[^:\s'"`]+:)(['"`]\s*\+\s*(?:\r?\n\s*)?['"`]?)([^@\s'"`]+)(@[^@\s'"`<>\)\],;]+)/gi;

const GENERIC_SECRET_KV_REGEX =
  /((?:['"`])?\b(?:AWS_SECRET_ACCESS_KEY|aws_secret_access_key|secretAccessKey|secret_access_key|client[_-]?secret|api[_-]?secret|webhook[_-]?secret|private[_-]?key|password|passwd|auth[_-]?token|access[_-]?token)\b(?:['"`])?\s*(?::|=(?!=))\s*)(?:(['"`])([^'"`\r\n]{6,})\2|([^\s#;,)}\]\r\n'"]{8,}))/gi;

const SAFE_KV_VALUE_RE =
  /^(?:process\.env\b|import\.meta\.env\b|os\.environ\b|os\.getenv\b|\$\{|\$[A-Za-z_]|<[A-Za-z0-9_ .-]+>|\{\{[^}]+\}\}|your[_-]|changeme|change[_-]?me|placeholder|example|dummy|sample|fake|redacted|\*\*\*REDACTED\*\*\*|\[REDACTED|true$|false$|null$|undefined$)/i;

const PEM_BEGIN_MARKER_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g;
const PEM_BASE64_LINE_RE = /^[A-Za-z0-9+/=_\-\\]{12,}$/;

const DB_URI_QUERY_SCAN_RE = new RegExp(
  `(?:${DB_URI_SCHEMES_SOURCE}):\\/\\/[^\\s'"\`<>\\)\\],;]*\\?[^\\s'"\`<>\\)\\],;]*`,
  'gi'
);

function redactDbUrisInText(text: string): string {
  let result = text;
  const matches = scanDbUris(result);
  if (matches.length > 0) {
    let out = '';
    let cursor = 0;
    for (const m of matches) {
      if (m.password !== '***REDACTED***') {
        out += result.slice(cursor, m.passwordStartIndex);
        out += '***REDACTED***';
        cursor = m.passwordEndIndex;
      }
      const scrubbedSuffix = redactUriQuerySecrets(result.slice(m.passwordEndIndex, m.endIndex));
      if (scrubbedSuffix !== result.slice(m.passwordEndIndex, m.endIndex)) {
        out += result.slice(cursor, m.passwordEndIndex);
        out += scrubbedSuffix;
        cursor = m.endIndex;
      }
    }
    if (cursor > 0) {
      result = out + result.slice(cursor);
    }
  }

  // Also scrub sensitive query-string secrets on passwordless DB URIs (no user:pass@)
  if (result.includes('://') && result.includes('?')) {
    result = result.replace(DB_URI_QUERY_SCAN_RE, (uri: string) => redactUriQuerySecrets(uri));
  }

  return result;
}

/**
 * Linear-time PEM private key redactor with NO length cap.
 * Redacts both terminated blocks (`BEGIN ... END`) of any size and unterminated
 * blocks by consuming contiguous base64 body lines following the BEGIN header.
 */
function redactPemBlocks(text: string): string {
  if (!text.includes('-----BEGIN')) {
    return text;
  }

  let out = '';
  let cursor = 0;
  const hasAnyEnd = text.includes('-----END ');
  let lastGenericEndIdx = -2; // -2 = unsearched, -1 = none left
  let lastNextBeginIdx = -2;
  const exactEndCache = new Map<string, number>();
  PEM_BEGIN_MARKER_RE.lastIndex = 0;

  let m: RegExpExecArray | null;
  while ((m = PEM_BEGIN_MARKER_RE.exec(text)) !== null) {
    if (m.index < cursor) {
      continue;
    }
    const start = m.index;
    const afterBegin = start + m[0].length;
    const keyLabel = m[0].slice('-----BEGIN '.length, -'-----'.length);
    const exactEndMarker = `-----END ${keyLabel}-----`;

    // Prefer matching END marker of the same key type anywhere ahead (cached to stay O(n))
    let endIdx = -1;
    let endMarkerLen = exactEndMarker.length;

    if (hasAnyEnd) {
      let cachedExact = exactEndCache.get(exactEndMarker);
      if (cachedExact === undefined) {
        cachedExact = text.indexOf(exactEndMarker, afterBegin);
        exactEndCache.set(exactEndMarker, cachedExact);
      } else if (cachedExact !== -1 && cachedExact < afterBegin) {
        cachedExact = text.indexOf(exactEndMarker, afterBegin);
        exactEndCache.set(exactEndMarker, cachedExact);
      }
      endIdx = cachedExact;

      if (endIdx === -1) {
        if (lastGenericEndIdx === -2 || (lastGenericEndIdx !== -1 && lastGenericEndIdx < afterBegin)) {
          lastGenericEndIdx = text.indexOf('-----END ', afterBegin);
        }
        if (lastGenericEndIdx !== -1) {
          const closingDashes = text.indexOf('-----', lastGenericEndIdx + 9);
          if (closingDashes !== -1) {
            endIdx = lastGenericEndIdx;
            endMarkerLen = closingDashes + 5 - lastGenericEndIdx;
          }
        }
      }
    }

    if (lastNextBeginIdx === -2 || (lastNextBeginIdx !== -1 && lastNextBeginIdx < afterBegin)) {
      lastNextBeginIdx = text.indexOf('-----BEGIN ', afterBegin);
    }
    if (endIdx !== -1 && (lastNextBeginIdx === -1 || endIdx < lastNextBeginIdx)) {
      out += text.slice(cursor, start) + '[REDACTED_PRIVATE_KEY]';
      cursor = endIdx + endMarkerLen;
      PEM_BEGIN_MARKER_RE.lastIndex = cursor;
      continue;
    }

    // Unterminated PEM block: redact through end of line + contiguous base64 body lines
    let blockEnd = text.indexOf('\n', afterBegin);
    if (blockEnd === -1) {
      blockEnd = text.length;
    } else {
      let lineStart = blockEnd + 1;
      while (lineStart < text.length) {
        const nlIdx = text.indexOf('\n', lineStart);
        const lineEnd = nlIdx === -1 ? text.length : nlIdx;
        const trimmedLine = text.slice(lineStart, lineEnd).replace(/\r$/, '').trim();
        if (trimmedLine.length === 0) {
          break;
        }
        const cleanedLine = trimmedLine.replace(/['"`]?[,;)\]}]*$/, '');
        if (!PEM_BASE64_LINE_RE.test(cleanedLine) && !/^(?:Proc-Type|DEK-Info|Version|Comment)\s*:/i.test(trimmedLine)) {
          break;
        }
        blockEnd = lineEnd;
        if (nlIdx === -1) {
          break;
        }
        lineStart = nlIdx + 1;
      }
    }

    out += text.slice(cursor, start) + '[REDACTED_PRIVATE_KEY]';
    cursor = blockEnd;
    PEM_BEGIN_MARKER_RE.lastIndex = cursor;
  }

  return cursor === 0 ? text : out + text.slice(cursor);
}

const PATTERN_REPLACEMENTS: ReadonlyArray<readonly [RegExp, string | ((...args: string[]) => string)]> = [
  // 1. Slack & Discord webhook URLs (strip query strings too)
  [SLACK_WEBHOOK_REGEX, 'https://hooks.slack.com/services/***REDACTED***'],
  [DISCORD_WEBHOOK_REGEX, '$1***REDACTED***'],

  // 2. Anthropic API keys
  [new RegExp(ANTHROPIC_KEY_SOURCE, 'g'), 'sk-ant-***REDACTED***'],

  // 3. OpenAI API keys (modern prefixed and legacy)
  [/(?<![A-Za-z0-9_-])sk-(proj|svcacct|admin)-[A-Za-z0-9_-]{12,}(?![A-Za-z0-9_-])/g, 'sk-$1-***REDACTED***'],
  [new RegExp(OPENAI_KEY_SOURCE, 'g'), (full: string) => (full.startsWith('sk-proj-') ? 'sk-proj-***REDACTED***' : full.startsWith('sk-svcacct-') ? 'sk-svcacct-***REDACTED***' : full.startsWith('sk-admin-') ? 'sk-admin-***REDACTED***' : 'sk-***REDACTED***')],

  // 4. Stripe secret/restricted/webhook keys (allows trailing '_' segments)
  [new RegExp(STRIPE_REDACT_SOURCE, 'g'), '$1***REDACTED***'],
  [/(?<![A-Za-z0-9_])whsec_[A-Za-z0-9]{12,}(?![A-Za-z0-9_])/g, 'whsec_***REDACTED***'],

  // 5. AWS Access Key IDs
  [/(?<![A-Za-z0-9_])(AKIA|ASIA|AROA|AIDA)[A-Z0-9]{16}(?![A-Za-z0-9_])/g, '$1***REDACTED***'],
  [new RegExp(AWS_KEY_SOURCE, 'g'), 'AKIA***REDACTED***'],

  // 6. Google API keys
  [new RegExp(GOOGLE_API_KEY_SOURCE, 'g'), 'AIza***REDACTED***'],

  // 7. GitHub tokens
  [/(?<![A-Za-z0-9_-])github_pat_[A-Za-z0-9_]{20,}(?![A-Za-z0-9_-])/g, 'github_pat_***REDACTED***'],
  [/(?<![A-Za-z0-9_-])(gh[pousr])_[A-Za-z0-9]{20,}(?![A-Za-z0-9_-])/g, '$1_***REDACTED***'],

  // 8. Slack API tokens
  [new RegExp(SLACK_TOKEN_SOURCE, 'g'), (full: string) => `${full.slice(0, 5)}***REDACTED***`],

  // 9. JWTs (must run before generic Discord bot token matching)
  [new RegExp(JWT_SOURCE, 'g'), 'eyJ***REDACTED***'],

  // 10. Discord bot tokens (3 base64/url-safe segments)
  [new RegExp(DISCORD_BOT_TOKEN_SOURCE, 'g'), '***REDACTED_DISCORD_TOKEN***'],

  // 11. Supabase, Hugging Face, and modern AI/SaaS platform tokens
  [/(?<![A-Za-z0-9_-])(sb_secret_|sbp_|npm_|hf_)[A-Za-z0-9_-]{16,}(?![A-Za-z0-9_-])/g, '$1***REDACTED***'],
  [new RegExp(HUGGINGFACE_TOKEN_SOURCE, 'g'), 'hf_***REDACTED***'],
  ...PLATFORM_TOKEN_SPECS.map(
    (spec): readonly [RegExp, string] => [
      new RegExp(spec.source, 'g'),
      `${spec.prefix}***REDACTED***`,
    ]
  ),
  [/(?<![A-Za-z0-9_-])SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}(?![A-Za-z0-9_-])/g, 'SG.***REDACTED***'],

  // 12. Bearer tokens (tightened threshold to 12+ chars to catch shorter live tokens)
  [/\bBearer\s+(?!\*\*\*REDACTED\*\*\*)(?=[A-Za-z0-9._~+/-]*[A-Za-z0-9])[A-Za-z0-9._~+/-]{12,}=*/gi, 'Bearer ***REDACTED***'],
];

function isAlreadyRedacted(value: string): boolean {
  return value.includes('***REDACTED***') || value.includes('[REDACTED_PRIVATE_KEY]');
}

function maskExplicitSecret(secret: string): string {
  if (!secret || isAlreadyRedacted(secret)) {
    return secret;
  }

  if (secret.includes('-----BEGIN') && secret.includes('PRIVATE KEY')) {
    return '[REDACTED_PRIVATE_KEY]';
  }

  const dbRedacted = redactDbUrisInText(secret);
  if (dbRedacted !== secret) {
    return dbRedacted;
  }

  const slackWebhookRedacted = secret.replace(
    SLACK_WEBHOOK_REGEX,
    'https://hooks.slack.com/services/***REDACTED***'
  );
  if (slackWebhookRedacted !== secret) {
    return slackWebhookRedacted;
  }

  const discordWebhookRedacted = secret.replace(DISCORD_WEBHOOK_REGEX, '$1***REDACTED***');
  if (discordWebhookRedacted !== secret) {
    return discordWebhookRedacted;
  }

  for (const prefix of KNOWN_SAFE_PREFIXES) {
    if (secret.startsWith(prefix) && secret.length > prefix.length + 4) {
      return `${prefix}***REDACTED***`;
    }
  }

  // JWT check
  if (/^eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(secret)) {
    return 'eyJ***REDACTED***';
  }

  // Never reveal characters of generic unprefixed passwords/secrets
  return '***REDACTED***';
}

/**
 * Redact explicit secret substrings and known credential/token patterns from text
 * so raw production secrets are never copied into AI fix prompts or UI snippets.
 */
export function redactSecrets(text: string, explicitSecrets?: readonly string[]): string {
  if (!text) {
    return text;
  }

  let output = text;

  if (explicitSecrets && explicitSecrets.length > 0) {
    const uniqueSorted = Array.from(
      new Set(explicitSecrets.filter((s) => typeof s === 'string' && s.length > 0))
    ).sort((a, b) => b.length - a.length);

    for (const secret of uniqueSorted) {
      if (output.includes(secret)) {
        output = output.split(secret).join(maskExplicitSecret(secret));
      }
    }
  }

  output = redactPemBlocks(output);
  output = redactDbUrisInText(output);
  output = output.replace(
    MULTILINE_DB_URI_CONCAT_REGEX,
    (_full: string, prefix: string, concatOp: string, password: string, hostPart: string) =>
      password === '***REDACTED***'
        ? `${prefix}${concatOp}${password}${hostPart}`
        : `${prefix}${concatOp}***REDACTED***${hostPart}`
  );

  for (const [pattern, replacement] of PATTERN_REPLACEMENTS) {
    if (typeof replacement === 'string') {
      output = output.replace(pattern, replacement);
    } else {
      output = output.replace(pattern, replacement);
    }
  }

  output = output.replace(
    GENERIC_SECRET_KV_REGEX,
    (
      full: string,
      prefix: string,
      quote: string | undefined,
      quotedVal: string | undefined,
      unquotedVal: string | undefined
    ) => {
      const val = quotedVal ?? unquotedVal ?? '';
      if (!val || SAFE_KV_VALUE_RE.test(val)) {
        return full;
      }
      if (quote) {
        return `${prefix}${quote}***REDACTED***${quote}`;
      }
      return `${prefix}***REDACTED***`;
    }
  );

  return output;
}

const SEVERITY_ORDER: Readonly<Record<Severity, number>> = {
  critical: 0,
  high: 1,
  medium: 2,
  info: 3,
};

const SEVERITY_SECTIONS: readonly Severity[] = ['critical', 'high', 'medium', 'info'];

/**
 * Choose a Markdown code fence that cannot collide with backticks inside `content`.
 */
export function chooseFence(content: string): string {
  return content.includes('```') ? '~~~~' : '```';
}

/**
 * Wrap `value` in an inline Markdown code span using a non-colliding backtick delimiter.
 */
export function formatInlineCode(value: string): string {
  const singleLine = value.replace(/\r?\n/g, ' ').trim();
  const longestRun = (singleLine.match(/`+/g) ?? []).reduce(
    (max, run) => Math.max(max, run.length),
    0
  );
  const fence = '`'.repeat(longestRun + 1);
  const needsPadding = singleLine.startsWith('`') || singleLine.endsWith('`');
  return needsPadding ? `${fence} ${singleLine} ${fence}` : `${fence}${singleLine}${fence}`;
}

/**
 * Sort findings deterministically by severity (`critical` -> `high` -> `medium`),
 * then `relativePath`, `line`, `column`, `ruleId`, and `filePath`.
 */
export function sortFindingsByPriority(findings: readonly Finding[]): Finding[] {
  return [...findings].sort((a, b) => {
    const sevDiff = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
    if (sevDiff !== 0) {
      return sevDiff;
    }
    if (a.relativePath !== b.relativePath) {
      return a.relativePath < b.relativePath ? -1 : 1;
    }
    if (a.line !== b.line) {
      return a.line - b.line;
    }
    if (a.column !== b.column) {
      return a.column - b.column;
    }
    if (a.ruleId !== b.ruleId) {
      return a.ruleId < b.ruleId ? -1 : 1;
    }
    if (a.filePath !== b.filePath) {
      return a.filePath < b.filePath ? -1 : 1;
    }
    return 0;
  });
}

function extractHowToFixSection(fixPrompt: string): string | undefined {
  const match = fixPrompt.match(
    /(?:^|\r?\n)###\s+How to Fix\s*\r?\n([\s\S]*?)(?=\r?\n###\s+|\r?\nPlease update\s+`|$)/
  );
  const body = match?.[1]?.trim();
  return body && body.length > 0 ? body : undefined;
}

/**
 * Resolve the concise remediation guidance for a finding from the rule catalog,
 * falling back to the `### How to Fix` section of `finding.fixPrompt` or `finding.message`.
 */
export function resolveFindingRemediation(finding: Finding): string {
  const customRemediation = finding.remediation?.trim();
  if (customRemediation) {
    return customRemediation;
  }
  const ruleTemplate = getRuleById(finding.ruleId)?.fixPromptTemplate?.trim();
  if (ruleTemplate) {
    return ruleTemplate;
  }
  const extracted = extractHowToFixSection(finding.fixPrompt);
  if (extracted) {
    return extracted;
  }
  const fallbackPrompt = finding.fixPrompt.trim();
  if (fallbackPrompt) {
    return fallbackPrompt;
  }
  return finding.message.trim();
}

/**
 * Resolve the root cause explanation for a finding.
 */
export function resolveFindingRootCause(finding: Finding): string {
  const explanation = finding.explanation.trim();
  if (explanation) {
    return explanation;
  }
  return finding.message.trim();
}

/**
 * Build a concise, actionable, secret-redacted prompt ready to paste into Cursor,
 * Claude, GitHub Copilot, or ChatGPT to remediate a ShipSafe finding.
 */
export function buildFixPrompt(params: BuildFixPromptParams): string {
  const {
    rule,
    relativePath,
    line,
    snippet,
    explicitSecrets,
    extraContext,
    explanationOverride,
    fixPromptTemplateOverride,
  } = params;
  const safeLine = Math.max(1, Math.floor(line));
  const safeSnippet = redactSecrets(snippet.trim(), explicitSecrets);
  const fence = chooseFence(safeSnippet);
  const explanationText = redactSecrets(
    (explanationOverride?.trim() || rule.explanation.trim()),
    explicitSecrets
  );
  const howToFixText = redactSecrets(
    (fixPromptTemplateOverride?.trim() || rule.fixPromptTemplate.trim()),
    explicitSecrets
  );

  const sections: string[] = [
    'Fix the following security vulnerability detected by ShipSafe:',
    '',
    `- **Rule**: \`[${rule.id}]\` ${rule.title} (${rule.severity.toUpperCase()})`,
    `- **File**: \`${relativePath}\` (line ${safeLine})`,
    '',
    '### Flagged Code (redacted)',
    fence,
    safeSnippet || '(line content unavailable)',
    fence,
    '',
    '### Why This Is Risky',
    explanationText,
    '',
    '### How to Fix',
    howToFixText,
  ];

  if (extraContext && extraContext.trim().length > 0) {
    const safeExtra = redactSecrets(extraContext.trim(), explicitSecrets);
    sections.push('', '### Additional Context', safeExtra);
  }

  sections.push(
    '',
    `Please update \`${relativePath}\` around line ${safeLine} to fix this issue securely while preserving existing functionality and never hardcoding secrets.`
  );

  return sections.join('\n');
}

/**
 * Build a combined, secret-redacted master AI fix prompt covering all findings
 * from a ShipSafe scan result, ordered strictly by severity (`CRITICAL` -> `HIGH` -> `MEDIUM`).
 */
export function buildMasterFixPrompt(scanResult: ScanResult): string {
  const { findings, score } = scanResult;
  const verdict = getScoreVerdict(score.score, scanResult.filesScanned);
  const incompleteText = formatIncompleteCoverageText(scanResult.skipReasons);

  if (scanResult.filesScanned <= 0 && findings.length === 0) {
    const coverageNote = formatUnassessedCoverageText(
      scanResult.filesSkipped,
      scanResult.skipReasons
    );
    return redactSecrets(
      [
        'ShipSafe Security Scan: Workspace not assessed (0 eligible files scanned).',
        '',
        `- **Launch Readiness Status**: ${verdict.label}`,
        '- **Files Scanned**: 0',
        `- **Coverage**: ${coverageNote}`,
        '- **Findings**: 0 detected in scanned scope',
        '',
        'No eligible files were scanned — review `.gitignore` rules or files exceeding the 500 KB per-file limit before treating this workspace as clean.',
      ].join('\n')
    );
  }

  if (findings.length === 0) {
    const lines = [
      'ShipSafe Security Scan: No security vulnerabilities detected.',
      '',
      `- **Launch Readiness Score**: ${score.score}/100 (${verdict.label})`,
      `- **Files Scanned**: ${scanResult.filesScanned}`,
    ];
    if (incompleteText) {
      lines.push(`- **Coverage Warning**: Incomplete scan — ${incompleteText}`);
    }
    lines.push(
      '- **Findings**: 0 total (0 critical, 0 high, 0 medium)',
      '',
      incompleteText
        ? `No issues were detected in the scanned files, but ${incompleteText} could not be assessed.`
        : 'Your workspace is clean — no remediation is required.'
    );
    return redactSecrets(lines.join('\n'));
  }

  const orderedFindings = sortFindingsByPriority(findings);
  const lines: string[] = [
    '# ShipSafe Master AI Fix Prompt',
    '',
    `- **Launch Readiness Score**: ${score.score}/100 (${verdict.label})`,
    `- **Findings**: ${score.totalFindings} total (${score.criticalCount} critical, ${score.highCount} high, ${score.mediumCount} medium)`,
    `- **Files Scanned**: ${scanResult.filesScanned}`,
    ...(incompleteText ? [`- **Coverage Warning**: Incomplete scan — ${incompleteText}`] : []),
    '',
    '## Instructions for Cursor Composer / Claude Code / ChatGPT',
    '- Fix every listed vulnerability in strict priority order (`CRITICAL` -> `HIGH` -> `MEDIUM`) without breaking existing app functionality.',
    '- Move hardcoded secrets and credentials into server-side environment variables (`process.env.*`).',
    '- Ensure `.env` (and `.env*.local`) is excluded in `.gitignore`, keeping only placeholder templates in `.env.example`.',
    '- Never prefix secret environment variables with `NEXT_PUBLIC_` or `VITE_` so secrets are never exposed to client bundles.',
  ];

  let itemNumber = 0;

  for (const severity of SEVERITY_SECTIONS) {
    const group = orderedFindings.filter((finding) => finding.severity === severity);
    if (group.length === 0) {
      continue;
    }

    lines.push('', `## ${severity.toUpperCase()}`);

    for (const finding of group) {
      itemNumber++;
      const safeLine = Math.max(1, Math.floor(finding.line));
      const safeSnippet = redactSecrets(finding.snippet.trim());
      const fence = chooseFence(safeSnippet);
      const safeTitle = finding.title.replace(/\r?\n/g, ' ').trim();
      const rootCause = redactSecrets(resolveFindingRootCause(finding))
        .replace(/\r?\n/g, ' ')
        .trim();
      const remediation = redactSecrets(resolveFindingRemediation(finding))
        .replace(/\r?\n/g, ' ')
        .trim();

      lines.push(
        '',
        `### ${itemNumber}. [${finding.ruleId}] ${safeTitle}`,
        `- **File**: ${formatInlineCode(finding.relativePath)} (line ${safeLine})`,
        fence,
        safeSnippet || '(line content unavailable)',
        fence,
        `- **Root Cause**: ${rootCause}`,
        `- **Remediation**: ${remediation}`
      );
    }
  }

  return redactSecrets(lines.join('\n').trimEnd());
}
