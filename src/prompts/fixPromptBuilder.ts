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
  'SG.',
  'AIza',
  'AKIA',
  'ASIA',
  'AROA',
  'AIDA',
  'sk-',
];

const DB_URI_REGEX =
  /((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?|amqps?|mssql|cockroachdb):\/\/[^:\s\/'"`]+:)([^\s\/'"`]+)(@[^@\s'"`]+)/gi;

const SLACK_WEBHOOK_REGEX =
  /https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9_-]+(?:\/[A-Za-z0-9_-]+)*/gi;

const DISCORD_WEBHOOK_REGEX =
  /(https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/)\d+\/[A-Za-z0-9_-]+/gi;

const PEM_BLOCK_REGEX =
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]{0,16384}?-----END [A-Z0-9 ]*PRIVATE KEY-----/g;

const PEM_INLINE_REGEX = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[^\r\n]*/g;

const PATTERN_REPLACEMENTS: ReadonlyArray<readonly [RegExp, string | ((...args: string[]) => string)]> = [
  // 1. Database / broker URI credentials
  [
    DB_URI_REGEX,
    (_full: string, prefix: string, password: string, hostPart: string) =>
      password === '***REDACTED***' ? `${prefix}${password}${hostPart}` : `${prefix}***REDACTED***${hostPart}`,
  ],

  // 2. Slack & Discord webhook URLs
  [SLACK_WEBHOOK_REGEX, 'https://hooks.slack.com/services/***REDACTED***'],
  [DISCORD_WEBHOOK_REGEX, '$1***REDACTED***'],

  // 3. Anthropic API keys
  [/(?<![A-Za-z0-9_-])sk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{12,}(?![A-Za-z0-9_-])/g, 'sk-ant-***REDACTED***'],

  // 4. OpenAI API keys (modern prefixed and legacy)
  [/(?<![A-Za-z0-9_-])sk-(proj|svcacct|admin)-[A-Za-z0-9_-]{12,}(?![A-Za-z0-9_-])/g, 'sk-$1-***REDACTED***'],
  [/(?<![A-Za-z0-9_-])sk-[A-Za-z0-9]{20,}(?![A-Za-z0-9_-])/g, 'sk-***REDACTED***'],

  // 5. Stripe secret/restricted/webhook keys
  [/(?<![A-Za-z0-9_])([rs]k_(?:live|test)_)[A-Za-z0-9]{10,}(?![A-Za-z0-9_])/g, '$1***REDACTED***'],
  [/(?<![A-Za-z0-9_])whsec_[A-Za-z0-9]{12,}(?![A-Za-z0-9_])/g, 'whsec_***REDACTED***'],

  // 6. AWS Access Key IDs
  [/(?<![A-Za-z0-9_])(AKIA|ASIA|AROA|AIDA)[A-Z0-9]{16}(?![A-Za-z0-9_])/g, '$1***REDACTED***'],

  // 7. Google API keys
  [/(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{25,}(?![A-Za-z0-9_-])/g, 'AIza***REDACTED***'],

  // 8. GitHub tokens
  [/(?<![A-Za-z0-9_-])github_pat_[A-Za-z0-9_]{20,}(?![A-Za-z0-9_-])/g, 'github_pat_***REDACTED***'],
  [/(?<![A-Za-z0-9_-])(gh[pousr])_[A-Za-z0-9]{20,}(?![A-Za-z0-9_-])/g, '$1_***REDACTED***'],

  // 9. Slack API tokens
  [/(?<![A-Za-z0-9_-])(xox[baprs])-[A-Za-z0-9-]{10,}(?![A-Za-z0-9_-])/g, '$1-***REDACTED***'],

  // 10. JWTs (must run before generic Discord bot token matching)
  [/(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}(?![A-Za-z0-9_-])/g, 'eyJ***REDACTED***'],

  // 11. Discord bot tokens (3 base64/url-safe segments)
  [/(?<![A-Za-z0-9_-])[MNO][A-Za-z0-9_-]{22,}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{25,}(?![A-Za-z0-9_-])/g, '***REDACTED_DISCORD_TOKEN***'],

  // 12. Other common developer platform tokens
  [/(?<![A-Za-z0-9_-])(sb_secret_|sbp_|npm_|hf_)[A-Za-z0-9_-]{16,}(?![A-Za-z0-9_-])/g, '$1***REDACTED***'],
  [/(?<![A-Za-z0-9_-])SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}(?![A-Za-z0-9_-])/g, 'SG.***REDACTED***'],
  [/\bBearer\s+[A-Za-z0-9._~+/-]{20,}=*/gi, 'Bearer ***REDACTED***'],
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

  const dbRedacted = secret.replace(
    DB_URI_REGEX,
    (_full: string, prefix: string, _password: string, hostPart: string) =>
      `${prefix}***REDACTED***${hostPart}`
  );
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

  if (output.includes('-----BEGIN')) {
    if (output.includes('-----END')) {
      output = output.replace(PEM_BLOCK_REGEX, '[REDACTED_PRIVATE_KEY]');
    }
    output = output.replace(PEM_INLINE_REGEX, '[REDACTED_PRIVATE_KEY]');
  }

  for (const [pattern, replacement] of PATTERN_REPLACEMENTS) {
    if (typeof replacement === 'string') {
      output = output.replace(pattern, replacement);
    } else {
      output = output.replace(pattern, replacement);
    }
  }

  return output;
}

const SEVERITY_ORDER: Readonly<Record<Severity, number>> = {
  critical: 0,
  high: 1,
  medium: 2,
};

const SEVERITY_SECTIONS: readonly Severity[] = ['critical', 'high', 'medium'];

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
