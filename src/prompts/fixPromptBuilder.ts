import type { Rule } from '../types';

/** Parameters required to construct a redacted, ready-to-paste AI fix prompt. */
export interface BuildFixPromptParams {
  readonly rule: Rule;
  readonly relativePath: string;
  readonly line: number;
  readonly snippet: string;
  readonly explicitSecrets?: readonly string[];
  readonly extraContext?: string;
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

function chooseFence(content: string): string {
  return content.includes('```') ? '~~~~' : '```';
}

/**
 * Build a concise, actionable, secret-redacted prompt ready to paste into Cursor,
 * Claude, GitHub Copilot, or ChatGPT to remediate a ShipSafe finding.
 */
export function buildFixPrompt(params: BuildFixPromptParams): string {
  const { rule, relativePath, line, snippet, explicitSecrets, extraContext } = params;
  const safeLine = Math.max(1, Math.floor(line));
  const safeSnippet = redactSecrets(snippet.trim(), explicitSecrets);
  const fence = chooseFence(safeSnippet);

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
    rule.explanation.trim(),
    '',
    '### How to Fix',
    rule.fixPromptTemplate.trim(),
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
