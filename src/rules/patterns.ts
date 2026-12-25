/**
 * Canonical, ReDoS-safe secret & URI detection patterns shared across
 * scanner rules, redaction/prompt builders, and the Git pre-commit guard.
 */

/** Supported database & message-broker URI schemes. */
export const DB_URI_SCHEMES: readonly string[] = [
  'postgres',
  'postgresql',
  'mysql',
  'mongodb',
  'mongodb+srv',
  'redis',
  'rediss',
  'amqp',
  'amqps',
  'mssql',
  'cockroachdb',
];

export const DB_URI_SCHEMES_SOURCE =
  'postgres(?:ql)?|mysql|mongodb(?:\\+srv)?|rediss?|amqps?|mssql|cockroachdb';

/** Sensitive query parameter names redacted from database/broker connection URIs. */
export const SENSITIVE_QUERY_PARAM_SOURCE =
  'password|sslpassword|passwd|pwd|pass|secret|token|auth|key|apikey|api_key|access_token|client_secret';

const URI_QUERY_SECRET_RE = new RegExp(
  `([?&](?:${SENSITIVE_QUERY_PARAM_SOURCE})=)([^&#\\s'"\`<>\\)\\],;]+)`,
  'gi'
);

/**
 * Redact sensitive query parameter values (e.g., `?sslpassword=...`, `&token=...`)
 * inside a URI substring while leaving non-sensitive params (e.g., `sslmode=require`) intact.
 */
export function redactUriQuerySecrets(uriSuffix: string): string {
  const qIdx = uriSuffix.indexOf('?');
  if (qIdx === -1) {
    return uriSuffix;
  }
  const head = uriSuffix.slice(0, qIdx);
  const queryAndRest = uriSuffix.slice(qIdx);
  const hashIdx = queryAndRest.indexOf('#');
  const queryPart = hashIdx === -1 ? queryAndRest : queryAndRest.slice(0, hashIdx);
  const fragmentPart = hashIdx === -1 ? '' : queryAndRest.slice(hashIdx);
  const scrubbed = queryPart.replace(
    URI_QUERY_SECRET_RE,
    (full: string, prefix: string, value: string) =>
      value === '***REDACTED***' ? full : `${prefix}***REDACTED***`
  );
  return `${head}${scrubbed}${fragmentPart}`;
}

export const OPENAI_KEY_SOURCE =
  '(?<![A-Za-z0-9_-])(sk-(?:(?:proj|svcacct|admin)-([A-Za-z0-9_-]{12,})|(?!ant-|proj-|svcacct-|admin-|or-)([A-Za-z0-9]{20,})))(?![A-Za-z0-9_-])';

export const ANTHROPIC_KEY_SOURCE =
  '(?<![A-Za-z0-9_-])(sk-ant-(?:api\\d{2}-)?([A-Za-z0-9_-]{12,}))(?![A-Za-z0-9_-])';

/**
 * Stripe live/restricted keys (`sk_live_...`, `rk_live_...`).
 * Allows `_` inside the body so keys with trailing `_extra` suffixes are still caught & redacted.
 */
export const STRIPE_KEY_SOURCE =
  '(?<![A-Za-z0-9_])((?:sk|rk)_live_([A-Za-z0-9_]{12,}))(?![A-Za-z0-9-])';

/** Stripe/test secret/restricted key pattern for redaction. */
export const STRIPE_REDACT_SOURCE =
  '(?<![A-Za-z0-9_])([rs]k_(?:live|test)_)([A-Za-z0-9_]{10,})(?![A-Za-z0-9-])';

export const AWS_KEY_SOURCE =
  '(?<![A-Za-z0-9_])(AKIA([0-9A-Z]{16}))(?![A-Za-z0-9_])';

export const AWS_SECRET_KEY_ASSIGN_SOURCE =
  '(?<![A-Za-z0-9_])([\'"]?(?:AWS_SECRET_ACCESS_KEY|aws_secret_access_key|secretAccessKey|secret_access_key)[\'"]?\\s*(?::|=(?!=))\\s*)(?:([\'\"`])([A-Za-z0-9/+=]{32,48})\\2|([A-Za-z0-9/+=]{36,48})(?=[\\s#;,)}\\]\\r\\n]|$))';

export const GOOGLE_API_KEY_SOURCE =
  '(?<![A-Za-z0-9_-])(AIza([0-9A-Za-z_-]{35}))(?![A-Za-z0-9_-])';

export const HUGGINGFACE_TOKEN_SOURCE =
  '(?<![A-Za-z0-9_-])(hf_([A-Za-z0-9]{18,}))(?![A-Za-z0-9_-])';

export const GITHUB_PAT_SOURCE =
  '(?<![A-Za-z0-9_-])(?:(gh[pousr]_([A-Za-z0-9]{20,}))|(github_pat_([A-Za-z0-9_]{20,})))(?![A-Za-z0-9_-])';

export const SUPABASE_OPAQUE_SOURCE =
  '(?<![A-Za-z0-9_-])((?:sb_secret_|sbp_)([A-Za-z0-9_-]{16,}))(?![A-Za-z0-9_-])';

export const JWT_SOURCE =
  '(?<![A-Za-z0-9_-])((eyJ[A-Za-z0-9_-]{6,})\\.(eyJ[A-Za-z0-9_-]{6,})\\.([A-Za-z0-9_-]{6,}))(?![A-Za-z0-9_-])';

export const SLACK_TOKEN_SOURCE =
  '(?<![A-Za-z0-9_-])(xox[baprs]-([A-Za-z0-9-]{10,}))(?![A-Za-z0-9_-])';

export const SLACK_WEBHOOK_SOURCE =
  'https://hooks\\.slack\\.com/services/([A-Za-z0-9_-]+)/([A-Za-z0-9_-]+)/([A-Za-z0-9_-]+)(?:\\?[^\\s\'"`<>\\)\\],;]*)?';

export const DISCORD_WEBHOOK_SOURCE =
  'https://(?:ptb\\.|canary\\.)?discord(?:app)?\\.com/api/webhooks/(\\d{8,22})/([A-Za-z0-9_-]{16,})(?:\\?[^\\s\'"`<>\\)\\],;]*)?';

export const DISCORD_BOT_TOKEN_SOURCE =
  '(?<![A-Za-z0-9_-])([MNO][A-Za-z0-9_-]{22,28})\\.([A-Za-z0-9_-]{6})\\.([A-Za-z0-9_-]{25,45})(?![A-Za-z0-9_-])';

/** High-precision modern AI & SaaS platform tokens (SS-SEC-013). */
export const STRIPE_WEBHOOK_SOURCE =
  '(?<![A-Za-z0-9_])(whsec_([A-Za-z0-9]{16,}))(?![A-Za-z0-9_])';

export const RESEND_KEY_SOURCE =
  '(?<![A-Za-z0-9_-])(re_([A-Za-z0-9_]{16,}))(?![A-Za-z0-9_-])';

export const REPLICATE_TOKEN_SOURCE =
  '(?<![A-Za-z0-9_-])(r8_([A-Za-z0-9]{20,}))(?![A-Za-z0-9_-])';

export const GROQ_KEY_SOURCE =
  '(?<![A-Za-z0-9_-])(gsk_([A-Za-z0-9]{20,}))(?![A-Za-z0-9_-])';

export const OPENROUTER_KEY_SOURCE =
  '(?<![A-Za-z0-9_-])(sk-or-v1-([A-Za-z0-9]{20,}))(?![A-Za-z0-9_-])';

export const VERCEL_TOKEN_SOURCE =
  '(?<![A-Za-z0-9_-])((?:vca|vcp|vercel)_([A-Za-z0-9_-]{20,}))(?![A-Za-z0-9_-])';

export const SENDGRID_KEY_SOURCE =
  '(?<![A-Za-z0-9_-])(SG\\.([A-Za-z0-9_-]{16,})\\.([A-Za-z0-9_-]{16,}))(?![A-Za-z0-9_-])';

export const NPM_TOKEN_SOURCE =
  '(?<![A-Za-z0-9_-])(npm_([A-Za-z0-9]{20,}))(?![A-Za-z0-9_-])';

/** Vendor token specifications used by both scanner rule `SS-SEC-013` and pre-commit hook. */
export interface PlatformTokenSpec {
  readonly key: string;
  readonly label: string;
  readonly prefix: string;
  readonly source: string;
  readonly envHint: string;
}

export const PLATFORM_TOKEN_SPECS: readonly PlatformTokenSpec[] = [
  {
    key: 'stripe-webhook',
    label: 'Stripe Webhook Secret',
    prefix: 'whsec_',
    source: STRIPE_WEBHOOK_SOURCE,
    envHint: 'process.env.STRIPE_WEBHOOK_SECRET',
  },
  {
    key: 'resend',
    label: 'Resend API Key',
    prefix: 're_',
    source: RESEND_KEY_SOURCE,
    envHint: 'process.env.RESEND_API_KEY',
  },
  {
    key: 'replicate',
    label: 'Replicate API Token',
    prefix: 'r8_',
    source: REPLICATE_TOKEN_SOURCE,
    envHint: 'process.env.REPLICATE_API_TOKEN',
  },
  {
    key: 'groq',
    label: 'Groq API Key',
    prefix: 'gsk_',
    source: GROQ_KEY_SOURCE,
    envHint: 'process.env.GROQ_API_KEY',
  },
  {
    key: 'openrouter',
    label: 'OpenRouter API Key',
    prefix: 'sk-or-v1-',
    source: OPENROUTER_KEY_SOURCE,
    envHint: 'process.env.OPENROUTER_API_KEY',
  },
  {
    key: 'vercel',
    label: 'Vercel Access Token',
    prefix: 'vca_',
    source: VERCEL_TOKEN_SOURCE,
    envHint: 'process.env.VERCEL_TOKEN',
  },
  {
    key: 'sendgrid',
    label: 'SendGrid API Key',
    prefix: 'SG.',
    source: SENDGRID_KEY_SOURCE,
    envHint: 'process.env.SENDGRID_API_KEY',
  },
  {
    key: 'npm',
    label: 'npm Access Token',
    prefix: 'npm_',
    source: NPM_TOKEN_SOURCE,
    envHint: 'process.env.NPM_TOKEN',
  },
];

/** Parsed DB/broker URI match produced by the linear scanner {@link scanDbUris}. */
export interface ParsedDbUriMatch {
  readonly fullUri: string;
  readonly scheme: string;
  readonly username: string;
  readonly password: string;
  readonly hostAndPath: string;
  readonly host: string;
  readonly startIndex: number;
  readonly endIndex: number;
  readonly passwordStartIndex: number;
  readonly passwordEndIndex: number;
}

const DB_SCHEME_LOOKUP = new Set(DB_URI_SCHEMES);
const SCHEME_PREFIX_RE = new RegExp(`(?:^|[^A-Za-z0-9+.-])(${DB_URI_SCHEMES_SOURCE}):\\/\\/`, 'gi');

function isUriStopChar(ch: string): boolean {
  return (
    ch === ' ' ||
    ch === '\t' ||
    ch === '\r' ||
    ch === '\n' ||
    ch === '"' ||
    ch === "'" ||
    ch === '`' ||
    ch === '<' ||
    ch === '>' ||
    ch === ')' ||
    ch === ']' ||
    ch === ',' ||
    ch === ';'
  );
}

/**
 * Linear-time, ReDoS-safe scanner for database & broker connection URIs with
 * embedded credentials. Correctly handles `@`, `:`, and `/` inside passwords
 * by splitting authority on the LAST `@` inside the token before host path termination.
 */
export function scanDbUris(text: string): ParsedDbUriMatch[] {
  if (!text || !text.includes('://')) {
    return [];
  }

  const results: ParsedDbUriMatch[] = [];
  SCHEME_PREFIX_RE.lastIndex = 0;

  let m: RegExpExecArray | null;
  let cachedRunEnd = -1;
  while ((m = SCHEME_PREFIX_RE.exec(text)) !== null) {
    const schemeRaw = m[1];
    const schemeLower = schemeRaw.toLowerCase();
    if (!DB_SCHEME_LOOKUP.has(schemeLower)) {
      continue;
    }

    const uriStart = m.index + (m[0].length - schemeRaw.length - 3);
    const afterScheme = uriStart + schemeRaw.length + 3;

    let end: number;
    if (uriStart < cachedRunEnd) {
      // Skip overlapping scheme markers inside an already-scanned unbroken token (keeps O(n))
      continue;
    } else {
      end = afterScheme;
      while (end < text.length && !isUriStopChar(text[end])) {
        end++;
      }
      cachedRunEnd = end;
    }

    if (end <= afterScheme) {
      continue;
    }

    // Cap authority scan window to keep pathological chained `postgres://a:b@` strictly linear
    const maxTokenEnd = Math.min(end, afterScheme + 2048);
    const rest = text.slice(afterScheme, maxTokenEnd);
    // Find the last '@' that separates user:pass from a plausible host (not inside path/query)
    const firstQueryIdx = rest.indexOf('?');
    const firstHashIdx = rest.indexOf('#');
    let authoritySearchEnd = rest.length;
    if (firstQueryIdx !== -1 && firstQueryIdx < authoritySearchEnd) {
      authoritySearchEnd = firstQueryIdx;
    }
    if (firstHashIdx !== -1 && firstHashIdx < authoritySearchEnd) {
      authoritySearchEnd = firstHashIdx;
    }

    const searchSlice = rest.slice(0, authoritySearchEnd);
    const atIdx = searchSlice.lastIndexOf('@');
    if (atIdx <= 0) {
      continue;
    }

    const userInfo = rest.slice(0, atIdx);
    const colonIdx = userInfo.indexOf(':');
    if (colonIdx <= 0 || colonIdx === userInfo.length - 1) {
      continue;
    }

    const username = userInfo.slice(0, colonIdx);
    if (username.includes('/')) {
      continue;
    }

    const password = userInfo.slice(colonIdx + 1);
    const hostAndPath = rest.slice(atIdx + 1);
    if (!hostAndPath) {
      continue;
    }

    const host = hostAndPath.split(/[/:?#]/)[0] ?? '';
    if (!host || !/^(?:[A-Za-z0-9._-]+|\[[0-9a-fA-F:]+\]|\$\{[^}]+\}|<[^>]+>|\{\{[^}]+\}\})$/.test(host)) {
      continue;
    }

    results.push({
      fullUri: text.slice(uriStart, maxTokenEnd),
      scheme: schemeRaw,
      username,
      password,
      hostAndPath,
      host,
      startIndex: uriStart,
      endIndex: maxTokenEnd,
      passwordStartIndex: afterScheme + colonIdx + 1,
      passwordEndIndex: afterScheme + atIdx,
    });
  }

  return results;
}
