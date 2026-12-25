import type { Rule, RuleContext, RuleMatch } from '../types';
import {
  getCommentMaskedContent,
  isDotEnvFile,
  isDocDbPasswordOnSafeHost,
  isPlaceholderSecret,
  matchAllSafe,
  offsetRangeToLocation,
  shouldSkipSecretRule,
  sortRuleMatches,
} from './helpers';
import {
  ANTHROPIC_KEY_SOURCE,
  AWS_KEY_SOURCE,
  AWS_SECRET_KEY_ASSIGN_SOURCE,
  DISCORD_BOT_TOKEN_SOURCE,
  DISCORD_WEBHOOK_SOURCE,
  GITHUB_PAT_SOURCE,
  GOOGLE_API_KEY_SOURCE,
  HUGGINGFACE_TOKEN_SOURCE,
  JWT_SOURCE,
  OPENAI_KEY_SOURCE,
  PLATFORM_TOKEN_SPECS,
  SLACK_TOKEN_SOURCE,
  SLACK_WEBHOOK_SOURCE,
  STRIPE_KEY_SOURCE,
  SUPABASE_OPAQUE_SOURCE,
  scanDbUris,
} from './patterns';

const OPENAI_KEY_RE = new RegExp(OPENAI_KEY_SOURCE, 'g');

const ANTHROPIC_KEY_RE = new RegExp(ANTHROPIC_KEY_SOURCE, 'g');

const STRIPE_KEY_RE = new RegExp(STRIPE_KEY_SOURCE, 'g');

const AWS_KEY_RE = new RegExp(AWS_KEY_SOURCE, 'g');

const AWS_SECRET_KEY_RE = new RegExp(AWS_SECRET_KEY_ASSIGN_SOURCE, 'g');

const JWT_RE = new RegExp(JWT_SOURCE, 'g');

const SUPABASE_OPAQUE_RE = new RegExp(SUPABASE_OPAQUE_SOURCE, 'g');

const SUPABASE_ENV_ASSIGN_RE =
  /^\s*(?:export\s+)?(SUPABASE_SERVICE_ROLE_KEY|SUPABASE_JWT_SECRET)\s*=\s*(.+?)\s*$/;

const SUPABASE_CODE_LITERAL_RE =
  /(?<![A-Za-z0-9_])(?:['"]?(?:SUPABASE_SERVICE_ROLE_KEY|SUPABASE_JWT_SECRET)['"]?\s*(?::|=(?!=)|\|\||\?\?)|process\.env\[['"]SUPABASE_(?:SERVICE_ROLE_KEY|JWT_SECRET)['"]\]\s*(?:=(?!=)|\|\||\?\?))\s*(['"`])([^'"`\r\n]{8,})\1/g;

const GOOGLE_API_KEY_RE = new RegExp(GOOGLE_API_KEY_SOURCE, 'g');

const HUGGINGFACE_TOKEN_RE = new RegExp(HUGGINGFACE_TOKEN_SOURCE, 'g');

const GITHUB_PAT_RE = new RegExp(GITHUB_PAT_SOURCE, 'g');

const MAX_PEM_BLOCK_BODY_CHARS = 64 * 1024;

const PEM_BEGIN_RE =
  /-----BEGIN ((?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY)-----/g;

const PEM_TRUNCATED_RE =
  /-----BEGIN (?:(?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY)-----([^\r\n]*(?:\r?\n[^\r\n]+){0,3})/g;

const SLACK_TOKEN_RE = new RegExp(SLACK_TOKEN_SOURCE, 'g');

const SLACK_WEBHOOK_RE = new RegExp(SLACK_WEBHOOK_SOURCE, 'gi');

const DISCORD_WEBHOOK_RE = new RegExp(DISCORD_WEBHOOK_SOURCE, 'gi');

const DISCORD_BOT_TOKEN_RE = new RegExp(DISCORD_BOT_TOKEN_SOURCE, 'g');

function decodeBase64Url(segment: string): string | null {
  try {
    const normalized = segment.replace(/-/g, '+').replace(/_/g, '/');
    const padLen = (4 - (normalized.length % 4)) % 4;
    const padded = normalized + '='.repeat(padLen);
    return Buffer.from(padded, 'base64').toString('utf8');
  } catch {
    return null;
  }
}

function parseJwtRole(payloadB64Url: string): string | null {
  const decoded = decodeBase64Url(payloadB64Url);
  if (!decoded) {
    return null;
  }
  try {
    const parsed = JSON.parse(decoded) as unknown;
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      const role = (parsed as Record<string, unknown>).role;
      return typeof role === 'string' ? role : null;
    }
  } catch {
    // Non-JSON payload
  }
  return null;
}

function unquoteSimple(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.length >= 2) {
    const first = trimmed[0];
    const last = trimmed[trimmed.length - 1];
    if ((first === '"' && last === '"') || (first === "'" && last === "'")) {
      return trimmed.slice(1, -1);
    }
  }
  return trimmed;
}

function hasRealPemMaterial(rawBody: string): boolean {
  // If the text immediately after `-----BEGIN ...-----` on the same line closes a regex or
  // string literal (e.g., `/-----BEGIN RSA PRIVATE KEY-----/,`), only inspect that same line.
  const firstRawNewline = rawBody.search(/\r?\n/);
  const sameLineTail = (firstRawNewline === -1 ? rawBody : rawBody.slice(0, firstRawNewline)).trim();
  const effectiveRaw =
    firstRawNewline !== -1 && /(?:^\/|['"`])[,;)\]}]*$/.test(sameLineTail)
      ? sameLineTail
      : rawBody;

  const normalized = effectiveRaw.replace(/\\r|\\n/g, '\n');
  const lines = normalized
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(
      (l) =>
        l.length > 0 &&
        !/^(?:Proc-Type|DEK-Info|Version|Comment)\s*:/i.test(l)
    );
  const compact = lines.join('');
  if (compact.length < 16) {
    return false;
  }
  if (
    /(?:YOUR[_-]?KEY|YOUR[_-]?PRIVATE[_-]?KEY|EXAMPLE|PLACEHOLDER|REDACTED|INSERT[_-]|CHANGEME|DUMMY|SAMPLE|FAKE|XXXX)/i.test(
      compact
    )
  ) {
    return false;
  }

  const base64Lines = lines
    .map((l) => l.replace(/['"`]?[;,]?$/, ''))
    .filter((l) => /^[A-Za-z0-9+/]{16,}={0,2}$/.test(l));
  if (base64Lines.length === 0) {
    return false;
  }

  return new Set(base64Lines.join('')).size >= 6;
}

function isDiscordTokenContext(content: string, startIdx: number, endIdx: number, seg1: string): boolean {
  const decodedId = decodeBase64Url(seg1);
  if (decodedId && /^\d{15,22}$/.test(decodedId)) {
    return true;
  }

  const prev = startIdx > 0 ? content[startIdx - 1] : '';
  const next = endIdx < content.length ? content[endIdx] : '';
  const inQuotes =
    (prev === '"' || prev === "'" || prev === '`') &&
    (next === '"' || next === "'" || next === '`');

  const prefixSlice = content.slice(Math.max(0, startIdx - 16), startIdx);
  const afterAssignOrBot = /(?:=|:|\bBot)\s*['"`]?$/i.test(prefixSlice);

  if (!inQuotes && !afterAssignOrBot) {
    return false;
  }

  // Ensure synthetic test token doesn't look like plain camelCase words
  return /[0-9_-]/.test(seg1);
}

/** SS-SEC-001: Hardcoded OpenAI API Key */
export const openaiApiKeyRule: Rule = {
  id: 'SS-SEC-001',
  title: 'Hardcoded OpenAI API Key',
  severity: 'critical',
  category: 'secrets',
  tier: 'free',
  explanation:
    'Hardcoding an OpenAI API key in source or committed config exposes your OpenAI account and billing quota to anyone with repository or bundle access.',
  fixPromptTemplate:
    'Remove the hardcoded OpenAI key, load it from `process.env.OPENAI_API_KEY` on the server only, ensure `.env` is in `.gitignore`, and immediately revoke/rotate the exposed key in the OpenAI dashboard.',
  evaluate(ctx: RuleContext): RuleMatch[] {
    if (shouldSkipSecretRule(ctx.file)) {
      return [];
    }

    const matches: RuleMatch[] = [];
    for (const m of matchAllSafe(ctx.file.content, OPENAI_KEY_RE)) {
      const token = m[1];
      const body = m[2] ?? m[3] ?? token;
      if (isPlaceholderSecret(body) || isPlaceholderSecret(token)) {
        continue;
      }
      const loc = offsetRangeToLocation(ctx.file, m.index, m.index + token.length);
      matches.push({
        ...loc,
        secretMatches: [token],
      });
    }
    return matches;
  },
};

/** SS-SEC-002: Hardcoded Anthropic API Key */
export const anthropicApiKeyRule: Rule = {
  id: 'SS-SEC-002',
  title: 'Hardcoded Anthropic API Key',
  severity: 'critical',
  category: 'secrets',
  tier: 'free',
  explanation:
    'A hardcoded Anthropic API key allows attackers to consume your Claude API credits and access private prompt/file workflows.',
  fixPromptTemplate:
    'Move the Anthropic API key to `process.env.ANTHROPIC_API_KEY` inside server-side code only, keep `.env` ignored by Git, and rotate the exposed key in the Anthropic Console.',
  evaluate(ctx: RuleContext): RuleMatch[] {
    if (shouldSkipSecretRule(ctx.file)) {
      return [];
    }

    const matches: RuleMatch[] = [];
    for (const m of matchAllSafe(ctx.file.content, ANTHROPIC_KEY_RE)) {
      const token = m[1];
      const body = m[2];
      if (isPlaceholderSecret(body)) {
        continue;
      }
      const loc = offsetRangeToLocation(ctx.file, m.index, m.index + token.length);
      matches.push({
        ...loc,
        secretMatches: [token],
      });
    }
    return matches;
  },
};

/** SS-SEC-003: Hardcoded Stripe Live Secret or Restricted Key */
export const stripeLiveKeyRule: Rule = {
  id: 'SS-SEC-003',
  title: 'Hardcoded Stripe Live Secret or Restricted Key',
  severity: 'critical',
  category: 'secrets',
  tier: 'free',
  explanation:
    'Stripe live secret (`sk_live_`) and restricted (`rk_live_`) keys grant live payment, refund, and customer PII access. Never commit them or ship them to client code.',
  fixPromptTemplate:
    'Replace the hardcoded Stripe live key with `process.env.STRIPE_SECRET_KEY` on a trusted backend route, never expose it with `NEXT_PUBLIC_` or `VITE_`, and roll the key immediately in your Stripe Dashboard.',
  evaluate(ctx: RuleContext): RuleMatch[] {
    if (shouldSkipSecretRule(ctx.file)) {
      return [];
    }

    const matches: RuleMatch[] = [];
    for (const m of matchAllSafe(ctx.file.content, STRIPE_KEY_RE)) {
      const token = m[1];
      const body = m[2];
      if (isPlaceholderSecret(body)) {
        continue;
      }
      const loc = offsetRangeToLocation(ctx.file, m.index, m.index + token.length);
      matches.push({
        ...loc,
        secretMatches: [token],
      });
    }
    return matches;
  },
};

/** SS-SEC-004: Hardcoded AWS Access Key ID */
export const awsAccessKeyRule: Rule = {
  id: 'SS-SEC-004',
  title: 'Hardcoded AWS Access Key ID',
  severity: 'critical',
  category: 'secrets',
  tier: 'free',
  explanation:
    'Committed AWS Access Key IDs (`AKIA...`) frequently appear alongside secret access keys and allow attackers to enumerate or compromise your AWS cloud infrastructure.',
  fixPromptTemplate:
    'Remove the hardcoded AWS Access Key ID, use IAM roles or `process.env.AWS_ACCESS_KEY_ID` via server environment configuration, and deactivate/rotate the key in AWS IAM immediately.',
  evaluate(ctx: RuleContext): RuleMatch[] {
    if (shouldSkipSecretRule(ctx.file)) {
      return [];
    }

    const matches: RuleMatch[] = [];
    for (const m of matchAllSafe(ctx.file.content, AWS_KEY_RE)) {
      const token = m[1];
      const body = m[2];
      if (token === 'AKIAIOSFODNN7EXAMPLE' || isPlaceholderSecret(body)) {
        continue;
      }
      const loc = offsetRangeToLocation(ctx.file, m.index, m.index + token.length);
      matches.push({
        ...loc,
        secretMatches: [token],
      });
    }
    return matches;
  },
};

/** SS-SEC-005: Hardcoded Supabase service_role Key or JWT Secret */
export const supabaseServiceRoleRule: Rule = {
  id: 'SS-SEC-005',
  title: 'Hardcoded Supabase service_role Key or JWT Secret',
  severity: 'critical',
  category: 'secrets',
  tier: 'free',
  explanation:
    'The Supabase `service_role` key and `SUPABASE_JWT_SECRET` completely bypass Row-Level Security (RLS) and grant full admin read/write access to your entire database.',
  fixPromptTemplate:
    'Remove the `service_role` key or JWT secret from source code, load it exclusively via server-side `process.env.SUPABASE_SERVICE_ROLE_KEY`, use the public `anon` key with strict RLS policies in client code, and rotate your Supabase keys.',
  evaluate(ctx: RuleContext): RuleMatch[] {
    if (shouldSkipSecretRule(ctx.file)) {
      return [];
    }

    const matches: RuleMatch[] = [];
    const matchedLines = new Set<number>();
    const nonServiceJwtTokens = new Set<string>();

    // 1. Decode JWT payloads to distinguish service_role from public anon keys
    for (const m of matchAllSafe(ctx.file.content, JWT_RE)) {
      const fullJwt = m[1];
      const payloadSegment = m[3];
      const sigSegment = m[4];
      const role = parseJwtRole(payloadSegment);

      if (!role) {
        continue;
      }

      if (role.toLowerCase() !== 'service_role') {
        nonServiceJwtTokens.add(fullJwt);
        continue;
      }

      if (/^(?:x{4,}|0{6,}|placeholder|example|your[_-]?sig)/i.test(sigSegment)) {
        continue;
      }

      const loc = offsetRangeToLocation(ctx.file, m.index, m.index + fullJwt.length);
      matchedLines.add(loc.line);
      matches.push({
        ...loc,
        secretMatches: [fullJwt],
      });
    }

    // 2. Supabase opaque secret / personal access tokens (sb_secret_... / sbp_...)
    for (const m of matchAllSafe(ctx.file.content, SUPABASE_OPAQUE_RE)) {
      const token = m[1];
      const body = m[2];
      if (isPlaceholderSecret(body)) {
        continue;
      }
      const loc = offsetRangeToLocation(ctx.file, m.index, m.index + token.length);
      matchedLines.add(loc.line);
      matches.push({
        ...loc,
        secretMatches: [token],
      });
    }

    // 3. Hardcoded SUPABASE_SERVICE_ROLE_KEY / SUPABASE_JWT_SECRET literals (outside comments)
    const masked = getCommentMaskedContent(ctx.file);
    if (isDotEnvFile(ctx.file)) {
      const lines = masked.split(/\r?\n/);
      for (let i = 0; i < lines.length; i++) {
        const lineNum = i + 1;
        if (matchedLines.has(lineNum)) {
          continue;
        }
        const envMatch = SUPABASE_ENV_ASSIGN_RE.exec(lines[i]);
        if (!envMatch) {
          continue;
        }
        const rawVal = unquoteSimple(envMatch[2]);
        if (
          rawVal.length < 8 ||
          rawVal.startsWith('$') ||
          rawVal.startsWith('process.env') ||
          nonServiceJwtTokens.has(rawVal) ||
          isPlaceholderSecret(rawVal)
        ) {
          continue;
        }
        matchedLines.add(lineNum);
        matches.push({
          line: lineNum,
          column: 1,
          endLine: lineNum,
          endColumn: (ctx.file.lines[i]?.length ?? 0) + 1,
          secretMatches: [rawVal],
        });
      }
    } else {
      for (const m of matchAllSafe(masked, SUPABASE_CODE_LITERAL_RE)) {
        const literalVal = m[2];
        if (
          literalVal.includes('${') ||
          nonServiceJwtTokens.has(literalVal) ||
          isPlaceholderSecret(literalVal)
        ) {
          continue;
        }
        const loc = offsetRangeToLocation(ctx.file, m.index, m.index + m[0].length);
        if (matchedLines.has(loc.line)) {
          continue;
        }
        matchedLines.add(loc.line);
        matches.push({
          ...loc,
          secretMatches: [literalVal],
        });
      }
    }

    return sortRuleMatches(matches);
  },
};

type GoogleKeyContextKind = 'firebase-client' | 'gemini-server' | 'ambiguous';

const GEMINI_LINE_OR_SDK_RE =
  /\b(?:GEMINI_API_KEY|GOOGLE_API_KEY|GOOGLE_AI_KEY|GOOGLE_GENAI_API_KEY|PALM_API_KEY|GOOGLE_CLOUD_API_KEY|GoogleGenerativeAI|generativelanguage\.googleapis\.com)\b|genai\.(?:configure|Client)|@google\/genai|@google\/generative-ai|google\.generativeai/i;

const FIREBASE_LINE_KEY_RE = /(?:^|[,{\s])['"]?apiKey['"]?\s*:/i;

const FIREBASE_BLOCK_RE =
  /\b(?:firebaseConfig|firebaseOptions|initializeApp|firebaseapp\.com|authDomain|messagingSenderId|storageBucket|measurementId|getFirestore|getAuth)\b|['"]firebase\/|['"]@firebase\//i;

function classifyGoogleApiKeyContext(
  ctx: RuleContext,
  lineNumber: number
): GoogleKeyContextKind {
  const lines = ctx.file.lines;
  const lineIdx = Math.max(0, Math.min(lines.length - 1, lineNumber - 1));
  const currentLine = lines[lineIdx] ?? '';

  if (GEMINI_LINE_OR_SDK_RE.test(currentLine)) {
    return 'gemini-server';
  }

  const startIdx = Math.max(0, lineIdx - 10);
  const endIdx = Math.min(lines.length, lineIdx + 11);
  const windowText = lines.slice(startIdx, endIdx).join('\n');

  if (FIREBASE_LINE_KEY_RE.test(currentLine) && FIREBASE_BLOCK_RE.test(windowText)) {
    return 'firebase-client';
  }

  if (FIREBASE_BLOCK_RE.test(windowText) && !GEMINI_LINE_OR_SDK_RE.test(windowText)) {
    return 'firebase-client';
  }

  if (
    GEMINI_LINE_OR_SDK_RE.test(windowText) ||
    GEMINI_LINE_OR_SDK_RE.test(ctx.file.content)
  ) {
    return 'gemini-server';
  }

  if (
    (ctx.file.extension === '.py' || ctx.file.extension === '.ipynb') &&
    !FIREBASE_BLOCK_RE.test(ctx.file.content)
  ) {
    return 'gemini-server';
  }

  return 'ambiguous';
}

const FIREBASE_CLIENT_EXPLANATION =
  'Detected an `AIza` key inside a Firebase client configuration. Standard Firebase Web SDK `apiKey` values are intentionally public identifiers rather than backend secrets, but an unrestricted key can still allow unintended Google Cloud or Gemini billing abuse if API restrictions and Security Rules are missing.';

const FIREBASE_CLIENT_REMEDIATION =
  'If this is an intentional Firebase Web SDK client key, keep it usable in client config and verify in Google Cloud & Firebase Console that: (1) HTTP referrer/app restrictions and API restrictions limit the key strictly to required Firebase APIs (never unrestricted Gemini/Cloud APIs), (2) Firestore/Database/Storage Security Rules enforce authentication and ownership, and (3) Firebase App Check is enabled. Move it to a server env var only if it is unrestricted or grants backend/AI access.';

const GEMINI_SERVER_EXPLANATION =
  'Detected a hardcoded Google / Gemini API key (`AIza...`) in a server, SDK, or notebook credential context. Committed Gemini or Google Cloud API keys can directly incur AI/cloud billing or expose non-public endpoints.';

const GEMINI_SERVER_REMEDIATION =
  'Remove the hardcoded credential from source code or notebooks and load it from a server-side environment variable (`process.env.GEMINI_API_KEY`, `os.environ["GEMINI_API_KEY"]`, or `process.env.GOOGLE_API_KEY`). Use separate API keys per service (never reuse a Firebase client key for Gemini), enforce strict API restrictions in Google Cloud Console, and rotate the exposed key immediately.';

const AMBIGUOUS_GOOGLE_EXPLANATION =
  'Detected a hardcoded Google API key (`AIza...`). Static scanning of this file alone cannot confirm whether it is an API-restricted public Firebase client key or a sensitive billing credential (review needed).';

const AMBIGUOUS_GOOGLE_REMEDIATION =
  'Review what Google Cloud APIs this key can access: if it is a Gemini or server/Cloud credential, move it to a server-side environment variable (`process.env.GEMINI_API_KEY` or `process.env.GOOGLE_API_KEY`) and rotate it immediately; if it is an intentionally public client key (e.g., Firebase or Maps), verify strict API and HTTP referrer restrictions in Google Cloud Console.';

/** SS-SEC-006: Hardcoded Google / Gemini / Firebase API Key */
export const googleApiKeyRule: Rule = {
  id: 'SS-SEC-006',
  title: 'Hardcoded Google / Gemini / Firebase API Key',
  severity: 'high',
  category: 'secrets',
  tier: 'free',
  explanation: AMBIGUOUS_GOOGLE_EXPLANATION,
  fixPromptTemplate: AMBIGUOUS_GOOGLE_REMEDIATION,
  evaluate(ctx: RuleContext): RuleMatch[] {
    if (shouldSkipSecretRule(ctx.file)) {
      return [];
    }

    const matches: RuleMatch[] = [];
    for (const m of matchAllSafe(ctx.file.content, GOOGLE_API_KEY_RE)) {
      const token = m[1];
      const body = m[2];
      if (isPlaceholderSecret(body)) {
        continue;
      }
      const loc = offsetRangeToLocation(ctx.file, m.index, m.index + token.length);
      const contextKind = classifyGoogleApiKeyContext(ctx, loc.line);

      const explanation =
        contextKind === 'firebase-client'
          ? FIREBASE_CLIENT_EXPLANATION
          : contextKind === 'gemini-server'
            ? GEMINI_SERVER_EXPLANATION
            : AMBIGUOUS_GOOGLE_EXPLANATION;

      const fixPromptTemplate =
        contextKind === 'firebase-client'
          ? FIREBASE_CLIENT_REMEDIATION
          : contextKind === 'gemini-server'
            ? GEMINI_SERVER_REMEDIATION
            : AMBIGUOUS_GOOGLE_REMEDIATION;

      matches.push({
        ...loc,
        ...(contextKind === 'firebase-client' ? { severity: 'info' as const } : {}),
        message: explanation,
        explanation,
        fixPromptTemplate,
        secretMatches: [token],
      });
    }
    return matches;
  },
};

/** SS-SEC-007: Hardcoded GitHub Personal Access Token */
export const githubTokenRule: Rule = {
  id: 'SS-SEC-007',
  title: 'Hardcoded GitHub Personal Access Token',
  severity: 'critical',
  category: 'secrets',
  tier: 'pro',
  explanation:
    'An exposed GitHub token (`ghp_...` / `github_pat_...`) allows attackers to clone private repositories, push malicious code, or tamper with CI/CD secrets.',
  fixPromptTemplate:
    'Remove the GitHub token from code, read it via `process.env.GITHUB_TOKEN` or GitHub Actions secrets, and revoke the leaked token immediately in GitHub Developer Settings.',
  evaluate(ctx: RuleContext): RuleMatch[] {
    if (shouldSkipSecretRule(ctx.file)) {
      return [];
    }

    const matches: RuleMatch[] = [];
    for (const m of matchAllSafe(ctx.file.content, GITHUB_PAT_RE)) {
      const token = m[1] ?? m[3];
      const body = m[2] ?? m[4];
      if (!token || !body || isPlaceholderSecret(body)) {
        continue;
      }
      const loc = offsetRangeToLocation(ctx.file, m.index, m.index + token.length);
      matches.push({
        ...loc,
        secretMatches: [token],
      });
    }
    return matches;
  },
};

/** SS-SEC-008: Database Connection URI with Embedded Password */
export const databaseUriRule: Rule = {
  id: 'SS-SEC-008',
  title: 'Database Connection URI with Embedded Password',
  severity: 'critical',
  category: 'secrets',
  tier: 'free',
  explanation:
    'Embedding database or broker credentials directly inside a connection URI (`postgres://`, `mongodb+srv://`, `mysql://`, `redis://`, `amqps://`, `mssql://`, `cockroachdb://`) risks full data exfiltration or destruction if the code or bundle is exposed.',
  fixPromptTemplate:
    'Replace the hardcoded connection string with `process.env.DATABASE_URL` (or `REDIS_URL` / `AMQP_URL`), keep `.env` out of version control, and rotate the password immediately.',
  evaluate(ctx: RuleContext): RuleMatch[] {
    if (shouldSkipSecretRule(ctx.file)) {
      return [];
    }

    const matches: RuleMatch[] = [];
    for (const uri of scanDbUris(ctx.file.content)) {
      if (
        isPlaceholderSecret(uri.username) ||
        isPlaceholderSecret(uri.password) ||
        /<[A-Za-z0-9_ .-]+>|\$\{[^}]+\}|\{\{[^}]+\}\}/.test(uri.host) ||
        isDocDbPasswordOnSafeHost(uri.password, uri.host)
      ) {
        continue;
      }

      const loc = offsetRangeToLocation(ctx.file, uri.startIndex, uri.endIndex);
      matches.push({
        ...loc,
        secretMatches: [uri.fullUri, uri.password],
      });
    }
    return matches;
  },
};

/** SS-SEC-009: Exposed Private Key Block */
export const privateKeyBlockRule: Rule = {
  id: 'SS-SEC-009',
  title: 'Exposed Private Key Block',
  severity: 'critical',
  category: 'secrets',
  tier: 'pro',
  explanation:
    'A committed PEM private key block compromises SSH, TLS, JWT signing, or service account identity verification.',
  fixPromptTemplate:
    'Delete the private key from the repository, load it from a secure secret manager or environment variable at runtime, and revoke/re-issue the compromised key pair.',
  evaluate(ctx: RuleContext): RuleMatch[] {
    if (shouldSkipSecretRule(ctx.file)) {
      return [];
    }

    const { content } = ctx.file;
    if (!content.includes('-----BEGIN ')) {
      return [];
    }

    const matches: RuleMatch[] = [];
    const coveredRanges: Array<[number, number]> = [];

    if (content.includes('-----END ')) {
      for (const m of matchAllSafe(content, PEM_BEGIN_RE)) {
        const keyType = m[1];
        const bodyStart = m.index + m[0].length;
        const endMarker = `-----END ${keyType}-----`;
        const searchWindow = content.slice(bodyStart, bodyStart + MAX_PEM_BLOCK_BODY_CHARS);
        const relEnd = searchWindow.indexOf(endMarker);
        if (relEnd === -1) {
          continue;
        }
        const nextBegin = searchWindow.indexOf('-----BEGIN ');
        if (nextBegin !== -1 && nextBegin < relEnd) {
          continue;
        }
        const body = searchWindow.slice(0, relEnd);
        if (!hasRealPemMaterial(body)) {
          continue;
        }
        const start = m.index;
        const end = bodyStart + relEnd + endMarker.length;
        const fullBlock = content.slice(start, end);
        coveredRanges.push([start, end]);
        const loc = offsetRangeToLocation(ctx.file, start, end);
        matches.push({
          ...loc,
          snippet: fullBlock,
          secretMatches: [fullBlock],
        });
      }
    }

    // Catch truncated/inline PEM keys containing real material without an END footer
    for (const m of matchAllSafe(content, PEM_TRUNCATED_RE)) {
      const start = m.index;
      const end = start + m[0].length;
      const overlaps = coveredRanges.some(([s, e]) => start >= s && start < e);
      if (overlaps) {
        continue;
      }
      if (!hasRealPemMaterial(m[1])) {
        continue;
      }
      const loc = offsetRangeToLocation(ctx.file, start, end);
      matches.push({
        ...loc,
        snippet: m[0],
        secretMatches: [m[0]],
      });
    }

    return sortRuleMatches(matches);
  },
};

/** SS-SEC-010: Slack or Discord Webhook / Bot Token */
export const slackDiscordTokenRule: Rule = {
  id: 'SS-SEC-010',
  title: 'Hardcoded Slack or Discord Webhook / Bot Token',
  severity: 'high',
  category: 'secrets',
  tier: 'pro',
  explanation:
    'Leaked Slack/Discord bot tokens or webhook URLs let attackers post phishing messages into team channels or read private workspace conversations.',
  fixPromptTemplate:
    'Move the Slack or Discord token/webhook URL to an environment variable (`process.env.SLACK_BOT_TOKEN` / `process.env.DISCORD_WEBHOOK_URL`), revoke the exposed credential, and issue a fresh one.',
  evaluate(ctx: RuleContext): RuleMatch[] {
    if (shouldSkipSecretRule(ctx.file)) {
      return [];
    }

    const matches: RuleMatch[] = [];

    for (const m of matchAllSafe(ctx.file.content, SLACK_TOKEN_RE)) {
      const token = m[1];
      const body = m[2];
      if (isPlaceholderSecret(body) || /^0+(?:-0+)*$/.test(body)) {
        continue;
      }
      const loc = offsetRangeToLocation(ctx.file, m.index, m.index + token.length);
      matches.push({
        ...loc,
        secretMatches: [token],
      });
    }

    for (const m of matchAllSafe(ctx.file.content, SLACK_WEBHOOK_RE)) {
      const fullUrl = m[0];
      const teamId = m[1];
      const botId = m[2];
      const secretSeg = m[3];
      if (
        /^T0+$/i.test(teamId) ||
        /^B0+$/i.test(botId) ||
        secretSeg.length < 8 ||
        isPlaceholderSecret(secretSeg)
      ) {
        continue;
      }
      const loc = offsetRangeToLocation(ctx.file, m.index, m.index + fullUrl.length);
      matches.push({
        ...loc,
        secretMatches: [fullUrl, secretSeg],
      });
    }

    for (const m of matchAllSafe(ctx.file.content, DISCORD_WEBHOOK_RE)) {
      const fullUrl = m[0];
      const channelId = m[1];
      const webhookToken = m[2];
      if (/^0+$/.test(channelId) || isPlaceholderSecret(webhookToken)) {
        continue;
      }
      const loc = offsetRangeToLocation(ctx.file, m.index, m.index + fullUrl.length);
      matches.push({
        ...loc,
        secretMatches: [fullUrl, webhookToken],
      });
    }

    for (const m of matchAllSafe(ctx.file.content, DISCORD_BOT_TOKEN_RE)) {
      const fullToken = m[0];
      const seg1 = m[1];
      const seg3 = m[3];
      if (
        fullToken.startsWith('eyJ') ||
        isPlaceholderSecret(seg1) ||
        isPlaceholderSecret(seg3) ||
        !isDiscordTokenContext(ctx.file.content, m.index, m.index + fullToken.length, seg1)
      ) {
        continue;
      }
      const loc = offsetRangeToLocation(ctx.file, m.index, m.index + fullToken.length);
      matches.push({
        ...loc,
        secretMatches: [fullToken],
      });
    }

    return sortRuleMatches(matches);
  },
};

/** SS-SEC-011: Hardcoded Hugging Face Access Token */
export const huggingFaceTokenRule: Rule = {
  id: 'SS-SEC-011',
  title: 'Hardcoded Hugging Face Access Token',
  severity: 'critical',
  category: 'secrets',
  tier: 'free',
  explanation:
    'Hardcoded Hugging Face access tokens (`hf_...`) can grant unauthorized access to private models, datasets, Spaces, and inference billing endpoints depending on token scope (static analysis cannot verify token scope or validity).',
  fixPromptTemplate:
    'Remove the hardcoded Hugging Face token, load it from an environment variable (`os.environ["HF_TOKEN"]` or `process.env.HF_TOKEN`) or Hugging Face Space Secrets, keep active `.env` files gitignored, and revoke/rotate the exposed token in your Hugging Face Access Tokens settings.',
  evaluate(ctx: RuleContext): RuleMatch[] {
    if (shouldSkipSecretRule(ctx.file)) {
      return [];
    }

    const matches: RuleMatch[] = [];
    for (const m of matchAllSafe(ctx.file.content, HUGGINGFACE_TOKEN_RE)) {
      const token = m[1];
      const body = m[2];
      if (isPlaceholderSecret(body) || isPlaceholderSecret(token)) {
        continue;
      }
      const loc = offsetRangeToLocation(ctx.file, m.index, m.index + token.length);
      matches.push({
        ...loc,
        secretMatches: [token],
      });
    }
    return matches;
  },
};

/** SS-SEC-012: Hardcoded AWS Secret Access Key */
export const awsSecretAccessKeyRule: Rule = {
  id: 'SS-SEC-012',
  title: 'Hardcoded AWS Secret Access Key',
  severity: 'critical',
  category: 'secrets',
  tier: 'free',
  explanation:
    'Hardcoding an AWS Secret Access Key (`AWS_SECRET_ACCESS_KEY` / `secretAccessKey`) grants full programmatic access to your AWS resources and billing account.',
  fixPromptTemplate:
    'Remove the hardcoded AWS Secret Access Key, load credentials from IAM roles or server-side `process.env.AWS_SECRET_ACCESS_KEY`, and deactivate/rotate the key in AWS IAM immediately.',
  evaluate(ctx: RuleContext): RuleMatch[] {
    if (shouldSkipSecretRule(ctx.file)) {
      return [];
    }

    const masked = getCommentMaskedContent(ctx.file);
    const matches: RuleMatch[] = [];
    for (const m of matchAllSafe(masked, AWS_SECRET_KEY_RE)) {
      const value = m[3] ?? m[4];
      if (
        !value ||
        value === 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY' ||
        isPlaceholderSecret(value)
      ) {
        continue;
      }
      const loc = offsetRangeToLocation(ctx.file, m.index, m.index + m[0].length);
      matches.push({
        ...loc,
        secretMatches: [value],
      });
    }
    return matches;
  },
};

const COMPILED_PLATFORM_TOKEN_SPECS = PLATFORM_TOKEN_SPECS.map((spec) => ({
  ...spec,
  regex: new RegExp(spec.source, 'g'),
}));

/** SS-SEC-013: Hardcoded AI / SaaS Platform API Key */
export const platformTokenRule: Rule = {
  id: 'SS-SEC-013',
  title: 'Hardcoded AI or Platform API Key',
  severity: 'critical',
  category: 'secrets',
  tier: 'free',
  explanation:
    'Hardcoding a third-party webhook secret, AI provider key, email key, or package registry token exposes billing quota, private infrastructure, or supply-chain publish access.',
  fixPromptTemplate:
    'Remove the hardcoded token, load it from a server-side environment variable, ensure `.env` is ignored by Git, and rotate the exposed credential immediately.',
  evaluate(ctx: RuleContext): RuleMatch[] {
    if (shouldSkipSecretRule(ctx.file)) {
      return [];
    }

    const matches: RuleMatch[] = [];
    for (const spec of COMPILED_PLATFORM_TOKEN_SPECS) {
      for (const m of matchAllSafe(ctx.file.content, spec.regex)) {
        const token = m[1];
        const body = m[2] ?? token;
        if (!token || isPlaceholderSecret(body) || isPlaceholderSecret(token)) {
          continue;
        }
        const loc = offsetRangeToLocation(ctx.file, m.index, m.index + token.length);
        matches.push({
          ...loc,
          title: `Hardcoded ${spec.label}`,
          message: `Hardcoded ${spec.label} (${spec.prefix}...) detected in source code.`,
          explanation: `Committing a ${spec.label} exposes account access, billing quota, or privileged webhooks/deployments.`,
          fixPromptTemplate: `Remove the hardcoded ${spec.label}, load it via \`${spec.envHint}\` on the server only, ensure \`.env\` is gitignored, and rotate the exposed token.`,
          secretMatches: [token],
        });
      }
    }
    return sortRuleMatches(matches);
  },
};

const MCP_CONFIG_FILE_RE = /(?:^|\/)(?:\.cursor\/mcp\.json|\.vscode\/mcp\.json|mcp\.json|claude_desktop_config\.json)$/i;
const MCP_SECRET_KEY_RE = /(?:API_?KEY|SECRET|TOKEN|PASSWORD|PASSWD|AUTH|CREDENTIAL|DATABASE_URL|CONN)/i;
const MCP_ENV_REF_RE = /^(?:\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|<[^>]+>|\{\{[^}]+\}\})$/;

/** SS-SEC-014: Hardcoded Secret in MCP Configuration */
export const mcpConfigSecretRule: Rule = {
  id: 'SS-SEC-014',
  title: 'Hardcoded Secret in MCP Configuration',
  severity: 'critical',
  category: 'secrets',
  tier: 'free',
  explanation:
    'Hardcoding API keys or tokens inside `.cursor/mcp.json` or `mcp.json` `env` blocks exposes credentials whenever editor configuration files are committed or shared.',
  fixPromptTemplate:
    'Replace hardcoded MCP `env` values with environment variable interpolation (e.g., `"${env:API_KEY}"`), ensure personal MCP config files are gitignored, and rotate any exposed key.',
  evaluate(ctx: RuleContext): RuleMatch[] {
    if (!MCP_CONFIG_FILE_RE.test(ctx.file.relativePath)) {
      return [];
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(ctx.file.content);
    } catch {
      return [];
    }

    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return [];
    }

    const servers = (parsed as Record<string, unknown>).mcpServers ?? (parsed as Record<string, unknown>).servers;
    if (!servers || typeof servers !== 'object' || Array.isArray(servers)) {
      return [];
    }

    const matches: RuleMatch[] = [];
    for (const [serverName, serverConfig] of Object.entries(servers as Record<string, unknown>)) {
      if (!serverConfig || typeof serverConfig !== 'object' || Array.isArray(serverConfig)) {
        continue;
      }
      const envObj = (serverConfig as Record<string, unknown>).env;
      if (!envObj || typeof envObj !== 'object' || Array.isArray(envObj)) {
        continue;
      }
      for (const [envKey, envVal] of Object.entries(envObj as Record<string, unknown>)) {
        if (typeof envVal !== 'string') {
          continue;
        }
        const trimmed = envVal.trim();
        if (
          trimmed.length < 12 ||
          !MCP_SECRET_KEY_RE.test(envKey) ||
          MCP_ENV_REF_RE.test(trimmed) ||
          isPlaceholderSecret(trimmed)
        ) {
          continue;
        }
        const keyNeedle = JSON.stringify(envKey);
        const valNeedle = JSON.stringify(envVal);
        let offset = ctx.file.content.indexOf(`${keyNeedle}`);
        const valOffset = offset !== -1 ? ctx.file.content.indexOf(valNeedle, offset) : ctx.file.content.indexOf(valNeedle);
        const targetOffset = valOffset !== -1 ? valOffset : Math.max(0, offset);
        const loc = offsetRangeToLocation(
          ctx.file,
          targetOffset,
          targetOffset + Math.max(1, valNeedle.length)
        );
        matches.push({
          ...loc,
          message: `Hardcoded credential for "${envKey}" inside MCP server "${serverName}".`,
          secretMatches: [trimmed],
        });
      }
    }

    return sortRuleMatches(matches);
  },
};

/** All ShipSafe secret & credential detection rules (`SS-SEC-001`..`SS-SEC-014`). */
export const SECRET_RULES: readonly Rule[] = [
  openaiApiKeyRule,
  anthropicApiKeyRule,
  stripeLiveKeyRule,
  awsAccessKeyRule,
  supabaseServiceRoleRule,
  googleApiKeyRule,
  githubTokenRule,
  databaseUriRule,
  privateKeyBlockRule,
  slackDiscordTokenRule,
  huggingFaceTokenRule,
  awsSecretAccessKeyRule,
  platformTokenRule,
  mcpConfigSecretRule,
];
