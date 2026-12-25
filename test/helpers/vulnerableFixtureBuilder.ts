import * as fs from 'node:fs/promises';
import * as path from 'node:path';

export interface SyntheticSecrets {
  readonly openaiProj: string;
  readonly openaiProjBody: string;
  readonly openaiLegacy: string;
  readonly openaiLegacyBody: string;
  readonly anthropic: string;
  readonly anthropicBody: string;
  readonly stripeLive: string;
  readonly stripeLiveBody: string;
  readonly stripeRestricted: string;
  readonly stripeRestrictedBody: string;
  readonly awsAccessKey: string;
  readonly awsAccessKeyBody: string;
  readonly supabaseServiceRoleJwt: string;
  readonly supabaseServiceRoleSig: string;
  readonly googleApiKey: string;
  readonly googleApiKeyBody: string;
  readonly githubClassicPat: string;
  readonly githubClassicPatBody: string;
  readonly githubFineGrainedPat: string;
  readonly githubFineGrainedPatBody: string;
  readonly pgPassword: string;
  readonly mongoPassword: string;
  readonly pemLine1: string;
  readonly pemLine2: string;
  readonly pemPrivateKey: string;
  readonly slackBotToken: string;
  readonly slackWebhook: string;
  readonly slackWebhookSecret: string;
  readonly discordWebhook: string;
  readonly discordWebhookSecret: string;
  readonly viteAdminSecret: string;
  readonly jwtFallbackSecret: string;
  readonly huggingFaceToken: string;
  readonly huggingFaceTokenBody: string;
  readonly awsSecretAccessKey: string;
  readonly groqApiKey: string;
  readonly mcpBraveApiKey: string;
  readonly rawSecretFragments: readonly string[];
}

/** Construct a synthetic HS256 JWT dynamically without committing raw JWT literals. */
export function makeJwt(payloadObj: Record<string, unknown>, sig = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'): string {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const payload = Buffer.from(JSON.stringify(payloadObj)).toString('base64url');
  return [header, payload, sig].join('.');
}

/** Construct a PEM private key block dynamically from label words and body lines. */
export function makePemPrivateKey(
  keyType: 'RSA' | 'EC' | 'OPENSSH' | 'GENERIC',
  bodyLines: readonly string[],
  lineSep = '\n'
): string {
  const label = keyType === 'GENERIC' ? ['PRIVATE', 'KEY'].join(' ') : [keyType, 'PRIVATE', 'KEY'].join(' ');
  const beginLine = `-----BEGIN ${label}-----`;
  const endLine = `-----END ${label}-----`;
  return [beginLine, ...bodyLines, endLine].join(lineSep);
}

/** Build all synthetic secret tokens dynamically using split/join and Buffer helpers. */
export function createSyntheticSecrets(): SyntheticSecrets {
  const openaiProjBody = ['9K8mN7pQ', '6rS5tU4v', 'W3xY2zA1', 'bC0dE9fG', '8hJ7kL6mN'].join('');
  const openaiProj = ['sk', 'proj', openaiProjBody].join('-');

  const openaiLegacyBody = ['7aB8cD9e', 'F0gH1jK2', 'lM3nO4pQ', '5rS6tU7v'].join('');
  const openaiLegacy = ['sk', openaiLegacyBody].join('-');

  const anthropicBody = ['4R5tY6uI', '7oP8aS9d', 'F0gH1jK2', 'lZ3xC4vB', '5nM6qW7e'].join('');
  const anthropic = ['sk', 'ant', 'api03', anthropicBody].join('-');

  const stripeLiveBody = ['51PqRsTu', 'VwXyZ987', '6543210A', 'bCdEfGh'].join('');
  const stripeLive = ['sk', 'live', stripeLiveBody].join('_');

  const stripeRestrictedBody = ['51LmNoPq', 'RsTuVwXy', 'Z1234567', '890Ab'].join('');
  const stripeRestricted = ['rk', 'live', stripeRestrictedBody].join('_');

  const awsAccessKeyBody = ['4K8M', '2N7P', '9Q3R', '6T1V'].join('');
  const awsAccessKey = ['AKIA', awsAccessKeyBody].join('');

  const supabaseServiceRoleSig = ['8K9mN7pQ', '6rS5tU4v', 'W3xY2zA1', 'bC0dE9fG', '8hJ7kL6mN5o'].join('');
  const supabaseServiceRoleJwt = makeJwt(
    {
      iss: 'supabase',
      ref: 'shipsafe-vuln',
      role: 'service_role',
      iat: 1710000000,
    },
    supabaseServiceRoleSig
  );

  const googleApiKeyBody = ['SyB9kL2m', 'N5pQ8rS1', 'tU4vW7xY', '0zA3bC6dE9f'].join('');
  const googleApiKey = ['AIza', googleApiKeyBody].join('');

  const githubClassicPatBody = ['8K9mN0pQ', '1rS2tU3v', 'W4xY5zA6', 'bC7dE8fG9hJ0'].join('');
  const githubClassicPat = ['ghp', githubClassicPatBody].join('_');

  const githubFineGrainedPatBody = ['11ABC9DEF', '234567890GhIjKlMnOpQrStUvWx'].join('_');
  const githubFineGrainedPat = ['github', 'pat', githubFineGrainedPatBody].join('_');

  const pgPassword = ['Tr9vK4mP', '8qR2wX7z'].join('');
  const mongoPassword = ['M9nB4vC7', 'xZ2aS5dF'].join('');

  const pemLine1 = ['MIIEowIB', 'AAKCAQEA', '7p9K2mL4', 'nQ8rT1vW', '6xY3zB5c', 'D0fG2hJ4', 'kL6mN8pQ', '1rS3tU5v'].join('');
  const pemLine2 = ['W7xY9zA1', 'bC3dE5fG', '7hJ9kL1m', 'N3pQ5rS7', 'tU9vW1xY', '3zA5bC7d', 'E9fG1hJ3', 'kL5mN7pQ'].join('');
  const pemPrivateKey = makePemPrivateKey('RSA', [pemLine1, pemLine2], '\n');

  const slackBotToken = ['xoxb', '419283746501', '528394756102', '9K8mN7pQ6rS5tU4vW3xY2zA1'].join('-');
  const slackWebhookSecret = ['9LmNoPqR', 'sTuVwXyZ', '1234'].join('');
  const slackWebhook = ['https://hooks.slack.com', 'services', 'T48K9M2N7', 'B51P8Q3R6', slackWebhookSecret].join('/');

  const discordWebhookSecret = ['8AbCdEfG', 'hIjKlMnO', 'pQrStUvW', 'xYz123456'].join('');
  const discordWebhook = ['https://discord.com', 'api', 'webhooks', '987654321098765432', discordWebhookSecret].join('/');

  const viteAdminSecret = ['vltAdm98', '76543210', 'SynthVal'].join('');
  const jwtFallbackSecret = ['vuln', 'fallback', 'jwt', '99'].join('-');
  const huggingFaceTokenBody = ['Kz7mN2pQ', '9rS4tU6v', 'W1xY3zA8', 'bC5dE0fG2h'].join('');
  const huggingFaceToken = ['hf', huggingFaceTokenBody].join('_');
  const awsSecretAccessKey = ['wJalrXUt', 'nFEMI/K7', 'MDENG/bP', 'xRfiCY99', 'REALKEY1'].join('');
  const groqApiKey = ['gsk', '9K8mN7pQ6rS5tU4vW3xY2zA1bC0dE9fG'].join('_');
  const mcpBraveApiKey = ['BSA', '9K8mN7pQ6rS5tU4vW3xY2zA1'].join('');

  const rawSecretFragments = [
    openaiProj,
    openaiProjBody,
    openaiLegacy,
    openaiLegacyBody,
    anthropic,
    anthropicBody,
    stripeLive,
    stripeLiveBody,
    stripeRestricted,
    stripeRestrictedBody,
    awsAccessKey,
    awsAccessKeyBody,
    supabaseServiceRoleJwt,
    supabaseServiceRoleSig,
    googleApiKey,
    googleApiKeyBody,
    githubClassicPat,
    githubClassicPatBody,
    githubFineGrainedPat,
    githubFineGrainedPatBody,
    pgPassword,
    mongoPassword,
    pemLine1,
    pemLine2,
    slackBotToken,
    slackWebhookSecret,
    discordWebhookSecret,
    viteAdminSecret,
    jwtFallbackSecret,
    huggingFaceToken,
    huggingFaceTokenBody,
    awsSecretAccessKey,
    groqApiKey,
    mcpBraveApiKey,
  ];

  return {
    openaiProj,
    openaiProjBody,
    openaiLegacy,
    openaiLegacyBody,
    anthropic,
    anthropicBody,
    stripeLive,
    stripeLiveBody,
    stripeRestricted,
    stripeRestrictedBody,
    awsAccessKey,
    awsAccessKeyBody,
    supabaseServiceRoleJwt,
    supabaseServiceRoleSig,
    googleApiKey,
    googleApiKeyBody,
    githubClassicPat,
    githubClassicPatBody,
    githubFineGrainedPat,
    githubFineGrainedPatBody,
    pgPassword,
    mongoPassword,
    pemLine1,
    pemLine2,
    pemPrivateKey,
    slackBotToken,
    slackWebhook,
    slackWebhookSecret,
    discordWebhook,
    discordWebhookSecret,
    viteAdminSecret,
    jwtFallbackSecret,
    huggingFaceToken,
    huggingFaceTokenBody,
    awsSecretAccessKey,
    groqApiKey,
    mcpBraveApiKey,
    rawSecretFragments,
  };
}

/** Generate the `.env` and TypeScript files containing synthetic secrets for vulnerable testing/demos. */
export function buildVulnerableSecretFiles(
  secrets: SyntheticSecrets = createSyntheticSecrets()
): Record<string, string> {
  const pgUri = ['postgresql://dbadmin', ':', secrets.pgPassword, '@db.prod-billing.internal:5432/payments'].join('');
  const mongoUri = ['mongodb+srv://svc_writer', ':', secrets.mongoPassword, '@cluster0.p9q8r.mongodb.net/orders'].join('');

  return {
    '.env': [
      'PORT=3000',
      'NEXT_PUBLIC_SUPABASE_URL=https://shipsafe-vuln.supabase.co',
      `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=${secrets.supabaseServiceRoleJwt}`,
      `VITE_ADMIN_API_SECRET=${secrets.viteAdminSecret}`,
      '',
    ].join('\n'),

    'src/lib/aiClients.ts': [
      "import OpenAI from 'openai';",
      "import Anthropic from '@anthropic-ai/sdk';",
      '',
      'export const openaiClient = new OpenAI({',
      `  apiKey: '${secrets.openaiProj}',`,
      '});',
      '',
      'export const legacyOpenAiFallback =',
      `  process.env.OPENAI_API_KEY || '${secrets.openaiLegacy}';`,
      '',
      'export const anthropicClient = new Anthropic({',
      `  apiKey: '${secrets.anthropic}',`,
      '});',
      '',
      `export const GEMINI_API_KEY = '${secrets.googleApiKey}';`,
      '',
      'export async function generateSummary(prompt: string): Promise<string> {',
      '  const res = await openaiClient.chat.completions.create({',
      "    model: 'gpt-4o-mini',",
      "    messages: [{ role: 'user', content: prompt }],",
      '  });',
      "  return res.choices[0]?.message?.content ?? '';",
      '}',
      '',
    ].join('\n'),

    'src/app/api/checkout/route.ts': [
      "import Stripe from 'stripe';",
      '',
      `const stripe = new Stripe('${secrets.stripeLive}');`,
      `const stripeRestricted = new Stripe('${secrets.stripeRestricted}');`,
      '',
      'const awsConfig = {',
      "  region: 'us-east-1',",
      `  accessKeyId: '${secrets.awsAccessKey}',`,
      `  secretAccessKey: '${secrets.awsSecretAccessKey}',`,
      '};',
      `const GROQ_KEY = '${secrets.groqApiKey}';`,
      '',
      `const GITHUB_AUTOMATION_PAT = '${secrets.githubClassicPat}';`,
      `const GITHUB_FINE_GRAINED_PAT = '${secrets.githubFineGrainedPat}';`,
      '',
      `const SLACK_BOT_TOKEN = '${secrets.slackBotToken}';`,
      'const SLACK_ALERT_WEBHOOK =',
      `  '${secrets.slackWebhook}';`,
      'const DISCORD_BILLING_WEBHOOK =',
      `  '${secrets.discordWebhook}';`,
      '',
      'export async function POST(req: Request): Promise<Response> {',
      '  const { amountCents, repo } = (await req.json()) as { amountCents: number; repo: string };',
      '  const intent = await stripe.paymentIntents.create({',
      '    amount: amountCents,',
      "    currency: 'usd',",
      '  });',
      '',
      '  return Response.json({',
      '    id: intent.id,',
      '    restrictedConfigured: Boolean(stripeRestricted),',
      '    awsRegion: awsConfig.region,',
      '    hasGithub: Boolean(GITHUB_AUTOMATION_PAT && GITHUB_FINE_GRAINED_PAT && repo),',
      '    notifyConfigured: Boolean(SLACK_BOT_TOKEN && SLACK_ALERT_WEBHOOK && DISCORD_BILLING_WEBHOOK),',
      '  });',
      '}',
      '',
    ].join('\n'),

    'src/lib/supabaseAdmin.ts': [
      "import { createClient } from '@supabase/supabase-js';",
      '',
      "const SUPABASE_URL = 'https://shipsafe-vuln.supabase.co';",
      'const SUPABASE_SERVICE_KEY =',
      `  '${secrets.supabaseServiceRoleJwt}';`,
      '',
      'export const supabaseAdmin = createClient(SUPABASE_URL, SUPABASE_SERVICE_KEY);',
      '',
      'export const PRIMARY_DB_URL =',
      `  '${pgUri}';`,
      '',
      'export const ANALYTICS_MONGO_URI =',
      `  '${mongoUri}';`,
      '',
      `export const SIGNING_PRIVATE_KEY = \`${secrets.pemPrivateKey}\`;`,
      '',
    ].join('\n'),

    'ml/hf_client.py': [
      'from huggingface_hub import InferenceClient',
      '',
      `HF_API_TOKEN = "${secrets.huggingFaceToken}"`,
      'client = InferenceClient(token=HF_API_TOKEN)',
      '',
    ].join('\n'),

    '.cursor/mcp.json': JSON.stringify(
      {
        mcpServers: {
          brave: {
            command: 'npx',
            args: ['-y', '@modelcontextprotocol/server-brave-search'],
            env: {
              BRAVE_API_KEY: secrets.mcpBraveApiKey,
            },
          },
        },
      },
      null,
      2
    ),
  };
}

/** Build a gitignored `.env` for safe-fixture testing containing local-only secrets and a public anon JWT. */
export function buildSafeEnvContent(
  secrets: SyntheticSecrets = createSyntheticSecrets()
): string {
  const anonJwt = makeJwt(
    {
      iss: 'supabase',
      ref: 'shipsafe-safe',
      role: 'anon',
      iat: 1710000000,
    },
    'anon_public_demo_signature'
  );
  const localDbUrl = ['postgresql://devadmin', ':', ['DevLocal', 'Pass987'].join(''), '@localhost:5432/app_dev'].join('');

  return [
    '# Local dev secrets safely excluded by .gitignore',
    `OPENAI_API_KEY=${secrets.openaiProj}`,
    `ANTHROPIC_API_KEY=${secrets.anthropic}`,
    `STRIPE_SECRET_KEY=${secrets.stripeLive}`,
    `SUPABASE_SERVICE_ROLE_KEY=${secrets.supabaseServiceRoleJwt}`,
    `DATABASE_URL=${localDbUrl}`,
    'NEXT_PUBLIC_SUPABASE_URL=https://shipsafe-safe.supabase.co',
    `NEXT_PUBLIC_SUPABASE_ANON_KEY=${anonJwt}`,
    '',
  ].join('\n');
}

/**
 * Populate `targetDir` with the complete 20-rule vulnerable workspace by copying the
 * non-secret misconfig fixtures from `test/fixtures/vulnerable/` and writing the
 * dynamically generated secret/env files on top.
 */
export async function writeVulnerableWorkspace(
  repoRoot: string,
  targetDir: string,
  secrets: SyntheticSecrets = createSyntheticSecrets()
): Promise<void> {
  const misconfigFixtureDir = path.join(repoRoot, 'test', 'fixtures', 'vulnerable');
  await fs.mkdir(targetDir, { recursive: true });
  await fs.cp(misconfigFixtureDir, targetDir, { recursive: true });

  const generatedFiles = buildVulnerableSecretFiles(secrets);
  for (const [relPath, content] of Object.entries(generatedFiles)) {
    const absPath = path.join(targetDir, relPath);
    await fs.mkdir(path.dirname(absPath), { recursive: true });
    await fs.writeFile(absPath, content, 'utf8');
  }
}

/**
 * Populate `targetDir` with the safe workspace fixtures plus a properly gitignored `.env`.
 */
export async function writeSafeWorkspace(
  repoRoot: string,
  targetDir: string,
  secrets: SyntheticSecrets = createSyntheticSecrets()
): Promise<void> {
  const safeFixtureDir = path.join(repoRoot, 'test', 'fixtures', 'safe');
  await fs.mkdir(targetDir, { recursive: true });
  await fs.cp(safeFixtureDir, targetDir, { recursive: true });
  await fs.writeFile(path.join(targetDir, '.env'), buildSafeEnvContent(secrets), 'utf8');
}
