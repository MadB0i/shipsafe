import assert from 'node:assert/strict';
import * as fs from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';
import { describe, it } from 'node:test';
import { getRuleById } from '../../src/rules';
import { scanWorkspace } from '../../src/scanner/engine';
import type { RuleContext, WalkedFile, WorkspaceContext } from '../../src/types';
import { makeJwt, makePemPrivateKey } from '../helpers/vulnerableFixtureBuilder';

function makeCtx(params: {
  relativePath: string;
  content: string;
  isEnvFile?: boolean;
  isGitIgnored?: boolean;
}): RuleContext {
  const fileName = path.posix.basename(params.relativePath);
  const extIdx = fileName.lastIndexOf('.');
  const extension = extIdx > 0 ? fileName.slice(extIdx).toLowerCase() : '';
  const file: WalkedFile = {
    absolutePath: `/repo/${params.relativePath}`,
    relativePath: params.relativePath,
    fileName,
    extension,
    content: params.content,
    lines: params.content.split(/\r?\n/),
    sizeBytes: Buffer.byteLength(params.content, 'utf8'),
    isEnvFile: params.isEnvFile ?? false,
    isGitIgnored: params.isGitIgnored ?? false,
  };
  const workspace: WorkspaceContext = {
    rootPath: '/repo',
    hasGitignore: true,
    hasRootGitignore: true,
    gitignorePaths: ['.gitignore'],
    packageDependencies: new Set(),
  };
  return { file, workspace };
}

describe('secret rules (SS-SEC-001..010)', () => {
  it('SS-SEC-001 catches OpenAI keys including fallback literals without double-matching Anthropic or Stripe', () => {
    const openaiProj = ['sk', 'proj', 'RealProdKey987654321AbCdEf'].join('-');
    const openaiSvc = ['sk', 'svcacct', 'ServiceKey1234567890XyZ'].join('-');
    const openaiAdmin = ['sk', 'admin', 'AdminKey1234567890AbCdEf'].join('-');
    const openaiLegacy = ['sk', '1234567890AbCdEfGhIjKlMnOpQrSt'].join('-');
    const anthropic = ['sk', 'ant', 'api03', 'ZxCvBnM1234567890AbCdEfGh'].join('-');
    const stripe = ['sk', 'live', '51H1234567890AbCdEfGhIjKl'].join('_');

    const content = [
      `const safe = process.env.OPENAI_API_KEY || 'your-key';`,
      `const decoy = '${['sk', 'proj', 'YOUR_API_KEY_HERE'].join('-')}';`,
      `const zeros = '${['sk', '000000000000000000000000'].join('-')}';`,
      `const fallback = process.env.OPENAI_API_KEY || '${openaiProj}';`,
      `const svc = "${openaiSvc}";`,
      `const adm = "${openaiAdmin}";`,
      `const leg = "${openaiLegacy}";`,
      `const claude = "${anthropic}";`,
      `const pay = "${stripe}";`,
    ].join('\n');

    const rule = getRuleById('SS-SEC-001')!;
    const matches = rule.evaluate(makeCtx({ relativePath: 'src/ai.ts', content }));

    assert.equal(matches.length, 4);
    assert.deepEqual(
      matches.map((m) => m.line),
      [4, 5, 6, 7]
    );
    assert.equal(matches[0].column, `const fallback = process.env.OPENAI_API_KEY || '`.length + 1);
    assert.deepEqual(matches[0].secretMatches, [openaiProj]);
  });

  it('SS-SEC-002 catches Anthropic API keys and ignores placeholders', () => {
    const key = ['sk', 'ant', 'api03', 'AbCdEfGhIjKlMnOpQrStUvWx12'].join('-');
    const decoy = ['sk', 'ant', 'YOUR_API_KEY_PLACEHOLDER'].join('-');
    const content = `const bad = "${key}";\nconst ok = "${decoy}";\n`;

    const matches = getRuleById('SS-SEC-002')!.evaluate(
      makeCtx({ relativePath: 'src/claude.ts', content })
    );
    assert.equal(matches.length, 1);
    assert.equal(matches[0].line, 1);
    assert.deepEqual(matches[0].secretMatches, [key]);
  });

  it('SS-SEC-003 catches Stripe live/restricted keys and ignores test keys and placeholders', () => {
    const live = ['sk', 'live', '51N9xYzAbCdEfGhIjKlMnOpQr'].join('_');
    const restricted = ['rk', 'live', '51N9xYzAbCdEfGhIjKlMnOpQr'].join('_');
    const testKey = ['sk', 'test', '51N9xYzAbCdEfGhIjKlMnOpQr'].join('_');
    const placeholder = ['sk', 'live', 'YOUR_KEY_HERE'].join('_');
    const placeholderNoUnderscore = ['sk', 'live', 'YOURKEYHERE123456'].join('_');

    const content = [
      `const a = "${live}";`,
      `const b = "${restricted}";`,
      `const c = "${testKey}";`,
      `const d = "${placeholder}";`,
      `const e = "${placeholderNoUnderscore}";`,
    ].join('\n');

    const matches = getRuleById('SS-SEC-003')!.evaluate(
      makeCtx({ relativePath: 'src/stripe.ts', content })
    );
    assert.deepEqual(
      matches.map((m) => m.line),
      [1, 2]
    );
  });

  it('SS-SEC-004 catches AWS Access Key IDs and ignores AKIAIOSFODNN7EXAMPLE and decoys', () => {
    const real = ['AKIA', 'IOSFODNN7REAL981'].join('');
    const docExample = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');
    const repeated = ['AKIA', 'AAAAAAAAAAAAAAAA'].join('');
    const content = `const real = "${real}";\nconst ex = "${docExample}";\nconst rep = "${repeated}";\n`;

    const matches = getRuleById('SS-SEC-004')!.evaluate(
      makeCtx({ relativePath: 'src/aws.ts', content })
    );
    assert.equal(matches.length, 1);
    assert.equal(matches[0].line, 1);
    assert.deepEqual(matches[0].secretMatches, [real]);
  });

  it('SS-SEC-005 catches Supabase service_role JWTs/tokens/literals while allowing public anon JWTs', () => {
    const serviceRoleJwt = makeJwt({ iss: 'supabase', role: 'service_role', iat: 1700000000 });
    const anonJwt = makeJwt({ iss: 'supabase', role: 'anon', iat: 1700000000 });
    const sbSecret = ['sb', 'secret', 'RealSupabaseSecret123456'].join('_');
    const sbpPat = ['sbp', 'RealPersonalAccess123456'].join('_');
    const rawFallbackSecret = ['MySuperRaw', 'ServiceRoleVal99'].join('');
    const commentedSecret = ['commentedOut', 'SecretValue123'].join('');

    const content = [
      `const anon = "${anonJwt}";`,
      `const admin = "${serviceRoleJwt}";`,
      `const opaque = "${sbSecret}";`,
      `const pat = "${sbpPat}";`,
      `const safeEnv = process.env.SUPABASE_SERVICE_ROLE_KEY || 'your-service-role-key';`,
      `const badFallback = process.env.SUPABASE_SERVICE_ROLE_KEY || '${rawFallbackSecret}';`,
      `// const SUPABASE_JWT_SECRET = "${commentedSecret}";`,
    ].join('\n');

    const matches = getRuleById('SS-SEC-005')!.evaluate(
      makeCtx({ relativePath: 'src/supabaseAdmin.ts', content })
    );
    assert.deepEqual(
      matches.map((m) => m.line),
      [2, 3, 4, 6]
    );
    assert.deepEqual(matches[0].secretMatches, [serviceRoleJwt]);
    assert.deepEqual(matches[3].secretMatches, [rawFallbackSecret]);
  });

  it('SS-SEC-006 catches Google / Gemini / Firebase API keys and ignores placeholders', () => {
    const real = ['AIza', 'SyDaGmWKa4JsXZ-9876543210abcdef1234'].join('');
    const decoy = ['AIza', 'SyYOUR_API_KEY_HERE_123456789012345'].join('');
    const content = `const g = "${real}";\nconst d = "${decoy}";\n`;

    const matches = getRuleById('SS-SEC-006')!.evaluate(
      makeCtx({ relativePath: 'src/gemini.ts', content })
    );
    assert.equal(matches.length, 1);
    assert.deepEqual(matches[0].secretMatches, [real]);
  });

  it('SS-SEC-007 catches GitHub PATs (ghp_ / github_pat_) and ignores placeholders', () => {
    const classic = ['ghp', '1234567890abcdefghijklmnopqrstuvwxyz'].join('_');
    const fineGrained = ['github', 'pat', '11ABCDEFG_1234567890AbCdEfGhIjKlMnOp'].join('_');
    const decoy = ['ghp', 'placeholder0000000000000000000000'].join('_');
    const content = `const a = "${classic}";\nconst b = "${fineGrained}";\nconst c = "${decoy}";\n`;

    const matches = getRuleById('SS-SEC-007')!.evaluate(
      makeCtx({ relativePath: 'src/gh.ts', content })
    );
    assert.deepEqual(
      matches.map((m) => m.line),
      [1, 2]
    );
  });

  it('SS-SEC-008 catches DB URIs with real embedded passwords and ignores placeholders and local doc passwords', () => {
    const pgPass = ['Tr0ub4dor', '!99'].join('');
    const mongoPass = ['P@ssw0rd', '!Secret'].join('');
    const realPg = ['postgresql://postgres', ':', pgPass, '@db.prod-app.internal:5432/app'].join('');
    const realMongo = ['mongodb+srv://admin', ':', mongoPass, '@cluster0.abcde.mongodb.net/prod'].join('');
    const placeholderAngle = 'postgres://user:<password>@prod.db.com:5432/app';
    const placeholderInterp = 'postgres://user:${DB_PASS}@prod.db.com:5432/app';
    const placeholderYour = 'mysql://root:YOUR_PASSWORD@prod.db.com:3306/app';
    const placeholderChange = 'mongodb://admin:changeme@prod.db.com:27017/app';
    const placeholderExample = 'postgres://admin:example_pass@prod.db.com:5432/app';
    const localhostDefault = 'postgres://postgres:password@localhost:5432/mydb';
    const exampleComDefault = 'postgres://postgres:password@example.com:5432/mydb';

    const content = [
      `const db1 = "${realPg}";`,
      `const db2 = "${realMongo}";`,
      `const ok1 = "${placeholderAngle}";`,
      `const ok2 = \`${placeholderInterp}\`;`,
      `const ok3 = "${placeholderYour}";`,
      `const ok4 = "${placeholderChange}";`,
      `const ok5 = "${placeholderExample}";`,
      `const ok6 = "${localhostDefault}";`,
      `const ok7 = "${exampleComDefault}";`,
    ].join('\n');

    const matches = getRuleById('SS-SEC-008')!.evaluate(
      makeCtx({ relativePath: 'src/db.ts', content })
    );
    assert.deepEqual(
      matches.map((m) => m.line),
      [1, 2]
    );
    assert.ok(matches[0].secretMatches?.includes(pgPass));
    assert.ok(matches[1].secretMatches?.includes(mongoPass));
  });

  it('SS-SEC-009 catches PEM private key blocks and ignores placeholder templates and regexes', () => {
    const pemBody = ['MIIEowIB', 'AAKCAQEA', '0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7M5J6H8Z1K4Q9'].join('');
    const realPem = makePemPrivateKey('RSA', [pemBody], '\r\n');
    const templatePem = makePemPrivateKey('GENERIC', ['YOUR_KEY_PLACEHOLDER_REDACTED'], '\r\n');
    const rsaLabel = ['RSA', 'PRIVATE', 'KEY'].join(' ');
    const regexOnly = `const re = /-----BEGIN ${rsaLabel}-----/;`;

    const content = `${templatePem}\r\n${realPem}\r\n${regexOnly}\r\n`;
    const matches = getRuleById('SS-SEC-009')!.evaluate(
      makeCtx({ relativePath: 'certs/key.pem', content })
    );
    assert.equal(matches.length, 1);
    assert.equal(matches[0].line, 4);
    assert.equal(matches[0].endLine, 6);
    assert.deepEqual(matches[0].secretMatches, [realPem]);
  });

  it('SS-SEC-010 catches Slack/Discord tokens and webhooks without flagging docs or JWTs', () => {
    const slackToken = ['xoxb', '123456789012', '0987654321098', 'AbCdEfGhIjKlMnOp'].join('-');
    const slackHook = ['https://hooks.slack.com/services', 'T12345678', 'B87654321', 'RealSlackSecret99'].join('/');
    const slackDocHook = ['https://hooks.slack.com/services', 'T00000000', 'B00000000', 'XXXXXXXXXXXXXXXX'].join('/');
    const discordHook = ['https://discord.com/api/webhooks', '123456789012345678', 'RealWebhookSecret_1234567890'].join('/');
    const discordBotId = Buffer.from('198622483471925248').toString('base64url');
    const discordBot = [discordBotId, 'Cl2FMQ', 'ZnCjm1XVW7vRze4b7Cq4se7kKWs'].join('.');
    const jwt = makeJwt({ sub: '123456789012345678', role: 'authenticated' });

    const content = [
      `const s1 = "${slackToken}";`,
      `const s2 = "${slackHook}";`,
      `const sDoc = "${slackDocHook}";`,
      `const d1 = "${discordHook}";`,
      `const d2 = "${discordBot}";`,
      `const safeJwt = "${jwt}";`,
      `const propChain = MyVeryLongComponentClass.render.someVeryLongChildComponentName;`,
    ].join('\n');

    const matches = getRuleById('SS-SEC-010')!.evaluate(
      makeCtx({ relativePath: 'src/notify.ts', content })
    );
    assert.deepEqual(
      matches.map((m) => m.line),
      [1, 2, 4, 5]
    );
  });

  it('skips gitignored active .env files for secret rules while scanning un-gitignored .env and redacting findings end-to-end', async () => {
    const root = await fs.mkdtemp(path.join(os.tmpdir(), 'shipsafe-sec-e2e-'));
    try {
      const ignoredSecret = ['sk', 'proj', 'IgnoredLocalSecret1234567890'].join('-');
      const exposedSecret = ['sk', 'ant', 'api03', 'ExposedUnignoredKey123456'].join('-');

      await fs.writeFile(path.join(root, '.gitignore'), '.env.local\n', 'utf8');
      await fs.writeFile(path.join(root, '.env.local'), `OPENAI_API_KEY=${ignoredSecret}\n`, 'utf8');
      await fs.writeFile(path.join(root, '.env'), `ANTHROPIC_API_KEY=${exposedSecret}\n`, 'utf8');
      await fs.writeFile(
        path.join(root, '.env.example'),
        `OPENAI_API_KEY=${['sk', 'proj', 'YOUR_API_KEY'].join('-')}\nDATABASE_URL=postgres://postgres:password@localhost:5432/app\n`,
        'utf8'
      );

      const res = await scanWorkspace(root);
      const secFindings = res.findings.filter((f) => f.category === 'secrets');
      assert.equal(secFindings.length, 1);
      assert.equal(secFindings[0].ruleId, 'SS-SEC-002');
      assert.equal(secFindings[0].relativePath, '.env');
      assert.equal(secFindings[0].snippet.includes(exposedSecret), false);
      assert.equal(secFindings[0].fixPrompt.includes(exposedSecret), false);

      const cfg001 = res.findings.filter((f) => f.ruleId === 'SS-CFG-001');
      assert.equal(cfg001.length, 1);
      assert.equal(cfg001[0].relativePath, '.env');
    } finally {
      await fs.rm(root, { recursive: true, force: true });
    }
  });
});
