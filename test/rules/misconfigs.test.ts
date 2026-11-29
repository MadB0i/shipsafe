import assert from 'node:assert/strict';
import * as fs from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';
import { describe, it } from 'node:test';
import { getRuleById } from '../../src/rules';
import { scanWorkspace } from '../../src/scanner/engine';
import type { RuleContext, WalkedFile, WorkspaceContext } from '../../src/types';

function makeCtx(params: {
  relativePath: string;
  content: string;
  isEnvFile?: boolean;
  isGitIgnored?: boolean;
  hasGitignore?: boolean;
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
    hasGitignore: params.hasGitignore ?? true,
    hasRootGitignore: params.hasGitignore ?? true,
    gitignorePaths: params.hasGitignore === false ? [] : ['.gitignore'],
    packageDependencies: new Set(),
  };
  return { file, workspace };
}

describe('misconfig rules (SS-CFG-001..010)', () => {
  it('SS-CFG-001 flags un-gitignored active .env files without leaking raw line secrets', () => {
    const rule = getRuleById('SS-CFG-001')!;
    const rawSecret = ['UltraSecret', 'PlaintextPass99'].join('');

    const exposed = rule.evaluate(
      makeCtx({
        relativePath: '.env',
        content: `ADMIN_PASSWORD=${rawSecret}\n`,
        isEnvFile: true,
        isGitIgnored: false,
      })
    );
    assert.equal(exposed.length, 1);
    assert.equal(exposed[0].line, 1);
    assert.equal(exposed[0].snippet?.includes(rawSecret), false);

    const ignored = rule.evaluate(
      makeCtx({
        relativePath: '.env.local',
        content: `ADMIN_PASSWORD=${rawSecret}\n`,
        isEnvFile: true,
        isGitIgnored: true,
      })
    );
    assert.equal(ignored.length, 0);

    const template = rule.evaluate(
      makeCtx({
        relativePath: '.env.example',
        content: 'ADMIN_PASSWORD=changeme\n',
        isEnvFile: false,
        isGitIgnored: false,
      })
    );
    assert.equal(template.length, 0);
  });

  it('SS-CFG-002 flags NEXT_PUBLIC_/VITE_ secret vars in .env and code while ignoring comments and safe anon keys', () => {
    const rule = getRuleById('SS-CFG-002')!;

    const envMatches = rule.evaluate(
      makeCtx({
        relativePath: '.env.local',
        content: [
          '# NEXT_PUBLIC_ADMIN_KEY=commented-out',
          'NEXT_PUBLIC_SUPABASE_ANON_KEY=public-anon-value',
          'NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=superRawServiceRoleValue123',
          'VITE_API_SECRET=myRawViteSecret99',
          'NEXT_PUBLIC_DB_PASSWORD=plainDbPassword99',
        ].join('\n'),
        isEnvFile: true,
        isGitIgnored: true,
      })
    );
    assert.deepEqual(
      envMatches.map((m) => m.line),
      [3, 4, 5]
    );
    assert.deepEqual(envMatches[0].secretMatches, ['superRawServiceRoleValue123']);
    assert.deepEqual(envMatches[2].secretMatches, ['plainDbPassword99']);

    const codeMatches = rule.evaluate(
      makeCtx({
        relativePath: 'src/lib/client.ts',
        content: [
          '// Never use NEXT_PUBLIC_PRIVATE_KEY on the client',
          'const url = process.env.NEXT_PUBLIC_SUPABASE_URL;',
          'const anon = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;',
          'const bad = import.meta.env.VITE_ADMIN_TOKEN;',
        ].join('\n'),
      })
    );
    assert.deepEqual(
      codeMatches.map((m) => m.line),
      [4]
    );
  });

  it('SS-CFG-003 flags wide-open Firebase rules and ignores comments and auth-gated rules', () => {
    const rule = getRuleById('SS-CFG-003')!;

    const firestore = rule.evaluate(
      makeCtx({
        relativePath: 'firestore.rules',
        content: [
          "rules_version = '2';",
          'service cloud.firestore {',
          '  match /databases/{database}/documents {',
          '    // allow read, write: if true;',
          '    match /users/{userId} {',
          '      allow read, write: if request.auth != null && request.auth.uid == userId;',
          '    }',
          '    match /publicPosts/{postId} {',
          '      allow read: if resource.data.isPublic == true;',
          '    }',
          '    match /{document=**} {',
          '      allow read, write: if true;',
          '    }',
          '  }',
          '}',
        ].join('\n'),
      })
    );
    assert.deepEqual(
      firestore.map((m) => m.line),
      [12]
    );

    const rtdb = rule.evaluate(
      makeCtx({
        relativePath: 'database.rules.json',
        content: JSON.stringify(
          {
            rules: {
              users: { '.read': 'auth != null', '.write': 'auth != null' },
              publicTemp: { '.read': true, '.write': true },
            },
          },
          null,
          2
        ),
      })
    );
    assert.equal(rtdb.length, 2);
  });

  it('SS-CFG-004 flags Supabase DISABLE ROW LEVEL SECURITY and permissive write/all policies while allowing FOR SELECT USING (true)', () => {
    const rule = getRuleById('SS-CFG-004')!;
    const sql = [
      '-- ALTER TABLE public.profiles DISABLE ROW LEVEL SECURITY;',
      '/* CREATE POLICY "commented" ON public.orders FOR ALL USING (true); */',
      'ALTER TABLE public.posts ENABLE ROW LEVEL SECURITY;',
      'CREATE POLICY "Public posts read" ON public.posts FOR SELECT USING (true);',
      'CREATE POLICY "Owner update" ON public.posts FOR UPDATE USING (auth.uid() = user_id);',
      'ALTER TABLE public.secrets DISABLE ROW LEVEL SECURITY;',
      'CREATE POLICY "Allow FOR SELECT in name" ON public.orders FOR ALL USING (true);',
      'CREATE POLICY "Open insert" ON public.orders FOR INSERT WITH CHECK (true);',
      'CREATE POLICY "Omitted FOR defaults to ALL" ON public.items USING (true);',
    ].join('\n');

    const matches = rule.evaluate(
      makeCtx({ relativePath: 'supabase/migrations/001_init.sql', content: sql })
    );
    assert.deepEqual(
      matches.map((m) => m.line),
      [6, 7, 8, 9]
    );
  });

  it('SS-CFG-005 flags CORS wildcard with credentials/auth headers across multiline blocks, setHeader, and headers arrays, ignoring harmless wildcard alone', () => {
    const rule = getRuleById('SS-CFG-005')!;
    const content = [
      "app.use('/public', cors({ origin: '*' }));",
      "app.use('/safe-creds', cors({ origin: 'https://app.example.com', credentials: true }));",
      'app.use(cors({',
      "  origin: '*',",
      '  credentials: true,',
      '}));',
      'export function handler(req: any, res: any) {',
      "  res.setHeader('Access-Control-Allow-Origin', '*');",
      "  res.setHeader('Access-Control-Allow-Credentials', 'true');",
      '}',
      'export function publicHandler(req: any, res: any) {',
      "  res.setHeader('Access-Control-Allow-Origin', '*');",
      '}',
      'export const nextConfig = {',
      '  headers: async () => [{',
      "    source: '/api/:path*',",
      '    headers: [',
      "      { key: 'Access-Control-Allow-Origin', value: '*' },",
      "      { key: 'Access-Control-Allow-Headers', value: 'Content-Type, Authorization' },",
      '    ],',
      '  }],',
      '};',
    ].join('\n');

    const matches = rule.evaluate(makeCtx({ relativePath: 'src/server.ts', content }));
    assert.deepEqual(
      matches.map((m) => m.line),
      [4, 8, 18]
    );
  });

  it('SS-CFG-006 flags dynamic XSS sinks and ignores static literals, DOMPurify.sanitize, and comments', () => {
    const rule = getRuleById('SS-CFG-006')!;
    const content = [
      'import DOMPurify from "dompurify";',
      '// avoid dangerouslySetInnerHTML={{ __html: userInput }}',
      'const msg = "el.innerHTML = x";',
      'export function View({ html, el }: { html: string; el: HTMLElement }) {',
      "  el.innerHTML = '';",
      '  el.innerHTML = DOMPurify.sanitize(html);',
      '  el.innerHTML = html;',
      '  el.innerHTML = `<b>${html}</b>`;',
      '  return (',
      '    <>',
      "      <div dangerouslySetInnerHTML={{ __html: '<p>hi</p>' }} />",
      '      <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />',
      '      <div dangerouslySetInnerHTML={{ __html: html }} />',
      '    </>',
      '  );',
      '}',
    ].join('\n');

    const matches = rule.evaluate(makeCtx({ relativePath: 'src/View.tsx', content }));
    assert.deepEqual(
      matches.map((m) => m.line),
      [7, 8, 13]
    );
  });

  it('SS-CFG-007 flags eval() and new Function() while ignoring model.eval(), strings, regexes, and comments', () => {
    const rule = getRuleById('SS-CFG-007')!;
    const content = [
      '// never use eval(x) or new Function(x)',
      '/* eval(bad) */',
      'const doc = "eval(x) and new Function(y)";',
      'const re = /eval\\(/g;',
      'model.eval();',
      'torch',
      '  .model',
      '  .eval();',
      'const out = eval(userExpr);',
      'const fn = new Function("a", userBody);',
      'const tpl = `prefix ${eval(nested)}`;',
    ].join('\n');

    const matches = rule.evaluate(makeCtx({ relativePath: 'src/calc.ts', content }));
    assert.deepEqual(
      matches.map((m) => m.line),
      [9, 10, 11]
    );
  });

  it('SS-CFG-008 flags command injection in exec/execSync while ignoring regex.exec() and static commands', () => {
    const rule = getRuleById('SS-CFG-008')!;
    const content = [
      "import { exec, execSync } from 'node:child_process';",
      'const regex = /foo/g;',
      'const pattern = /bar/g;',
      'regex.exec(`prefix ${userInput}`);',
      'pattern.exec("a" + userInput);',
      '/baz/.exec(userInput);',
      "exec('git status');",
      'execSync(`ls -la`);',
      'exec(`git checkout ${branch}`);',
      "execSync('rm -rf ' + targetDir);",
      'const dynamicCmd = `echo ${msg}`;',
      'exec(dynamicCmd);',
    ].join('\n');

    const matches = rule.evaluate(makeCtx({ relativePath: 'src/cli.ts', content }));
    assert.deepEqual(
      matches.map((m) => m.line),
      [9, 10, 12]
    );
  });

  it('SS-CFG-009 flags hardcoded/fallback JWT secrets while allowing process.env.JWT_SECRET! without fallback', () => {
    const rule = getRuleById('SS-CFG-009')!;
    const prodLiteral = ['MyProdJwt', 'SigningSecret99'].join('');
    const content = [
      "import jwt from 'jsonwebtoken';",
      'const ok = jwt.sign(payload, process.env.JWT_SECRET!);',
      'const ok2 = jwt.sign(payload, process.env.JWT_SECRET as string, { expiresIn: "1h" });',
      `const bad1 = jwt.sign(payload, '${prodLiteral}');`,
      "const bad2 = jwt.sign(payload, process.env.JWT_SECRET || 'secret');",
      "const bad3 = jwt.sign(payload, process.env.JWT_SECRET ?? 'fallback');",
      "const JWT_SECRET = process.env.JWT_SECRET || 'dev-secret';",
      'const bad4 = jwt.sign(payload, JWT_SECRET);',
    ].join('\n');

    const matches = rule.evaluate(makeCtx({ relativePath: 'src/auth.ts', content }));
    assert.deepEqual(
      matches.map((m) => m.line),
      [4, 5, 6, 8]
    );
    assert.deepEqual(matches[0].secretMatches, [prodLiteral]);
  });

  it('SS-CFG-010 flags disabled TLS verification and ignores rejectUnauthorized: true and "1"', () => {
    const rule = getRuleById('SS-CFG-010')!;
    const content = [
      '// process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";',
      "const safeEnv = process.env.NODE_TLS_REJECT_UNAUTHORIZED === '0';",
      "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '1';",
      'const safeAgent = new https.Agent({ rejectUnauthorized: true });',
      "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';",
      'const badAgent = new https.Agent({ rejectUnauthorized: false });',
    ].join('\n');

    const matches = rule.evaluate(makeCtx({ relativePath: 'src/http.ts', content }));
    assert.deepEqual(
      matches.map((m) => m.line),
      [5, 6]
    );
  });

  it('handles CRLF exact line/column offsets, vercel.json CORS headers, multiline XSS/SQL, and .mdx/.rst docs', async () => {
    const corsRule = getRuleById('SS-CFG-005')!;
    const vercelJson = [
      '{',
      '  "headers": [',
      '    {',
      '      "source": "/api/(.*)",',
      '      "headers": [',
      '        { "key": "Access-Control-Allow-Origin", "value": "*" },',
      '        { "key": "Access-Control-Allow-Credentials", "value": "true" }',
      '      ]',
      '    }',
      '  ]',
      '}',
    ].join('\r\n');
    const vercelMatches = corsRule.evaluate(
      makeCtx({ relativePath: 'vercel.json', content: vercelJson })
    );
    assert.equal(vercelMatches.length, 1);
    assert.equal(vercelMatches[0].line, 6);
    assert.equal(vercelMatches[0].column, 9);

    const xssRule = getRuleById('SS-CFG-006')!;
    const multilineJsx = [
      'export function SafeCard({ body }: { body: string }) {',
      '  return (',
      '    <div',
      '      dangerouslySetInnerHTML={{',
      '        __html: DOMPurify.sanitize(',
      '          body,',
      "          { ALLOWED_TAGS: ['b', 'p'] }",
      '        ),',
      '      }}',
      '    />',
      '  );',
      '}',
    ].join('\r\n');
    assert.equal(
      xssRule.evaluate(makeCtx({ relativePath: 'src/Card.tsx', content: multilineJsx })).length,
      0
    );

    const rlsRule = getRuleById('SS-CFG-004')!;
    const doBlockSql = [
      'DO $$',
      'BEGIN',
      "  CREATE POLICY \"Public read\" ON public.posts FOR SELECT USING (true);",
      '  CREATE POLICY "Bad write"',
      '    ON public.posts',
      '    FOR DELETE',
      '    USING (true);',
      'END $$;',
    ].join('\r\n');
    const rlsMatches = rlsRule.evaluate(
      makeCtx({ relativePath: 'supabase/migrations/002_do.sql', content: doBlockSql })
    );
    assert.equal(rlsMatches.length, 1);
    assert.equal(rlsMatches[0].line, 4);
    assert.equal(rlsMatches[0].column, 3);

    const root = await fs.mkdtemp(path.join(os.tmpdir(), 'shipsafe-mdx-rst-'));
    try {
      await fs.writeFile(path.join(root, 'guide.mdx'), '`eval(x)` and `exec(`ls ${y}`)`\n', 'utf8');
      await fs.writeFile(path.join(root, 'guide.rst'), '``new Function(a)``\n', 'utf8');
      const res = await scanWorkspace(root);
      assert.equal(res.findings.length, 0);
    } finally {
      await fs.rm(root, { recursive: true, force: true });
    }
  });

  it('ignores code misconfiguration rules SS-CFG-003..010 inside markdown/rst documentation files', async () => {
    const root = await fs.mkdtemp(path.join(os.tmpdir(), 'shipsafe-docs-'));
    try {
      await fs.writeFile(
        path.join(root, 'README.md'),
        [
          '# Security Guide',
          'Never use `eval(input)`, `new Function(x)`, `dangerouslySetInnerHTML={{ __html: x }}`,',
          '`exec(`cmd ${x}`)`, `jwt.sign(p, "secret")`, `rejectUnauthorized: false`,',
          '`allow read, write: if true;`, or `DISABLE ROW LEVEL SECURITY`.',
        ].join('\n'),
        'utf8'
      );

      const res = await scanWorkspace(root);
      assert.equal(res.findings.length, 0);
      assert.equal(res.score.score, 100);
    } finally {
      await fs.rm(root, { recursive: true, force: true });
    }
  });
});
