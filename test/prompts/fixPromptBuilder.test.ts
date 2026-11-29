import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { buildFixPrompt, redactSecrets } from '../../src/prompts/fixPromptBuilder';
import type { Rule } from '../../src/types';
import { makeJwt, makePemPrivateKey } from '../helpers/vulnerableFixtureBuilder';

describe('redactSecrets', () => {
  it('redacts explicit secret matches and major vendor token patterns without leaking secrets', () => {
    const openaiKey = ['sk', 'proj', 'AbCdEfGhIjKlMnOpQrStUvWxYz123456'].join('-');
    const anthropicKey = ['sk', 'ant', 'api03', 'ZxCvBnM1234567890AbCdEfGh'].join('-');
    const stripeKey = ['sk', 'live', '51H1234567890AbCdEfGhIjKl'].join('_');
    const awsKey = ['AKIA', 'IOSFODNN7EXAMPL1'].join('');
    const googleKey = ['AIza', 'SyDaGmWKa4JsXZ-9876543210abcdef1234'].join('');
    const githubPat = ['ghp', '1234567890abcdefghijklmnopqrstuvwxyz'].join('_');
    const jwt = makeJwt({ sub: '1234567890' });
    const dbPassword = ['P@ssw0rd', '!Secret'].join('');
    const dbUri = ['postgresql://postgres', ':', dbPassword, '@db.example.com:5432/app'].join('');
    const slackToken = ['xoxb', '1234567890', '0987654321', 'abcdefGHIJKL'].join('-');
    const slackWebhook = ['https://hooks.slack.com/services', 'T00000000', 'B00000000', 'XXXXXXXXXXXXXXXX'].join('/');
    const discordWebhook = ['https://discord.com/api/webhooks', '123456789012345678', 'abcdef_1234567890_token'].join('/');
    const pemBody = ['MIIEowIB', 'AAKCAQEA', 'testkeymaterial123456'].join('');
    const pemKey = makePemPrivateKey('RSA', [pemBody], '\n');
    const customPassword = ['myUltraRaw', 'Password99'].join('');

    const input = [
      `openai="${openaiKey}"`,
      `anthropic="${anthropicKey}"`,
      `stripe="${stripeKey}"`,
      `aws="${awsKey}"`,
      `google="${googleKey}"`,
      `github="${githubPat}"`,
      `jwt="${jwt}"`,
      `db="${dbUri}"`,
      `slack="${slackToken}"`,
      `slackHook="${slackWebhook}"`,
      `discordHook="${discordWebhook}"`,
      `pem="${pemKey}"`,
      `pw="${customPassword}"`,
    ].join('\n');

    const redacted = redactSecrets(input, [customPassword, openaiKey]);

    assert.equal(redacted.includes(openaiKey), false);
    assert.equal(redacted.includes(anthropicKey), false);
    assert.equal(redacted.includes(stripeKey), false);
    assert.equal(redacted.includes(awsKey), false);
    assert.equal(redacted.includes(googleKey), false);
    assert.equal(redacted.includes(githubPat), false);
    assert.equal(redacted.includes(jwt), false);
    assert.equal(redacted.includes(dbPassword), false);
    assert.equal(redacted.includes(slackToken), false);
    assert.equal(redacted.includes('XXXXXXXXXXXXXXXX'), false);
    assert.equal(redacted.includes('abcdef_1234567890_token'), false);
    assert.equal(redacted.includes(pemBody), false);
    assert.equal(redacted.includes(customPassword), false);

    assert.ok(redacted.includes('sk-proj-***REDACTED***'));
    assert.ok(redacted.includes('sk-ant-***REDACTED***'));
    assert.ok(redacted.includes('sk_live_***REDACTED***'));
    assert.ok(redacted.includes('AKIA***REDACTED***'));
    assert.ok(redacted.includes('AIza***REDACTED***'));
    assert.ok(redacted.includes('ghp_***REDACTED***'));
    assert.ok(redacted.includes('eyJ***REDACTED***'));
    assert.ok(redacted.includes('postgresql://postgres:***REDACTED***@db.example.com:5432/app'));
    assert.ok(redacted.includes('xoxb-***REDACTED***'));
    assert.ok(redacted.includes('[REDACTED_PRIVATE_KEY]'));

    // Idempotent
    assert.equal(redactSecrets(redacted, [customPassword, openaiKey]), redacted);
  });
});

describe('buildFixPrompt', () => {
  it('generates a clean, redacted AI fix prompt with file path and line number', () => {
    const fakeKey = ['sk', 'proj', 'SuperSecretExampleToken987654321'].join('-');
    const rule: Rule = {
      id: 'SS-SEC-001',
      title: 'Hardcoded OpenAI API Key',
      severity: 'critical',
      category: 'secrets',
      tier: 'free',
      explanation: 'Hardcoding an API key exposes your OpenAI billing quota.',
      fixPromptTemplate: 'Move the key to `process.env.OPENAI_API_KEY` and rotate the exposed key.',
      evaluate: () => [],
    };

    const prompt = buildFixPrompt({
      rule,
      relativePath: 'src/lib/ai.ts',
      line: 14,
      snippet: `const openai = new OpenAI({ apiKey: "${fakeKey}" });`,
      explicitSecrets: [fakeKey],
      extraContext: `Detected token ${fakeKey} in client bundle`,
    });

    assert.equal(prompt.includes(fakeKey), false);
    assert.ok(prompt.includes('[SS-SEC-001]'));
    assert.ok(prompt.includes('src/lib/ai.ts'));
    assert.ok(prompt.includes('line 14'));
    assert.ok(prompt.includes('sk-proj-***REDACTED***'));
    assert.ok(prompt.includes(rule.explanation));
    assert.ok(prompt.includes(rule.fixPromptTemplate));
  });
});
