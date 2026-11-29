import { execFile, execSync } from 'node:child_process';
import https from 'node:https';
import { promisify } from 'node:util';
import express from 'express';
import cors from 'cors';
import jwt from 'jsonwebtoken';

const execFileAsync = promisify(execFile);
const app = express();

// Public read-only endpoint: wildcard origin without credentials or auth headers
app.use('/public', cors({ origin: '*' }));

// Authenticated endpoints: explicit allowlist with credentials
app.use(
  '/api',
  cors({
    origin: ['https://app.shipsafe.dev'],
    credentials: true,
  })
);

export const tlsAgent = new https.Agent({
  rejectUnauthorized: true,
});

export function parsePattern(input: string, suffix: string): RegExpExecArray | null {
  const regex = /^[a-z0-9-]+$/i;
  const urlRe = /^https:\/\/[a-z0-9.-]+$/i;
  const combined = input + suffix;
  return regex.exec(input) ?? urlRe.exec(combined);
}

export async function runSafeCommands(): Promise<{ status: string; build: string }> {
  const { stdout } = await execFileAsync('git', ['status', '--short']);
  const build = execSync('npm run build', { encoding: 'utf8' });
  return { status: stdout, build };
}

export function signSessionToken(userId: string): string {
  const secret = process.env.JWT_SECRET!;
  return jwt.sign({ sub: userId }, secret, { expiresIn: '15m' });
}

export function evaluateMlModel(model: { eval: () => void }): void {
  model.eval();
}

export default app;
