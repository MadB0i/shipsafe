import { execSync } from 'node:child_process';
import https from 'node:https';
import express from 'express';
import cors from 'cors';
import jwt from 'jsonwebtoken';

const app = express();
app.use(express.json());

app.use(
  cors({
    origin: '*',
    credentials: true,
  })
);

process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
const insecureAgent = new https.Agent({
  rejectUnauthorized: false,
});

app.post('/api/eval', (req, res) => {
  const result = eval(req.body.formula);
  const dynamicFn = new Function('ctx', req.body.script);
  res.json({ result, computed: dynamicFn({ user: req.body.user }) });
});

app.get('/api/git-search', (req, res) => {
  const query = String(req.query.q ?? '');
  const output = execSync(`git log --oneline --grep=${query}`, { encoding: 'utf8' });
  res.send(output);
});

app.post('/api/token', (req, res) => {
  const token = jwt.sign(
    { sub: req.body.userId },
    process.env.JWT_SECRET || 'vuln-fallback-jwt-99',
    { expiresIn: '2h' }
  );
  res.json({ token, insecureAgent: Boolean(insecureAgent) });
});

export default app;
