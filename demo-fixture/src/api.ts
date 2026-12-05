import { exec } from 'node:child_process';
import cors from 'cors';
import express from 'express';
import jwt from 'jsonwebtoken';

const app = express();

// SS-CFG-005: Permissive wildcard CORS combined with credentials
app.use(cors({ origin: '*', credentials: true }));

// SS-SEC-008: Hardcoded database URI with embedded credentials
const DATABASE_URL = 'postgres://app_admin:DemoProdPass94!@db.prod.acme-cloud.internal:5432/shipsafe_demo';

// SS-CFG-002 + SS-SEC-005: Service-role / admin credential exposed via NEXT_PUBLIC_ prefix
export const clientSupabaseKey = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY;
export const SUPABASE_SERVICE_ROLE_KEY = 'sb_service_role_demo_9f8a7b6c5d4e3f2a';

// SS-CFG-009: Hardcoded fallback JWT secret
export function signSession(userId: string): string {
  const secret = process.env.JWT_SECRET || 'dev-fallback-secret-123';
  return jwt.sign({ sub: userId }, secret, { expiresIn: '7d' });
}

// SS-CFG-008: Unsanitized user input passed directly into shell execution
app.post('/api/clone', (req, res) => {
  const repoUrl = String(req.body?.repoUrl ?? '');
  exec(`git clone ${repoUrl} /tmp/work`, (err, stdout) => {
    if (err) return res.status(500).json({ error: err.message });
    return res.json({ output: stdout, dbConnected: Boolean(DATABASE_URL) });
  });
});

export default app;
