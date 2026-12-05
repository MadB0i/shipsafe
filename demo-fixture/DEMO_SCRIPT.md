# ShipSafe 15-Second Live Demo Recording Script

Use this isolated `demo-fixture/` folder inside the VS Code Extension Development Host (`F5`) to capture a clean **0/100 -> Copy AI Fix -> 100/100** walkthrough.

> Tip: Close unrelated editor tabs (`Welcome`, `Terminal`) and zoom once (`Ctrl+=`) so the ShipSafe Sidebar HUD and editor squigglies fill the frame crisply.

---

## 15-Second Shot Checklist

1. **0:00–0:04 (The Hook — `0/100 DO NOT SHIP`)**
   - Open `demo-fixture/` in VS Code (`File -> Open Folder...`).
   - Open the **ShipSafe** Activity Bar shield on the left + `src/api.ts` in the editor.
   - Show the **`0/100 DO NOT SHIP`** gauge, severity bar, and red/amber squiggly diagnostics.
2. **0:04–0:09 (`✦ Copy AI Fix` — Auto-Redacted)**
   - Click **`✦ Copy Fix`** on the `SS-SEC-008` or `SS-SEC-005` card (`✓ Copied` feedback flashes).
   - Briefly show Cursor/AI Chat receiving the redacted prompt (`***REDACTED***` — zero secrets leaked).
3. **0:09–0:15 (Apply Fix -> `100/100 READY TO SHIP`)**
   - Replace `src/api.ts` and `supabase/schema.sql` with the fixed snippets below and save (`Ctrl+S`).
   - Click **`↻ Rescan`** (or let Scan-on-Save update) and hold 2 seconds on the green **`100/100 READY TO SHIP`** HUD.

---

## Fixed Snippets (Copy-Paste During Recording)

### Fixed `src/api.ts`

```ts
import { execFile } from 'node:child_process';
import cors from 'cors';
import express from 'express';
import jwt from 'jsonwebtoken';

const app = express();

const allowedOrigins = (process.env.CORS_ORIGINS ?? 'https://app.example.com').split(',');
app.use(cors({ origin: allowedOrigins, credentials: true }));

function getRequiredEnv(name: string): string {
  const value = process.env[name];
  if (!value) {
    throw new Error(`Missing required environment variable: ${name}`);
  }
  return value;
}

export function signSession(userId: string): string {
  return jwt.sign({ sub: userId }, getRequiredEnv('JWT_SECRET'), { expiresIn: '7d' });
}

app.post('/api/clone', (req, res) => {
  const repoUrl = String(req.body?.repoUrl ?? '');
  if (!/^https:\/\/github\.com\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repoUrl)) {
    return res.status(400).json({ error: 'Invalid repository URL' });
  }
  execFile('git', ['clone', '--', repoUrl, '/tmp/work'], (err, stdout) => {
    if (err) return res.status(500).json({ error: err.message });
    return res.json({ output: stdout, dbReady: Boolean(process.env.DATABASE_URL) });
  });
});

export default app;
```

### Fixed `supabase/schema.sql`

```sql
CREATE TABLE IF NOT EXISTS public.user_profiles (
  id uuid PRIMARY KEY,
  email text NOT NULL,
  plan text NOT NULL DEFAULT 'free'
);

ALTER TABLE public.user_profiles ENABLE ROW LEVEL SECURITY;

CREATE POLICY "Users read own profile"
  ON public.user_profiles
  FOR SELECT
  TO authenticated
  USING (auth.uid() = id);
```
