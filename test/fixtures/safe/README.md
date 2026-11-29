# Safe Fixture App

Security guidelines:
- Never use `eval(userInput)` or `new Function(body)`
- Never use `dangerouslySetInnerHTML={{ __html: raw }}`
- Never disable RLS (`DISABLE ROW LEVEL SECURITY`) or use `allow read, write: if true;`
- Never set `rejectUnauthorized: false` or `cors({ origin: '*', credentials: true })`
