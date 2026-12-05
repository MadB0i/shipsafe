-- Demo SaaS schema with intentional pre-launch security gaps
CREATE TABLE IF NOT EXISTS public.user_profiles (
  id uuid PRIMARY KEY,
  email text NOT NULL,
  plan text NOT NULL DEFAULT 'free'
);

-- SS-CFG-004: Row-Level Security explicitly disabled on sensitive user table
ALTER TABLE public.user_profiles DISABLE ROW LEVEL SECURITY;
