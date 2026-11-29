CREATE TABLE IF NOT EXISTS public.posts (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL,
  body text NOT NULL
);

ALTER TABLE public.posts ENABLE ROW LEVEL SECURITY;

CREATE POLICY "public_posts_read"
  ON public.posts
  FOR SELECT
  USING (true);

CREATE POLICY "owner_posts_insert"
  ON public.posts
  FOR INSERT
  WITH CHECK (auth.uid() = user_id);
