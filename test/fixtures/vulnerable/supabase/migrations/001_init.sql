CREATE TABLE IF NOT EXISTS public.user_profiles (
  id uuid PRIMARY KEY,
  email text NOT NULL
);

ALTER TABLE public.user_profiles DISABLE ROW LEVEL SECURITY;

CREATE TABLE IF NOT EXISTS public.orders (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL,
  total_cents integer NOT NULL
);

ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;

CREATE POLICY "open_orders_write"
  ON public.orders
  FOR ALL
  USING (true)
  WITH CHECK (true);
