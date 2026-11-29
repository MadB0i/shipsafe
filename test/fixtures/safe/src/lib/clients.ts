import OpenAI from 'openai';
import Anthropic from '@anthropic-ai/sdk';
import Stripe from 'stripe';
import { createClient } from '@supabase/supabase-js';

// Never use eval(userInput) or new Function(userInput) in API routes.
/* Avoid dangerouslySetInnerHTML={{ __html: raw }} and origin: '*' with credentials: true */
// execSync(`rm -rf ${dir}`) is vulnerable to OS command injection.

export const openai = new OpenAI({
  apiKey: process.env.OPENAI_API_KEY,
});

export const anthropic = new Anthropic({
  apiKey: process.env.ANTHROPIC_API_KEY,
});

export const publicAppUrl = import.meta.env.VITE_PUBLIC_URL;

export const SUPABASE_ANON_KEY =
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6InNoaXBzYWZlLXNhZmUiLCJyb2xlIjoiYW5vbiIsImlhdCI6MTcxMDAwMDAwMH0.anon_public_demo_signature';

export const supabaseBrowser = createClient(
  process.env.NEXT_PUBLIC_SUPABASE_URL ?? 'https://shipsafe-safe.supabase.co',
  SUPABASE_ANON_KEY
);

export const stripeTestClient = new Stripe('sk_test_YOUR_TEST_KEY_HERE');

// Safe placeholder and documentation decoys
export const PLACEHOLDER_EXAMPLES = {
  awsDocExample: 'AKIAIOSFODNN7EXAMPLE',
  stripePlaceholder: 'sk_live_YOUR_KEY_HERE',
  anthropicPlaceholder: 'sk-ant-example-placeholder-12345',
  githubPlaceholder: 'ghp_xxxxxxxxxxxxxxxxxxxx',
  openaiVendorPlaceholder: 'sk-proj-your_openai_api_key',
  localDbDefault: 'postgres://postgres:password@localhost:5432/mydb?email=admin@example.com',
  pemPattern: /-----BEGIN RSA PRIVATE KEY-----/,
  securityHint: 'Never pass rejectUnauthorized: false or allow read, write: if true;',
};
