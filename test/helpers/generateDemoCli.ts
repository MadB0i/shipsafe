import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import { createSyntheticSecrets, writeVulnerableWorkspace } from './vulnerableFixtureBuilder';

async function main(): Promise<void> {
  const repoRoot = path.resolve(__dirname, '../../..');
  const demoDir = path.join(repoRoot, 'demo-app');

  await fs.rm(demoDir, { recursive: true, force: true });
  const secrets = createSyntheticSecrets();
  await writeVulnerableWorkspace(repoRoot, demoDir, secrets);

  console.log(`[ShipSafe] Generated local gitignored demo workspace at: ${demoDir}`);
  console.log('[ShipSafe] Open demo-app/ inside the VS Code Extension Development Host (F5) to visually test all 20 rules.');
}

main().catch((err) => {
  console.error('[ShipSafe] Failed to generate demo-app/:', err);
  process.exit(1);
});
