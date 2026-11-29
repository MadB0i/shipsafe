import * as esbuild from 'esbuild';
import * as fs from 'node:fs';
import * as path from 'node:path';

async function build() {
  const outfile = path.resolve('dist/extension.js');

  const result = await esbuild.build({
    entryPoints: ['src/extension.ts'],
    bundle: true,
    platform: 'node',
    format: 'cjs',
    target: 'node18',
    external: ['vscode'],
    minify: true,
    sourcemap: false,
    metafile: true,
    outfile,
    logLevel: 'info',
  });

  const stats = fs.statSync(outfile);
  const sizeKb = (stats.size / 1024).toFixed(2);
  const outputInfo = result.metafile?.outputs['dist/extension.js'];
  const inputsCount = outputInfo ? Object.keys(outputInfo.inputs).length : 0;

  console.log(
    `[ShipSafe] Built dist/extension.js (${sizeKb} KB, ${stats.size} bytes, ${inputsCount} bundled modules)`
  );
}

build().catch((err) => {
  console.error('[ShipSafe] Build failed:', err);
  process.exit(1);
});
