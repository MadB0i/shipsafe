import * as esbuild from 'esbuild';
import * as fs from 'node:fs';
import * as path from 'node:path';

/**
 * Minify the embedded CSS, HTML, and client JS constants inside `webviewHtml.ts`
 * at bundle time while keeping the TypeScript source clean and readable.
 */
const minifyWebviewHtmlPlugin = {
  name: 'minify-webview-html',
  setup(build) {
    build.onLoad({ filter: /[\\/]src[\\/]vscode[\\/]webviewHtml\.ts$/ }, async (args) => {
      let source = await fs.promises.readFile(args.path, 'utf8');

      const cssRegex = /\/\* @shipsafe-css \*\/\s*`([^`]*)`/;
      const htmlRegex = /\/\* @shipsafe-html \*\/\s*`([^`]*)`/;
      const jsRegex = /\/\* @shipsafe-js \*\/\s*String\.raw`([^`]*)`/;

      const cssMatch = source.match(cssRegex);
      const htmlMatch = source.match(htmlRegex);
      const jsMatch = source.match(jsRegex);

      if (!cssMatch || !htmlMatch || !jsMatch) {
        throw new Error(
          '[ShipSafe] Expected @shipsafe-css, @shipsafe-html, and @shipsafe-js blocks in webviewHtml.ts'
        );
      }

      const minCss = esbuild
        .transformSync(cssMatch[1], { loader: 'css', minify: true })
        .code.trim();
      const minHtml = htmlMatch[1]
        .replace(/>\s+</g, '><')
        .replace(/\r?\n\s*/g, ' ')
        .trim();
      const minJs = esbuild
        .transformSync(jsMatch[1], { loader: 'js', minify: true, target: 'es2020' })
        .code.trim();

      source = source
        .replace(cssRegex, () => JSON.stringify(minCss))
        .replace(htmlRegex, () => JSON.stringify(minHtml))
        .replace(jsRegex, () => JSON.stringify(minJs));

      return { contents: source, loader: 'ts' };
    });
  },
};

async function build() {
  const outfile = path.resolve('dist/extension.js');

  const result = await esbuild.build({
    entryPoints: ['src/extension.ts'],
    bundle: true,
    platform: 'node',
    format: 'cjs',
    target: 'node18',
    external: ['vscode'],
    plugins: [minifyWebviewHtmlPlugin],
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
