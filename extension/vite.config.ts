import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vite';

// The extension page IS web/index.html with web/src, built a second way: no
// single-file plugin, because Manifest V3 extension pages refuse inline
// scripts. The script and stylesheet ship as separate files next to the page;
// manifest.json, the background script and the icons come from public/.
export default defineConfig({
  root: fileURLToPath(new URL('../web', import.meta.url)),
  base: './',
  publicDir: fileURLToPath(new URL('public', import.meta.url)),
  plugins: [
    {
      // The web page declares an empty favicon so a file:// copy requests
      // nothing; in the extension the tab shows the packaged icon instead.
      name: 'extension-favicon',
      transformIndexHtml: {
        order: 'post',
        handler: (html) => html.replace('href="data:,"', 'href="icons/icon-32.png"'),
      },
    },
  ],
  build: {
    // Same reason as the web build: the polyfill's `fetch(` would contradict
    // the no-network promise, and extension pages load modules natively.
    modulePreload: { polyfill: false },
    outDir: fileURLToPath(new URL('dist', import.meta.url)),
    emptyOutDir: true,
    target: 'es2022',
    sourcemap: false,
    minify: true,
    // One local bundle by design (~600 kB, read from disk, never downloaded).
    chunkSizeWarningLimit: 1024,
  },
});
