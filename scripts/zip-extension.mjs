#!/usr/bin/env node
// Packs extension/dist into one upload per store under extension/release/.
// Both archives hold the same files: the manifest is cross-browser (Chrome,
// Edge and Opera use background.service_worker; Firefox uses
// background.scripts and browser_specific_settings), so a file named per
// store only keeps each upload unambiguous.
import { mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { zipSync } from 'fflate';

const root = fileURLToPath(new URL('..', import.meta.url));
const dist = join(root, 'extension', 'dist');
const release = join(root, 'extension', 'release');

function walk(dir, out) {
  for (const name of readdirSync(dir).sort()) {
    // Finder litter (.DS_Store) and other hidden files never belong in an upload.
    if (name.startsWith('.')) continue;
    const full = join(dir, name);
    if (statSync(full).isDirectory()) walk(full, out);
    else out.push(full);
  }
  return out;
}

let manifest;
try {
  manifest = JSON.parse(readFileSync(join(dist, 'manifest.json'), 'utf8'));
} catch {
  console.error('zip: extension/dist/manifest.json not found; run `npm run build:extension` first');
  process.exit(1);
}

const files = {};
for (const file of walk(dist, []))
  files[relative(dist, file).split(sep).join('/')] = readFileSync(file);
const zip = zipSync(files, { level: 9 });

// Start clean so an older version's archive is never uploaded by mistake.
rmSync(release, { recursive: true, force: true });
mkdirSync(release, { recursive: true });
for (const store of ['chrome', 'firefox']) {
  const name = `sealed-pdf-verify-${store}-${manifest.version}.zip`;
  writeFileSync(join(release, name), zip);
  console.log(`extension/release/${name}  ${(zip.length / 1024).toFixed(0)} KB`);
}
