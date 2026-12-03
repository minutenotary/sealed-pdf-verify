/**
 * The browser extension (extension/): the web page packaged as a Manifest V3
 * extension. The manifest must ask for nothing (no permissions, no host
 * access, no content scripts) and load in Chrome-family browsers and Firefox
 * alike; the built package must hold no inline script and no network code.
 * The package is built here, into a temporary folder, with the real config.
 */
import { mkdtempSync, readFileSync, readdirSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative, sep } from 'node:path';
import { build } from 'vite';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

interface Manifest {
  [key: string]: unknown;
  manifest_version: number;
  name: string;
  version: string;
  description: string;
  icons: Record<string, string>;
  action: { default_title?: string; default_icon?: Record<string, string>; default_popup?: string };
  background: { service_worker?: string; scripts?: string[]; type?: string };
  browser_specific_settings?: {
    gecko?: { id?: string; data_collection_permissions?: { required?: string[] } };
  };
}

const root = join(import.meta.dirname, '..');
const extension = join(root, 'extension');
const readJson = (path: string): unknown => JSON.parse(readFileSync(path, 'utf8'));
const manifest = readJson(join(extension, 'public', 'manifest.json')) as Manifest;

/** Width and height from a PNG's IHDR chunk; throws on anything that is not a PNG. */
function pngSize(path: string): [number, number] {
  const bytes = readFileSync(path);
  const signature = bytes.subarray(0, 8).toString('hex');
  if (signature !== '89504e470d0a1a0a') throw new Error(`${path} is not a PNG`);
  return [bytes.readUInt32BE(16), bytes.readUInt32BE(20)];
}

function listFiles(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const full = join(dir, name);
    return statSync(full).isDirectory() ? listFiles(full) : [full];
  });
}

describe('manifest', () => {
  it('is Manifest V3, named, at the package version, with a store-length description', () => {
    const pkg = readJson(join(root, 'package.json')) as { version: string };
    expect(manifest.manifest_version).toBe(3);
    expect(manifest.name).toBe('Sealed PDF Verify');
    expect(manifest.version).toBe(pkg.version);
    expect(manifest.description.length).toBeGreaterThan(0);
    // The Chrome Web Store caps the manifest description at 132 characters.
    expect(manifest.description.length).toBeLessThanOrEqual(132);
  });

  it('asks for nothing: no permissions, no host access, no content scripts, default CSP', () => {
    for (const key of [
      'permissions',
      'optional_permissions',
      'host_permissions',
      'optional_host_permissions',
      'content_scripts',
      'web_accessible_resources',
      'externally_connectable',
      'content_security_policy',
      'update_url',
    ])
      expect(manifest, key).not.toHaveProperty(key);
  });

  it('opens the page from a toolbar click handled in the background, not a popup', () => {
    expect(manifest.action.default_popup).toBeUndefined();
    // Chrome, Edge and Opera use the service worker, Firefox the event page.
    expect(manifest.background).toEqual({
      service_worker: 'background.js',
      scripts: ['background.js'],
    });
    const background = readFileSync(join(extension, 'public', 'background.js'), 'utf8');
    expect(background).toContain('chrome.action.onClicked.addListener');
    expect(background).toContain(
      "chrome.tabs.create({ url: chrome.runtime.getURL('index.html') })",
    );
  });

  it('carries the Firefox id and declares that no data is collected', () => {
    const gecko = manifest.browser_specific_settings?.gecko;
    expect(gecko?.id).toBe('sealed-pdf-verify@extension');
    expect(gecko?.data_collection_permissions?.required).toEqual(['none']);
  });

  it('ships every icon it names, as a PNG of the declared size', () => {
    const declared = { ...manifest.icons, ...manifest.action.default_icon };
    expect(Object.keys(manifest.icons).sort()).toEqual(['128', '16', '32', '48']);
    for (const [size, path] of Object.entries(declared))
      expect(pngSize(join(extension, 'public', path)), path).toEqual([Number(size), Number(size)]);
  });
});

describe('built package', () => {
  let out = '';
  let files: string[] = [];
  const read = (path: string): string => readFileSync(join(out, path), 'utf8');

  beforeAll(async () => {
    out = mkdtempSync(join(tmpdir(), 'sealed-pdf-verify-extension-'));
    await build({
      configFile: join(extension, 'vite.config.ts'),
      logLevel: 'silent',
      build: { outDir: out },
    });
    files = listFiles(out).map((file) => relative(out, file).split(sep).join('/'));
  });

  afterAll(() => {
    rmSync(out, { recursive: true, force: true });
  });

  it('holds the page, its script and stylesheet, the manifest, the worker and the icons only', () => {
    const allowed = [
      /^index\.html$/,
      /^manifest\.json$/,
      /^background\.js$/,
      /^icons\/icon-(16|32|48|128)\.png$/,
      /^assets\/[\w-]+\.(js|css)$/,
    ];
    for (const file of files)
      expect(
        allowed.some((re) => re.test(file)),
        file,
      ).toBe(true);
    expect(files.filter((file) => file.endsWith('.js') && file.startsWith('assets/'))).toHaveLength(
      1,
    );
  });

  it('contains every file the manifest names, plus the page the worker opens', () => {
    const built = readJson(join(out, 'manifest.json')) as Manifest;
    expect(built).toEqual(manifest);
    const named = [
      'index.html',
      ...(built.background.scripts ?? []),
      ...Object.values(built.icons),
      ...Object.values(built.action.default_icon ?? {}),
    ];
    if (built.background.service_worker !== undefined) named.push(built.background.service_worker);
    for (const path of named) expect(files, path).toContain(path);
  });

  it('loads the script and stylesheet as packaged files: no inline script or handler', () => {
    const html = read('index.html');
    const scripts = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)];
    expect(scripts).toHaveLength(1);
    for (const [, attributes = '', body = ''] of scripts) {
      expect(body.trim()).toBe('');
      const src = /\bsrc="([^"]+)"/.exec(attributes)?.[1] ?? '';
      expect(src).toMatch(/^\.\/assets\/[\w-]+\.js$/);
      expect(files).toContain(src.slice(2));
    }
    const styles = [...html.matchAll(/<link\b[^>]*rel="stylesheet"[^>]*href="([^"]+)"/gi)];
    expect(styles).toHaveLength(1);
    for (const [, href = ''] of styles) expect(files).toContain(href.replace(/^\.\//, ''));
    // The tab shows the packaged icon, not the web page's empty data: favicon.
    expect(/<link rel="icon" href="([^"]+)"/.exec(html)?.[1]).toBe('icons/icon-32.png');
    // Inline event handlers and javascript: URLs are inline script too.
    expect(html).not.toMatch(/<[^>]+\son[a-z]+\s*=/i);
    expect(html).not.toMatch(/javascript:/i);
    expect(html).not.toMatch(/<style\b/i);
  });

  it('has no network code, eval or remote asset in any page, script or stylesheet', () => {
    const patterns: [RegExp, string][] = [
      [/\bfetch\s*\(/, 'fetch('],
      [/\bXMLHttpRequest\b/, 'XMLHttpRequest'],
      [/\bnew\s+WebSocket\s*\(/, 'WebSocket'],
      [/\bsendBeacon\s*\(/, 'sendBeacon'],
      [/\bnew\s+EventSource\s*\(/, 'EventSource'],
      [/\bimportScripts\s*\(/, 'importScripts('],
      [/\beval\s*\(/, 'eval('],
      [/\bimport\s*\(\s*["'`]https?:/, 'dynamic import of a URL'],
      [/<script[^>]+src\s*=\s*["']https?:/i, 'external <script src>'],
      [/<link[^>]+href\s*=\s*["']https?:/i, 'external <link href>'],
      [/url\(\s*["']?https?:/i, 'external url() in CSS'],
      [/@import\b/i, 'CSS @import'],
    ];
    const text = files.filter((file) => /\.(html|js|css)$/.test(file));
    expect(text.length).toBeGreaterThanOrEqual(4);
    const problems = text.flatMap((file) =>
      patterns.filter(([re]) => re.test(read(file))).map(([, label]) => `${file}: ${label}`),
    );
    expect(problems).toEqual([]);
  });
});
